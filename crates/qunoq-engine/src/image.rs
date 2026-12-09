//! Container images saved with `docker save` / `podman save` (Docker or OCI archive layout).
//!
//! Layers are unpacked in order into a temporary directory (applying whiteouts), then scanned like a
//! directory. Nothing is executed and nothing is pulled from a registry.

use crate::model::{ScanOptions, ScanResult};
use crate::EngineError;
use flate2::read::GzDecoder;
use serde_json::Value;
use std::fs::{self, File};
use std::io::Read;
use std::path::{Component, Path, PathBuf};

/// Stop unpacking past this many bytes so a hostile archive cannot fill the disk.
pub const MAX_UNPACKED_BYTES: u64 = 8 * 1024 * 1024 * 1024;

/// Operating-system directories skipped by default inside images: their crypto libraries are reported
/// from the package database instead of once per system binary.
pub const IMAGE_SYSTEM_EXCLUDES: &[&str] = &[
    "bin/**",
    "sbin/**",
    "lib/**",
    "lib32/**",
    "lib64/**",
    "libx32/**",
    "usr/bin/**",
    "usr/sbin/**",
    "usr/lib/**",
    "usr/lib32/**",
    "usr/lib64/**",
    "usr/libexec/**",
    "usr/share/**",
    "usr/include/**",
    "usr/src/**",
    "var/cache/**",
    "var/log/**",
    "var/lib/apt/**",
    "proc/**",
    "sys/**",
    "dev/**",
    "run/**",
    "tmp/**",
];

/// True when `path` looks like an image archive: a tar with manifest.json or index.json at its root.
pub fn is_image_archive(path: &Path) -> bool {
    if !path.is_file() {
        return false;
    }
    let Ok(f) = File::open(path) else {
        return false;
    };
    let mut ar = tar::Archive::new(f);
    let Ok(entries) = ar.entries() else {
        return false;
    };
    for e in entries.take(4096).flatten() {
        if let Ok(p) = e.path() {
            let s = p.to_string_lossy();
            let s = s.trim_start_matches("./");
            if s == "manifest.json" || s == "index.json" {
                return true;
            }
        }
    }
    false
}

/// Read one member of the outer tar into memory (manifests are small).
fn read_member(archive: &Path, name: &str) -> Option<Vec<u8>> {
    let mut ar = tar::Archive::new(File::open(archive).ok()?);
    for mut e in ar.entries().ok()?.flatten() {
        let p = e
            .path()
            .ok()?
            .to_string_lossy()
            .trim_start_matches("./")
            .to_string();
        if p == name {
            let mut buf = Vec::new();
            e.read_to_end(&mut buf).ok()?;
            return Some(buf);
        }
    }
    None
}

/// Layer paths in order, plus the image name if the archive records one.
fn layer_list(archive: &Path) -> Result<(Vec<String>, Option<String>), EngineError> {
    if let Some(m) = read_member(archive, "manifest.json") {
        let v: Value = serde_json::from_slice(&m)
            .map_err(|e| EngineError::Parse(format!("manifest.json: {e}")))?;
        let first = v
            .get(0)
            .ok_or_else(|| EngineError::Parse("manifest.json lists no images".into()))?;
        let layers = first["Layers"]
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|l| l.as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default();
        let tag = first["RepoTags"]
            .get(0)
            .and_then(|t| t.as_str())
            .map(str::to_string);
        return Ok((layers, tag));
    }
    // OCI layout: index.json → manifest blob → layer blobs.
    let idx = read_member(archive, "index.json").ok_or_else(|| {
        EngineError::Parse("not an image archive: no manifest.json or index.json".into())
    })?;
    let idx: Value =
        serde_json::from_slice(&idx).map_err(|e| EngineError::Parse(format!("index.json: {e}")))?;
    let blob = |digest: &str| format!("blobs/{}", digest.replacen(':', "/", 1));
    let mut manifest_digest = idx["manifests"][0]["digest"].as_str().map(str::to_string);
    let tag = idx["manifests"][0]["annotations"]["org.opencontainers.image.ref.name"]
        .as_str()
        .map(str::to_string);
    // A nested index (multi-platform): take its first manifest.
    for _ in 0..3 {
        let Some(d) = manifest_digest.clone() else {
            break;
        };
        let m = read_member(archive, &blob(&d))
            .ok_or_else(|| EngineError::Parse(format!("missing blob {d}")))?;
        let m: Value =
            serde_json::from_slice(&m).map_err(|e| EngineError::Parse(format!("manifest: {e}")))?;
        if let Some(layers) = m["layers"].as_array() {
            let list = layers
                .iter()
                .filter_map(|l| l["digest"].as_str().map(blob))
                .collect();
            return Ok((list, tag));
        }
        manifest_digest = m["manifests"][0]["digest"].as_str().map(str::to_string);
    }
    Err(EngineError::Parse("could not find image layers".into()))
}

/// A relative path with no `..`, root or prefix components.
fn safe_rel(p: &Path) -> Option<PathBuf> {
    let mut out = PathBuf::new();
    for c in p.components() {
        match c {
            Component::Normal(s) => out.push(s),
            Component::CurDir => {}
            _ => return None,
        }
    }
    (!out.as_os_str().is_empty()).then_some(out)
}

fn apply_layer<R: Read>(layer: R, dest: &Path, budget: &mut u64) -> Result<(), EngineError> {
    let mut ar = tar::Archive::new(layer);
    ar.set_preserve_permissions(false);
    ar.set_unpack_xattrs(false);
    for entry in ar.entries()? {
        let mut e = entry?;
        let Some(rel) = e.path().ok().and_then(|p| safe_rel(&p)) else {
            continue;
        };
        let name = rel
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_default();
        if name == ".wh..wh..opq" {
            if let Some(parent) = rel.parent() {
                let dir = dest.join(parent);
                if let Ok(rd) = fs::read_dir(&dir) {
                    for child in rd.flatten() {
                        let _ = fs::remove_dir_all(child.path())
                            .or_else(|_| fs::remove_file(child.path()));
                    }
                }
            }
            continue;
        }
        if let Some(target) = name.strip_prefix(".wh.") {
            let victim = dest.join(rel.with_file_name(target));
            let _ = fs::remove_dir_all(&victim).or_else(|_| fs::remove_file(&victim));
            continue;
        }
        let kind = e.header().entry_type();
        if !(kind.is_file() || kind.is_dir() || kind.is_symlink()) {
            continue; // devices, fifos and hard links are not needed for a crypto inventory
        }
        let size = e.header().size().unwrap_or(0);
        if size > *budget {
            return Err(EngineError::Parse(
                "image is larger than the unpack limit".into(),
            ));
        }
        *budget -= size;
        // unpack_in refuses paths that escape `dest`, including through symlinks.
        let _ = e.unpack_in(dest);
    }
    Ok(())
}

/// Unpack an image archive into `dest`. Returns the image name if recorded.
pub fn unpack(archive: &Path, dest: &Path) -> Result<Option<String>, EngineError> {
    let (layers, tag) = layer_list(archive)?;
    let mut budget = MAX_UNPACKED_BYTES;
    for layer in layers {
        // Find the layer inside the outer tar and stream it without writing it to disk.
        let mut outer = tar::Archive::new(File::open(archive)?);
        let mut found = false;
        for entry in outer.entries()? {
            let mut e = entry?;
            let p = e
                .path()?
                .to_string_lossy()
                .trim_start_matches("./")
                .to_string();
            if p != layer {
                continue;
            }
            found = true;
            let mut head = [0u8; 2];
            let mut buf = Vec::new();
            e.read_to_end(&mut buf)?;
            head.copy_from_slice(&buf.get(..2).unwrap_or(&[0, 0])[..2]);
            if head == [0x1f, 0x8b] {
                apply_layer(GzDecoder::new(&buf[..]), dest, &mut budget)?;
            } else if buf.get(..4) == Some(&[0x28, 0xb5, 0x2f, 0xfd]) {
                return Err(EngineError::Parse(
                    "zstd-compressed layers are not supported yet; save the image with gzip layers"
                        .into(),
                ));
            } else {
                apply_layer(&buf[..], dest, &mut budget)?;
            }
            break;
        }
        if !found {
            return Err(EngineError::Parse(format!(
                "layer {layer} is missing from the archive"
            )));
        }
    }
    Ok(tag)
}

/// Scan an image archive. Paths in the result are relative to the image root.
pub fn scan_image(
    archive: &Path,
    opts: &ScanOptions,
    include_system: bool,
) -> Result<(ScanResult, Option<String>), EngineError> {
    let tmp = tempfile::Builder::new().prefix("qunoq-image-").tempdir()?;
    let tag = unpack(archive, tmp.path())?;
    let mut o = opts.clone();
    if !include_system {
        o.exclude
            .extend(IMAGE_SYSTEM_EXCLUDES.iter().map(|s| s.to_string()));
    }
    let mut result = crate::scan::scan_path(tmp.path(), &o)?;
    // Package databases live under excluded system folders; read them directly.
    if !include_system {
        for db in [
            crate::os_packages::DPKG_STATUS,
            crate::os_packages::APK_INSTALLED,
        ] {
            if let Ok(text) = fs::read_to_string(tmp.path().join(db)) {
                result.assets.extend(crate::os_packages::parse(db, &text));
            }
        }
        result.findings = crate::scan::findings_for(&result.assets);
    }
    result.root = archive.to_path_buf();
    Ok((result, tag))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tar_with(files: &[(&str, &[u8])]) -> Vec<u8> {
        let mut b = tar::Builder::new(Vec::new());
        for (name, data) in files {
            let mut h = tar::Header::new_gnu();
            h.set_size(data.len() as u64);
            h.set_mode(0o644);
            h.set_cksum();
            b.append_data(&mut h, name, *data).unwrap();
        }
        b.into_inner().unwrap()
    }

    #[test]
    fn scans_docker_save_archive_with_whiteout() {
        let layer1 = tar_with(&[
            ("app/keys.py", b"from cryptography.hazmat.primitives.asymmetric import rsa\nrsa.generate_private_key(public_exponent=65537, key_size=2048)\n"),
            ("app/old.py", b"import hashlib\nhashlib.md5(b'x')\n"),
            ("var/lib/dpkg/status", b"Package: libssl1.1\nStatus: install ok installed\nVersion: 1.1.1n-0\n"),
        ]);
        let layer2 = tar_with(&[("app/.wh.old.py", b"")]);
        let manifest = br#"[{"Config":"c.json","RepoTags":["demo:1"],"Layers":["l1/layer.tar","l2/layer.tar"]}]"#;
        let outer = tar_with(&[
            ("manifest.json", manifest),
            ("l1/layer.tar", &layer1),
            ("l2/layer.tar", &layer2),
        ]);
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("img.tar");
        fs::write(&path, outer).unwrap();
        assert!(is_image_archive(&path));
        let (r, tag) = scan_image(&path, &ScanOptions::default(), false).unwrap();
        assert_eq!(tag.as_deref(), Some("demo:1"));
        assert!(
            r.assets
                .iter()
                .any(|a| a.path == "app/keys.py" && a.family == "RSA"),
            "{:?}",
            r.assets
        );
        assert!(
            !r.assets.iter().any(|a| a.path == "app/old.py"),
            "whiteout should remove old.py"
        );
        assert!(r.assets.iter().any(|a| a.rule_id == "PKG_EOL_CRYPTO_LIB"));
        assert!(r
            .findings
            .iter()
            .any(|f| f.asset_id.starts_with("PKG_EOL_CRYPTO_LIB")));
    }

    #[test]
    fn refuses_path_traversal() {
        assert!(safe_rel(Path::new("../etc/passwd")).is_none());
        assert!(safe_rel(Path::new("/etc/passwd")).is_none());
        assert_eq!(safe_rel(Path::new("./a/b")), Some(PathBuf::from("a/b")));
    }
}
