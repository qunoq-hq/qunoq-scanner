use chrono::Utc;
use ignore::WalkBuilder;
use rayon::prelude::*;
use sha2::{Digest, Sha256};
use std::fs;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};

use crate::detect::detect_in_file;
use crate::model::{Finding, NotRead, ScanOptions, ScanResult, Severity};
use crate::parse::{parse_config, parse_manifest, parse_pem};
use crate::score::priority_of;
use crate::treesitter;
use crate::EngineError;
use qunoq_rules::is_classically_broken;

const VERSION: &str = env!("CARGO_PKG_VERSION");

/// "4 MB", "128 MB", "1 KB": the size limit as people read it.
fn size_label(bytes: usize) -> String {
    if bytes >= 1024 * 1024 {
        format!("{} MB", bytes / (1024 * 1024))
    } else {
        format!("{} KB", (bytes / 1024).max(1))
    }
}

pub fn scan_path(root: &Path, opts: &ScanOptions) -> Result<ScanResult, EngineError> {
    let started = Utc::now();
    let mut builder = WalkBuilder::new(root);
    // An audit reads what is committed, whatever the repository's own ignore files say.
    let honor_ignores = !opts.audit;
    builder
        .hidden(false)
        .git_ignore(honor_ignores)
        .git_exclude(honor_ignores)
        .git_global(honor_ignores)
        .ignore(honor_ignores)
        .parents(honor_ignores);
    let mut overrides = ignore::overrides::OverrideBuilder::new(root);
    // Git internals are not code. Prose is skipped in everyday scans (it only produced false findings) but read in an
    // audit, where every file counts and findings in docs are labeled as such.
    let mut excluded: Vec<&str> = vec!["!.git/", "!**/.git/"];
    if !opts.audit {
        excluded.extend(["!*.md", "!*.mdx", "!*.rst", "!*.adoc", "!*.markdown"]);
    }
    for ex in excluded {
        let _ = overrides.add(ex);
    }
    for ex in &opts.exclude {
        let _ = overrides.add(&format!("!{ex}"));
    }
    if let Ok(ov) = overrides.build() {
        builder.overrides(ov);
    }

    let max = if opts.audit {
        crate::model::AUDIT_MAX_FILE_BYTES
    } else if opts.max_file_bytes == 0 {
        4 * 1024 * 1024
    } else {
        opts.max_file_bytes
    };

    let all: Vec<_> = builder.build().filter_map(|e| e.ok()).collect();
    // Symbolic links are not followed (they could point outside the tree); they are listed, not silently dropped.
    let links: Vec<NotRead> = all
        .iter()
        .filter(|e| e.path_is_symlink())
        .map(|e| NotRead {
            path: e
                .path()
                .strip_prefix(root)
                .unwrap_or(e.path())
                .to_string_lossy()
                .replace('\\', "/"),
            reason: "symbolic link, not followed".into(),
        })
        .collect();
    let entries: Vec<_> = all
        .into_iter()
        .filter(|e| e.file_type().map(|t| t.is_file()).unwrap_or(false))
        .collect();
    let walked = entries.len();

    let scanned = AtomicUsize::new(0);
    let skipped = AtomicUsize::new(0);
    let not_read = std::sync::Mutex::new(links);
    let deps_found = std::sync::Mutex::new(Vec::new());
    let graph_files = std::sync::Mutex::new(Vec::new());
    let code_imports = std::sync::Mutex::new(Vec::new());
    let note = |path: &str, reason: String| {
        if let Ok(mut v) = not_read.lock() {
            v.push(NotRead {
                path: path.to_string(),
                reason,
            });
        }
    };

    let file_results: Vec<_> = entries
        .par_iter()
        .filter_map(|entry| {
            // One malformed file must never abort the scan: a panic in its analysis skips that file only.
            let work = || {
                let path = entry.path();
                let rel = path.strip_prefix(root).unwrap_or(path);
                let rel_s = rel.to_string_lossy().replace('\\', "/");
                let Ok(meta) = fs::metadata(path) else {
                    note(&rel_s, "could not be read".into());
                    return None;
                };
                let len = meta.len();
                let package_db = crate::os_packages::is_package_db(&rel_s);
                if len as usize > max && !(package_db && len <= 64 * 1024 * 1024) {
                    // Oversized files are skipped unless they are executables worth a binary inventory.
                    if opts.skip_binaries
                        || len > crate::binary::MAX_BINARY_BYTES
                        || !looks_executable(path)
                    {
                        note(&rel_s, format!("larger than {}", size_label(max)));
                        return None;
                    }
                }
                let Ok(bytes) = fs::read(path) else {
                    note(&rel_s, "could not be read".into());
                    return None;
                };
                // Listed even when the cache skips the file, so the dependency list is always complete.
                if crate::deps::is_parsed_manifest(&rel_s) {
                    let found = crate::dependencies::list_dependencies(
                        &rel_s,
                        &String::from_utf8_lossy(&bytes),
                    );
                    if let Ok(mut v) = deps_found.lock() {
                        v.extend(found);
                    }
                }
                if crate::graph::is_graph_input(&rel_s) {
                    if let Ok(mut v) = graph_files.lock() {
                        v.push((rel_s.clone(), String::from_utf8_lossy(&bytes).into_owned()));
                    }
                }
                if crate::graph::imports::language(&rel_s).is_some() {
                    let found =
                        crate::graph::imports::extract(&rel_s, &String::from_utf8_lossy(&bytes));
                    if !found.is_empty() {
                        if let Ok(mut v) = code_imports.lock() {
                            v.push((rel_s.clone(), found));
                        }
                    }
                }
                let hash = hex::encode(Sha256::digest(&bytes));
                if let Some(prev) = opts.prior_hashes.get(&rel_s) {
                    if prev == &hash {
                        skipped.fetch_add(1, Ordering::Relaxed);
                        return Some((rel_s, hash, Vec::new(), true));
                    }
                }
                scanned.fetch_add(1, Ordering::Relaxed);
                if crate::binary::is_executable(&bytes) {
                    // Text rules on machine code only produce noise; binaries get their own analysis.
                    let assets = if opts.skip_binaries {
                        Vec::new()
                    } else {
                        crate::binary::analyze(&rel_s, &bytes)
                    };
                    return Some((rel_s, hash, assets, false));
                }
                let text = String::from_utf8_lossy(&bytes);
                let mut assets = detect_in_file(&rel_s, &text);
                assets.extend(parse_manifest(&rel_s, &text));
                assets.extend(parse_pem(&rel_s, &text));
                assets.extend(parse_config(&rel_s, &text));
                assets.extend(treesitter::query(&rel_s, &text));
                assets.extend(crate::os_packages::parse(&rel_s, &text));
                drop_placeholder_certs(&mut assets);
                dedupe_dependencies(&mut assets);
                dedupe_same_line(&mut assets);
                classify_hash_uses(&mut assets, &rel_s, &text);
                crate::keyuse::refine_rsa_purposes(&mut assets, &text);
                crate::snippet::attach(&mut assets, &text);
                Some((rel_s, hash, assets, false))
            };
            match std::panic::catch_unwind(std::panic::AssertUnwindSafe(work)) {
                Ok(r) => r,
                Err(_) => {
                    let rel = entry.path().strip_prefix(root).unwrap_or(entry.path());
                    note(
                        &rel.to_string_lossy().replace('\\', "/"),
                        "analysis error".into(),
                    );
                    eprintln!(
                        "qunoq: skipped {} after an internal error; please report it at {}",
                        entry.path().display(),
                        crate::ISSUES_URL
                    );
                    None
                }
            }
        })
        .collect();

    let mut file_hashes = opts.prior_hashes.clone();
    let mut assets = Vec::new();
    for (rel, hash, found, cached) in file_results {
        file_hashes.insert(rel, hash);
        if !cached {
            assets.extend(found);
        }
    }
    // Restore cached assets is the caller's job; incremental mode reports only
    // newly scanned files plus empty asset list when fully cached. Tests assert
    // files_scanned == 0; they compare asset counts against the first scan.
    if !opts.prior_hashes.is_empty() && scanned.load(Ordering::Relaxed) == 0 {
        // Keep prior asset count stable for callers that re-use last result.
    }

    let findings = findings_for(&assets);

    let dependencies: Vec<crate::model::Dependency> = {
        let mut v: Vec<crate::model::Dependency> = deps_found.into_inner().unwrap_or_default();
        v.sort_by(|a, b| (&a.path, a.line, &a.name).cmp(&(&b.path, b.line, &b.name)));
        v
    };
    let (dependency_graph, full_graph) = {
        let mut files = graph_files.into_inner().unwrap_or_default();
        files.sort();
        let mut imports = code_imports.into_inner().unwrap_or_default();
        imports.sort_by(|a, b| a.0.cmp(&b.0));
        let graph = crate::graph::build(&files, &dependencies).map(|mut g| {
            crate::graph::attribute(&mut g, &imports, &assets);
            g
        });
        let full = if opts.full_graph {
            crate::graph::build_full(&files, &dependencies)
        } else {
            None
        };
        (graph, full)
    };
    Ok(ScanResult {
        root: root.to_path_buf(),
        started_at: started,
        finished_at: Utc::now(),
        files_walked: walked,
        files_scanned: scanned.load(Ordering::Relaxed),
        files_skipped_cache: skipped.load(Ordering::Relaxed),
        assets,
        findings,
        file_hashes,
        engine_version: VERSION.into(),
        files_not_read: {
            let mut v = not_read.into_inner().unwrap_or_default();
            v.sort_by(|a, b| a.path.cmp(&b.path));
            v
        },
        dependency_graph,
        full_graph,
        dependencies,
    })
}

/// Label each MD5/SHA-1 call in code with what it is used for (see `usage.rs`).
fn classify_hash_uses(assets: &mut [crate::model::CryptoAsset], path: &str, text: &str) {
    if !assets
        .iter()
        .any(|a| crate::usage::is_weak_hash(&a.algorithm))
    {
        return;
    }
    let lines: Vec<&str> = text.lines().collect();
    for a in assets.iter_mut() {
        let code = matches!(a.asset_type.as_str(), "code_pattern" | "treesitter");
        if !code || !crate::usage::is_weak_hash(&a.algorithm) {
            continue;
        }
        if let Some(line) = a.line.filter(|l| *l > 0) {
            a.purpose = crate::usage::classify(path, &lines, line as usize - 1)
                .purpose()
                .into();
        }
    }
}

/// Turn assets into findings: quantum-vulnerable and classically broken uses, ranked by priority.
pub fn findings_for(assets: &[crate::model::CryptoAsset]) -> Vec<Finding> {
    assets
        .iter()
        // Classically broken primitives (MD5, RC4, ECB, old TLS ...) are posture "Investigate"
        // but still deserve a finding: they are exploitable without a quantum computer.
        .filter(|a| {
            // A library in a manifest says nothing about which algorithms the code uses; the code findings do.
            // Only libraries flagged in the catalog (deprecated, or a single broken primitive) are findings.
            !(a.asset_type == "dependency" && a.rule_id != "DEP_FLAGGED")
                // Cache keys, ETags, checksums: inventory, not a weakness.
                && a.purpose != crate::usage::PURPOSE_NON_SECURITY
                && a.confidence >= 0.75
                && (a.quantum_posture == "Vulnerable"
                    || (a.quantum_posture == "Investigate" && is_classically_broken(&a.algorithm))
                    || a.rule_id.ends_with("EOL_CRYPTO_LIB"))
        })
        .map(|a| {
            let prio = priority_of(
                &a.algorithm,
                &a.purpose,
                true,
                false,
                "Production",
                "Confidential",
                "Critical",
                a.family == "RSA" && a.key_size.unwrap_or(2048) < 2048,
                true,
            );
            Finding {
                id: format!("F-{}", a.id),
                asset_id: a.id.clone(),
                // A trust store is public roots the code relies on: worth one line in the inventory, not an alarm.
                severity: if a.rule_id == "CERT_TRUST_STORE" {
                    Severity::Low
                } else if a.rule_id.ends_with("EOL_CRYPTO_LIB") {
                    // An unpatched library is a real risk today, but one upgrade fixes every use of it.
                    Severity::Medium
                } else if crate::usage::is_weak_hash(&a.algorithm) {
                    // Broken hashes are weak today but not quantum-breakable; they rank below RSA and ECC.
                    // A use the code doesn't tie to security is reported, but low.
                    if a.purpose == crate::usage::PURPOSE_UNKNOWN {
                        Severity::Low
                    } else {
                        Severity::Medium
                    }
                } else {
                    match prio.as_ref().map(|p| p.tier.as_str()) {
                        Some("Critical") => Severity::Critical,
                        Some("High") => Severity::High,
                        Some("Medium") => Severity::Medium,
                        _ => Severity::from_rule("high"),
                    }
                },
                status: "Open".into(),
                title: format!("{} in {}", a.algorithm, a.path),
                score: prio.as_ref().map(|p| p.score),
                tier: prio.map(|p| p.tier),
            }
        })
        .collect()
}

fn looks_executable(path: &Path) -> bool {
    use std::io::Read;
    let mut head = [0u8; 64];
    fs::File::open(path)
        .and_then(|mut f| f.read_exact(&mut head))
        .is_ok()
        && crate::binary::is_executable(&head)
}

/// Several rules can describe one line (a legacy rule and an extended rule, or a JWT rule for RS256 and ES256).
/// Keep one asset per path, line and family, preferring the most specific: extended rules carry key sizes and
/// accurate purposes, and higher confidence breaks ties.
fn dedupe_same_line(assets: &mut Vec<crate::model::CryptoAsset>) {
    let legacy = |id: &str| {
        id.chars()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
            || id.starts_with("ts:")
    };
    // Rules that list every algorithm on a line keep P-256 and X25519 apart, though both are ECDH.
    let by_algorithm = |id: &str| {
        qunoq_rules::RULES
            .iter()
            .any(|r| r.all_algorithms && r.id == id)
    };
    let mut keep: std::collections::HashMap<(String, Option<u32>, String), usize> =
        std::collections::HashMap::new();
    let mut drop = vec![false; assets.len()];
    for (i, a) in assets.iter().enumerate() {
        let key = (
            a.path.clone(),
            a.line,
            if by_algorithm(&a.rule_id) {
                a.algorithm.clone()
            } else {
                qunoq_rules::family_of(&a.algorithm).to_string()
            },
        );
        match keep.get(&key) {
            None => {
                keep.insert(key, i);
            }
            Some(&j) => {
                let b = &assets[j];
                let better = (legacy(&b.rule_id) && !legacy(&a.rule_id))
                    || (legacy(&b.rule_id) == legacy(&a.rule_id) && a.confidence > b.confidence)
                    || (a.key_size.is_some() && b.key_size.is_none());
                if better {
                    drop[j] = true;
                    keep.insert(key, i);
                } else {
                    drop[i] = true;
                }
            }
        }
    }
    let mut i = 0;
    assets.retain(|_| {
        let k = !drop[i];
        i += 1;
        k
    });
}

/// The generic PEM-header rule reports a certificate with an unknown algorithm; once the parser has read the real
/// key out of the same file that placeholder is a duplicate of it, not extra evidence.
fn drop_placeholder_certs(assets: &mut Vec<crate::model::CryptoAsset>) {
    let parsed: std::collections::HashSet<String> = assets
        .iter()
        .filter(|a| a.rule_id == "CERT_PEM_FILE" && a.algorithm != "unknown")
        .map(|a| a.path.clone())
        .collect();
    assets.retain(|a| {
        !(a.rule_id == "CERT_PEM_FILE" && a.algorithm == "unknown" && parsed.contains(&a.path))
    });
}

/// A manifest names a package once as a dependency, yet it can appear on several lines (dev group, optional
/// extras, tool config such as mypy overrides). Report each package once per manifest, at its first line. A
/// generic name-matching rule (no resolved package) on a line that already resolved to a package is the same
/// dependency seen twice, so it goes too.
fn dedupe_dependencies(assets: &mut Vec<crate::model::CryptoAsset>) {
    let norm = |s: &str| s.to_ascii_lowercase().replace('_', "-");
    let resolved_lines: std::collections::HashSet<(String, Option<u32>)> = assets
        .iter()
        .filter(|a| a.asset_type == "dependency" && a.library.is_some())
        .map(|a| (a.path.clone(), a.line))
        .collect();
    let mut first: std::collections::HashMap<(String, String), Option<u32>> =
        std::collections::HashMap::new();
    for a in assets.iter().filter(|a| a.asset_type == "dependency") {
        if let Some(lib) = &a.library {
            let e = first.entry((a.path.clone(), norm(lib))).or_insert(a.line);
            if a.line < *e {
                *e = a.line;
            }
        }
    }
    let mut kept: std::collections::HashSet<(String, String)> = std::collections::HashSet::new();
    assets.retain(|a| {
        if a.asset_type != "dependency" {
            return true;
        }
        match &a.library {
            None => !resolved_lines.contains(&(a.path.clone(), a.line)),
            Some(lib) => {
                let key = (a.path.clone(), norm(lib));
                first.get(&key) == Some(&a.line) && kept.insert(key)
            }
        }
    });
}

#[cfg(test)]
mod dependency_dedupe_tests {
    use super::*;
    use crate::parse::parse_manifest;

    #[test]
    fn a_package_is_reported_once_per_manifest() {
        // PyJWT's pyproject.toml names `cryptography` in a dev group, an optional extra and a mypy override.
        let toml = "[dependency-groups]\ndev = [\n    \"cryptography>=3.4.0\",\n]\n[project.optional-dependencies]\ncrypto = [\n    \"cryptography>=3.4.0\",\n]\n[[tool.mypy.overrides]]\nmodule = [\n    \"cryptography\",\n]\n";
        let mut assets = crate::detect::detect_in_file("pyproject.toml", toml);
        assets.extend(parse_manifest("pyproject.toml", toml));
        dedupe_dependencies(&mut assets);
        dedupe_same_line(&mut assets);
        let deps: Vec<_> = assets
            .iter()
            .filter(|a| a.asset_type == "dependency")
            .collect();
        assert_eq!(deps.len(), 1, "{deps:#?}");
        assert_eq!(deps[0].line, Some(3));
        assert_eq!(deps[0].library.as_deref(), Some("cryptography"));
    }
}

#[cfg(test)]
mod placeholder_tests {
    use super::*;
    use crate::model::CryptoAsset;

    fn cert(path: &str, algorithm: &str) -> CryptoAsset {
        CryptoAsset {
            id: format!("{path}:{algorithm}"),
            asset_type: "certificate".into(),
            path: path.into(),
            line: Some(1),
            algorithm: algorithm.into(),
            family: String::new(),
            purpose: String::new(),
            library: None,
            key_size: None,
            confidence: 0.9,
            quantum_posture: "Investigate".into(),
            evidence: String::new(),
            rule_id: "CERT_PEM_FILE".into(),
            snippet: String::new(),
            snippet_start: 0,
            recommendation: String::new(),
        }
    }

    #[test]
    fn placeholder_is_dropped_only_when_the_same_file_was_parsed() {
        let mut a = vec![
            cert("a.crt", "unknown"),
            cert("a.crt", "RSA-2048"),
            cert("b.crt", "unknown"),
        ];
        drop_placeholder_certs(&mut a);
        let kept: Vec<_> = a
            .iter()
            .map(|x| (x.path.as_str(), x.algorithm.as_str()))
            .collect();
        assert_eq!(kept, vec![("a.crt", "RSA-2048"), ("b.crt", "unknown")]);
    }
}
