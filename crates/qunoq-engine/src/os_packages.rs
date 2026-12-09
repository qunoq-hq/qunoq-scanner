//! Installed OS packages (Debian/Ubuntu dpkg, Alpine apk): which crypto libraries and SSH servers a
//! container image or Linux root filesystem ships, and at what version.

use crate::model::CryptoAsset;
use qunoq_rules::{family_of, risk_of};

pub const DPKG_STATUS: &str = "var/lib/dpkg/status";
pub const APK_INSTALLED: &str = "lib/apk/db/installed";

pub fn is_package_db(path: &str) -> bool {
    path.ends_with(DPKG_STATUS) || path.ends_with(APK_INSTALLED)
}

/// (package name, upstream version) for every installed package.
fn packages(path: &str, text: &str) -> Vec<(String, String, u32)> {
    let (name_key, ver_key) = if path.ends_with(APK_INSTALLED) {
        ("P:", "V:")
    } else {
        ("Package: ", "Version: ")
    };
    let mut out = Vec::new();
    let mut name: Option<(String, u32)> = None;
    let mut installed = true;
    for (i, line) in text.lines().enumerate() {
        if line.is_empty() {
            name = None;
            installed = true;
            continue;
        }
        if let Some(n) = line.strip_prefix(name_key) {
            name = Some((n.trim().to_string(), i as u32 + 1));
        } else if let Some(s) = line.strip_prefix("Status: ") {
            installed = s.contains(" installed");
        } else if let Some(v) = line.strip_prefix(ver_key) {
            if let Some((n, l)) = name.take() {
                if installed {
                    out.push((n, v.trim().to_string(), l));
                }
            }
        }
    }
    out
}

/// Upstream version only: strip a Debian epoch ("1:") and revision ("-1ubuntu2").
fn upstream(v: &str) -> &str {
    let v = v.split_once(':').map(|(_, r)| r).unwrap_or(v);
    v.split(['-', '+', '~']).next().unwrap_or(v)
}

fn major_minor(v: &str) -> (u32, u32) {
    let mut it = upstream(v).split(['.', 'p']).map(|p| {
        p.trim_end_matches(|c: char| c.is_ascii_alphabetic())
            .parse::<u32>()
            .unwrap_or(0)
    });
    (it.next().unwrap_or(0), it.next().unwrap_or(0))
}

#[allow(clippy::too_many_arguments)]
fn asset(
    path: &str,
    line: u32,
    pkg: &str,
    version: &str,
    algorithm: &str,
    purpose: &str,
    rule: &str,
    recommendation: String,
) -> CryptoAsset {
    CryptoAsset {
        id: format!("{rule}:{path}:{pkg}"),
        asset_type: "os-package".into(),
        path: path.into(),
        line: Some(line),
        algorithm: algorithm.into(),
        family: family_of(algorithm).into(),
        purpose: purpose.into(),
        library: Some(format!("{pkg} {}", upstream(version))),
        key_size: None,
        confidence: 0.95,
        quantum_posture: risk_of(algorithm).into(),
        evidence: format!("{pkg} {version} installed"),
        rule_id: rule.into(),
        recommendation,
        snippet: String::new(),
        snippet_start: 0,
    }
}

pub fn parse(path: &str, text: &str) -> Vec<CryptoAsset> {
    if !is_package_db(path) {
        return Vec::new();
    }
    let mut out = Vec::new();
    for (pkg, version, line) in packages(path, text) {
        let p = pkg.as_str();
        let (major, minor) = major_minor(&version);
        let v = upstream(&version).to_string();
        if p == "openssl"
            || p == "libcrypto3"
            || p.starts_with("libssl")
            || p.starts_with("libcrypto")
        {
            if major < 3 || (major == 3 && minor == 1) {
                out.push(asset(path, line, p, &version, &format!("OpenSSL {v} (end of life)"), "Library", "PKG_EOL_CRYPTO_LIB",
                    "This OpenSSL gets no security fixes and has no post-quantum algorithms. Move to a base image with OpenSSL 3.5 or later.".into()));
            } else if major == 3 && minor < 5 {
                out.push(asset(path, line, p, &version, &format!("OpenSSL {v}"), "Library", "PKG_CRYPTO_LIB",
                    "OpenSSL before 3.5 has no native ML-KEM. A base image with OpenSSL 3.5 or later gets hybrid key exchange.".into()));
            } else {
                out.push(asset(path, line, p, &version, &format!("OpenSSL {v}"), "Library", "PKG_CRYPTO_LIB",
                    "OpenSSL 3.5+ ships ML-KEM and ML-DSA. Make sure X25519MLKEM768 is in the configured groups.".into()));
            }
        } else if p == "openssh-server"
            || p == "openssh-client"
            || p == "openssh"
            || p == "openssh-server-pam"
        {
            // OpenSSH 9.0 made sntrup761x25519 the default; 9.9 added mlkem768x25519 (default from 10.0).
            if major < 9 {
                out.push(asset(path, line, p, &version, "ECDH", "SSH", "PKG_OPENSSH",
                    format!("OpenSSH {v} has no post-quantum key exchange. Upgrade to 9.9 or later for mlkem768x25519-sha256.")));
            } else {
                let kex = if major > 9 || minor >= 9 {
                    "SSH hybrid KEX mlkem768x25519"
                } else {
                    "SSH hybrid KEX sntrup761x25519"
                };
                out.push(asset(
                    path,
                    line,
                    p,
                    &version,
                    kex,
                    "SSH",
                    "PKG_OPENSSH",
                    format!("OpenSSH {v} offers hybrid post-quantum key exchange by default."),
                ));
            }
        } else {
            let name = match p {
                _ if p.starts_with("libgnutls") || p == "gnutls" => "GnuTLS",
                _ if p.starts_with("libnss3") || p == "nss" => "Mozilla NSS",
                _ if p.starts_with("libsodium") => "libsodium",
                _ if p.starts_with("libmbedtls")
                    || p.starts_with("libmbedcrypto")
                    || p == "mbedtls" =>
                {
                    "Mbed TLS"
                }
                _ if p.starts_with("libwolfssl") || p == "wolfssl" => "wolfSSL",
                _ if p.starts_with("libgcrypt") => "Libgcrypt",
                _ if p.starts_with("liboqs") => "liboqs (Open Quantum Safe)",
                _ => continue,
            };
            out.push(asset(
                path,
                line,
                p,
                &version,
                name,
                "Library",
                "PKG_CRYPTO_LIB",
                format!(
                    "{name} {v} is installed. Check its post-quantum support and upgrade path."
                ),
            ));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dpkg() {
        let text = "Package: libssl1.1\nStatus: install ok installed\nVersion: 1.1.1n-0+deb11u5\n\nPackage: openssh-server\nStatus: install ok installed\nVersion: 1:9.2p1-2+deb12u3\n\nPackage: libssl3\nStatus: deinstall ok config-files\nVersion: 3.0.11-1\n\nPackage: bash\nStatus: install ok installed\nVersion: 5.2\n";
        let out = parse("var/lib/dpkg/status", text);
        assert_eq!(out.len(), 2, "{out:?}");
        assert_eq!(out[0].rule_id, "PKG_EOL_CRYPTO_LIB");
        assert_eq!(out[0].line, Some(1));
        assert!(out[1].algorithm.contains("sntrup761"));
        assert_eq!(out[1].quantum_posture, "PQC");
    }

    #[test]
    fn apk() {
        let text = "C:Q1abc\nP:libcrypto3\nV:3.3.2-r0\n\nP:openssh-server\nV:8.8_p1-r1\n";
        let out = parse("lib/apk/db/installed", text);
        assert_eq!(out.len(), 2);
        assert_eq!(out[0].algorithm, "OpenSSL 3.3.2");
        assert_eq!(out[1].quantum_posture, "Vulnerable");
    }
}
