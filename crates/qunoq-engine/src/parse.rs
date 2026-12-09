//! Manifest, lockfile, PEM/x509, and config detectors.

use ::pem::parse_many;
use qunoq_rules::{family_of, risk_of};
use regex::Regex;
use x509_parser::prelude::*;

use crate::model::CryptoAsset;

pub use crate::deps::parse_manifest;

/// 1-based line of each `-----BEGIN` marker, in file order, so block i is reported where it starts.
fn begin_lines(text: &str) -> Vec<u32> {
    text.lines()
        .enumerate()
        .filter(|(_, l)| l.contains("-----BEGIN "))
        .map(|(i, _)| i as u32 + 1)
        .collect()
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

/// The key algorithm from the PEM label, else from the DER itself: the PKCS#8 AlgorithmIdentifier OID or
/// the OpenSSH key-type string. Guessing "RSA" for an unlabelled key mislabels every Ed25519 and EC key.
pub fn key_algorithm(tag: &str, der: &[u8]) -> &'static str {
    if tag.starts_with("RSA ") {
        return "RSA";
    }
    if tag.starts_with("EC ") {
        return "ECDSA";
    }
    if tag.starts_with("DSA ") {
        return "DSA";
    }
    if tag.starts_with("ENCRYPTED ") {
        return "Encrypted key";
    }
    let head = &der[..der.len().min(64)];
    if tag.starts_with("OPENSSH ") {
        return if contains(der, b"ssh-ed25519") {
            "Ed25519"
        } else if contains(der, b"ecdsa-sha2-") {
            "ECDSA"
        } else if contains(der, b"ssh-dss") {
            "DSA"
        } else if contains(der, b"ssh-rsa") {
            "RSA"
        } else {
            "Unknown"
        };
    }
    const OIDS: [(&[u8], &str); 10] = [
        (
            &[
                0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01,
            ],
            "RSA",
        ),
        (
            &[
                0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0a,
            ],
            "RSA",
        ),
        (
            &[0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01],
            "ECDSA",
        ),
        (
            &[0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x38, 0x04, 0x01],
            "DSA",
        ),
        (
            &[
                0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x03, 0x01,
            ],
            "DH",
        ),
        (&[0x06, 0x03, 0x2b, 0x65, 0x70], "Ed25519"),
        (&[0x06, 0x03, 0x2b, 0x65, 0x71], "Ed448"),
        (&[0x06, 0x03, 0x2b, 0x65, 0x6e], "X25519"),
        (&[0x06, 0x03, 0x2b, 0x65, 0x6f], "X448"),
        (
            &[0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03],
            "ML-DSA",
        ),
    ];
    for (oid, name) in OIDS {
        if contains(head, oid) {
            return name;
        }
    }
    if contains(
        head,
        &[0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x04],
    ) {
        return "ML-KEM";
    }
    "Unknown"
}

/// Root certificates in a CA trust-store bundle (cacert.pem, ca-bundle.crt ...) are public CAs the code trusts,
/// not certificates the project issued. Reporting each root as its own finding drowned real results (a vendored
/// HTTP library's bundle produced 140 "high" findings), so a bundle becomes one low-severity trust-store asset.
const TRUST_STORE_MIN_CERTS: usize = 4;

fn trust_store_asset(path: &str, certs: &[(String, bool)]) -> Option<CryptoAsset> {
    if certs.len() < TRUST_STORE_MIN_CERTS {
        return None;
    }
    let self_signed = certs.iter().filter(|(_, ss)| *ss).count();
    // Mostly self-signed roots; a leaf/intermediate chain is not a trust store.
    if self_signed * 4 < certs.len() * 3 {
        return None;
    }
    let mut fams: Vec<&str> = certs.iter().map(|(a, _)| family_of(a)).collect();
    fams.sort_unstable();
    fams.dedup();
    let kinds = fams
        .into_iter()
        .filter(|f| !f.is_empty())
        .collect::<Vec<_>>()
        .join(", ");
    Some(CryptoAsset {
        id: format!("trust-store:{path}"),
        asset_type: "certificate".into(),
        path: path.into(),
        line: Some(1),
        algorithm: "CA trust store".into(),
        family: "Trust store".into(),
        purpose: "Trust store".into(),
        library: None,
        key_size: None,
        confidence: 0.9,
        quantum_posture: "Vulnerable".into(),
        evidence: format!("{} root certificates ({kinds})", certs.len()),
        rule_id: "CERT_TRUST_STORE".into(),
        snippet: String::new(),
        snippet_start: 0,
        recommendation: "Bundled public root CAs. Keep this bundle current or use the operating system trust store; it needs post-quantum roots once CAs issue them.".into(),
    })
}

pub fn parse_pem(path: &str, text: &str) -> Vec<CryptoAsset> {
    let Ok(blocks) = parse_many(text.as_bytes()) else {
        return Vec::new();
    };
    let has_keys = blocks.iter().any(|b| b.tag().contains("PRIVATE KEY"));
    if !has_keys {
        let certs: Vec<(String, bool)> = blocks
            .iter()
            .filter(|b| b.tag().contains("CERTIFICATE"))
            .filter_map(|b| {
                X509Certificate::from_der(b.contents())
                    .ok()
                    .map(|(_, c)| (cert_algo(&c).0, c.subject() == c.issuer()))
            })
            .collect();
        if let Some(store) = trust_store_asset(path, &certs) {
            return vec![store];
        }
    }
    let lines = begin_lines(text);
    let mut out = Vec::new();
    for (i, block) in blocks.iter().enumerate() {
        let tag = block.tag();
        let line = lines.get(i).copied().unwrap_or(1);
        if tag.contains("CERTIFICATE") {
            if let Ok((_, cert)) = X509Certificate::from_der(block.contents()) {
                let (algo, bits) = cert_algo(&cert);
                out.push(CryptoAsset {
                    id: format!("cert:{path}:{i}"),
                    asset_type: "certificate".into(),
                    path: path.into(),
                    line: Some(line),
                    algorithm: algo.clone(),
                    family: family_of(&algo).into(),
                    purpose: "Certificate".into(),
                    library: None,
                    key_size: bits,
                    confidence: 0.97,
                    quantum_posture: risk_of(&algo).into(),
                    evidence: format!("Subject CN parsed; public key {algo}"),
                    rule_id: "CERT_PEM_FILE".into(),
                    snippet: String::new(),
                    snippet_start: 0,
                    recommendation:
                        "Inventory and rotate toward ML-DSA / hybrid WebPKI when CAs support it."
                            .into(),
                });
            }
        } else if tag.contains("PRIVATE KEY") {
            let algo = key_algorithm(tag, block.contents());
            out.push(CryptoAsset {
                id: format!("key:{path}:{i}"),
                asset_type: "key_file".into(),
                path: path.into(),
                line: Some(line),
                algorithm: algo.into(),
                family: family_of(algo).into(),
                purpose: "Key material".into(),
                library: None,
                key_size: None,
                confidence: 0.98,
                quantum_posture: risk_of(algo).into(),
                evidence: format!("PEM {tag} (material redacted)"),
                rule_id: "KEY_PEM".into(),
                snippet: String::new(),
                snippet_start: 0,
                recommendation: "Private key material is never uploaded. Rotate toward PQC.".into(),
            });
        }
    }
    out
}

/// DER integers carry a leading 0x00 when the top bit is set, so counting bytes overstates the key by 8 bits.
fn rsa_bits(modulus: &[u8]) -> u32 {
    let trimmed = match modulus.iter().position(|b| *b != 0) {
        Some(i) => &modulus[i..],
        None => return 0,
    };
    (trimmed.len() as u32) * 8 - trimmed[0].leading_zeros()
}

fn ec_curve_bits(oid: &str) -> Option<u32> {
    match oid {
        "1.2.840.10045.3.1.7" => Some(256),
        "1.3.132.0.34" => Some(384),
        "1.3.132.0.35" => Some(521),
        _ => None,
    }
}

fn cert_algo(cert: &X509Certificate<'_>) -> (String, Option<u32>) {
    let alg = cert.subject_pki.algorithm.algorithm.to_id_string();
    if alg.contains("1.2.840.113549.1.1") {
        let bits = cert.subject_pki.parsed().ok().and_then(|k| match k {
            x509_parser::public_key::PublicKey::RSA(r) => Some(rsa_bits(r.modulus)),
            _ => None,
        });
        // RSA-PSS keys don't always parse; report "RSA" rather than inventing a size.
        (
            bits.map_or_else(|| "RSA".to_string(), |b| format!("RSA-{b}")),
            bits,
        )
    } else if alg.contains("1.2.840.10045") {
        let bits = cert
            .subject_pki
            .algorithm
            .parameters
            .as_ref()
            .and_then(|p| p.as_oid().ok())
            .map(|o| o.to_id_string())
            .and_then(|o| ec_curve_bits(&o));
        ("ECDSA".into(), bits)
    } else if alg == "1.3.101.112" {
        ("Ed25519".into(), Some(256))
    } else if alg == "1.3.101.113" {
        ("Ed448".into(), Some(456))
    } else {
        ("Unknown".into(), None)
    }
}

pub fn parse_config(path: &str, text: &str) -> Vec<CryptoAsset> {
    let mut out = Vec::new();
    let ssl_ciphers = Regex::new(r"ssl_ciphers\s+(.+)").unwrap();
    if let Some(c) = ssl_ciphers.captures(text) {
        let v = c.get(1).map(|m| m.as_str()).unwrap_or("");
        if v.contains("RSA") || v.contains("ECDHE") {
            let algo = if v.contains("RSA") { "RSA" } else { "ECDH" };
            out.push(CryptoAsset {
                id: format!("cfg:{path}:ciphers"),
                asset_type: "tls_config".into(),
                path: path.into(),
                line: Some(1),
                algorithm: algo.into(),
                family: family_of(algo).into(),
                purpose: "Key exchange".into(),
                library: None,
                key_size: None,
                confidence: 0.88,
                quantum_posture: risk_of(algo).into(),
                evidence: v.chars().take(200).collect(),
                rule_id: "TLS_CONFIG".into(),
                snippet: String::new(),
                snippet_start: 0,
                recommendation: "Move to TLS 1.3 and hybrid X25519MLKEM768.".into(),
            });
        }
    }
    if path.ends_with(".tf")
        && (text.contains("ssl_policy") || text.contains("tls_security_policy"))
    {
        out.push(CryptoAsset {
            id: format!("cfg:{path}:tf"),
            asset_type: "tls_config".into(),
            path: path.into(),
            line: Some(1),
            algorithm: "RSA".into(),
            family: "RSA".into(),
            purpose: "Key exchange".into(),
            library: None,
            key_size: None,
            confidence: 0.7,
            quantum_posture: "Vulnerable".into(),
            evidence: "Terraform TLS policy".into(),
            rule_id: "TF_TLS".into(),
            snippet: String::new(),
            snippet_start: 0,
            recommendation: "Pin a policy that supports hybrid PQ TLS.".into(),
        });
    }
    out
}

#[cfg(test)]
mod key_tests {
    use super::*;

    #[test]
    fn reads_pkcs8_and_openssh_key_types() {
        assert_eq!(
            key_algorithm(
                "PRIVATE KEY",
                &[0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70]
            ),
            "Ed25519"
        );
        assert_eq!(
            key_algorithm(
                "PRIVATE KEY",
                &[
                    0x30, 0x81, 0x87, 0x02, 0x01, 0x00, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48,
                    0xce, 0x3d, 0x02, 0x01
                ]
            ),
            "ECDSA"
        );
        assert_eq!(
            key_algorithm(
                "PRIVATE KEY",
                &[
                    0x30, 0x82, 0x04, 0xbd, 0x02, 0x01, 0x00, 0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86,
                    0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01
                ]
            ),
            "RSA"
        );
        assert_eq!(
            key_algorithm(
                "OPENSSH PRIVATE KEY",
                b"openssh-key-v1\0....ssh-ed25519...."
            ),
            "Ed25519"
        );
        assert_eq!(key_algorithm("DSA PRIVATE KEY", &[]), "DSA");
        assert_eq!(key_algorithm("PRIVATE KEY", &[0x30, 0x00]), "Unknown");
    }

    #[test]
    fn reports_each_block_at_its_begin_line() {
        let text =
            "// header\n// more\n-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";
        assert_eq!(begin_lines(text), vec![3]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ec_curve_bits_maps_nist_curves() {
        assert_eq!(ec_curve_bits("1.3.132.0.34"), Some(384));
        assert_eq!(ec_curve_bits("1.2.3"), None);
    }

    #[test]
    fn rsa_bits_ignores_der_sign_padding() {
        let mut m = vec![0x00, 0xC0];
        m.extend(std::iter::repeat_n(0x11, 255));
        assert_eq!(rsa_bits(&m), 2048);
        assert_eq!(rsa_bits(&m[1..]), 2048);
        assert_eq!(rsa_bits(&[0x00, 0x00]), 0);
    }

    #[test]
    fn pem_private_key_is_redacted() {
        let pem =
            "-----BEGIN RSA PRIVATE KEY-----\nMIIBOgIBAAJBAK8=\n-----END RSA PRIVATE KEY-----\n";
        let assets = parse_pem("id_rsa.pem", pem);
        assert!(assets.iter().any(|a| a.evidence.contains("redacted")));
        assert!(!assets.iter().any(|a| a.evidence.contains("MIIB")));
    }
}

#[cfg(test)]
mod trust_store_tests {
    use super::*;

    #[test]
    fn a_bundle_of_self_signed_roots_is_one_low_trust_store_asset() {
        let a = parse_pem(
            "libs/Requests-2.0.4/certificates/cacert.pem",
            include_str!("testdata/ca-bundle.pem"),
        );
        assert_eq!(
            a.len(),
            1,
            "one asset for the whole bundle, not one per root"
        );
        assert_eq!(a[0].rule_id, "CERT_TRUST_STORE");
        assert_eq!(a[0].algorithm, "CA trust store");
        assert!(
            a[0].evidence.starts_with("5 root certificates"),
            "{}",
            a[0].evidence
        );
        assert!(
            a[0].evidence.contains("RSA") && a[0].evidence.contains("ECDSA"),
            "{}",
            a[0].evidence
        );
    }

    #[test]
    fn several_leaf_certificates_are_still_reported_one_by_one() {
        let a = parse_pem("deploy/certs.pem", include_str!("testdata/leaves.pem"));
        assert_eq!(a.len(), 4);
        assert!(a
            .iter()
            .all(|x| x.rule_id == "CERT_PEM_FILE" && x.algorithm == "RSA-2048"));
    }
}
