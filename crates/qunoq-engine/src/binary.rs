//! Compiled binaries (ELF, Mach-O, PE): which crypto libraries they link or embed, and which algorithms
//! their symbols show they use.
//!
//! Everything here is read-only and static: the binary is parsed, never executed.

use crate::model::CryptoAsset;
use goblin::Object;
use qunoq_rules::{family_of, risk_of};
use regex::bytes::Regex;
use std::collections::BTreeMap;
use std::sync::OnceLock;

/// Largest binary we parse. Bigger files are skipped, like oversized text files.
pub const MAX_BINARY_BYTES: u64 = 256 * 1024 * 1024;

/// True for ELF, Mach-O (thin and fat) and PE files. Java class files share the fat Mach-O magic and are excluded.
pub fn is_executable(bytes: &[u8]) -> bool {
    if bytes.len() < 64 {
        return false;
    }
    match &bytes[..4] {
        [0x7f, b'E', b'L', b'F'] => true,
        [0xfe, 0xed, 0xfa, 0xce]
        | [0xce, 0xfa, 0xed, 0xfe]
        | [0xfe, 0xed, 0xfa, 0xcf]
        | [0xcf, 0xfa, 0xed, 0xfe] => true,
        // Fat Mach-O: a small architecture count. A Java class file has its (large) version number here.
        [0xca, 0xfe, 0xba, 0xbe] => {
            u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]) < 20
        }
        [b'M', b'Z', ..] => {
            let off =
                u32::from_le_bytes([bytes[0x3c], bytes[0x3d], bytes[0x3e], bytes[0x3f]]) as usize;
            bytes.get(off..off + 4) == Some(b"PE\0\0")
        }
        _ => false,
    }
}

/// Linked library name fragment → (display name, quantum note).
const LINKED_LIBS: &[(&str, &str)] = &[
    ("libcrypto", "OpenSSL libcrypto"),
    ("libssl", "OpenSSL libssl"),
    ("libgnutls", "GnuTLS"),
    ("libnss3", "Mozilla NSS"),
    ("libmbedcrypto", "Mbed TLS"),
    ("libmbedtls", "Mbed TLS"),
    ("libwolfssl", "wolfSSL"),
    ("libsodium", "libsodium"),
    ("libgcrypt", "Libgcrypt"),
    ("libnettle", "Nettle"),
    ("libhogweed", "Nettle"),
    ("bcrypt.dll", "Windows CNG (bcrypt.dll)"),
    ("ncrypt.dll", "Windows CNG (ncrypt.dll)"),
    ("crypt32.dll", "Windows CryptoAPI (crypt32.dll)"),
    ("security.framework", "Apple Security framework"),
    ("cryptokit", "Apple CryptoKit"),
    ("liboqs", "liboqs (Open Quantum Safe)"),
];

/// Imported or defined symbol → algorithm it shows the binary uses.
const SYMBOLS: &[(&str, &str)] = &[
    ("RSA_generate_key_ex", "RSA"),
    ("RSA_generate_key", "RSA"),
    ("RSA_public_encrypt", "RSA"),
    ("RSA_private_decrypt", "RSA"),
    ("RSA_sign", "RSA"),
    ("RSA_verify", "RSA"),
    ("EVP_PKEY_CTX_set_rsa_keygen_bits", "RSA"),
    ("EC_KEY_generate_key", "ECDSA"),
    ("ECDSA_sign", "ECDSA"),
    ("ECDSA_do_sign", "ECDSA"),
    ("ECDSA_verify", "ECDSA"),
    ("ECDH_compute_key", "ECDH"),
    ("DH_generate_key", "DH"),
    ("DH_compute_key", "DH"),
    ("DSA_generate_key", "DSA"),
    ("DSA_sign", "DSA"),
    ("MD5_Init", "MD5"),
    ("MD5_Update", "MD5"),
    ("SHA1_Init", "SHA-1"),
    ("SHA1_Update", "SHA-1"),
    ("DES_ecb_encrypt", "3DES"),
    ("DES_ede3_cbc_encrypt", "3DES"),
    ("DES_set_key", "3DES"),
    ("RC4_set_key", "RC4"),
    ("mbedtls_rsa_gen_key", "RSA"),
    ("mbedtls_ecdsa_sign", "ECDSA"),
    ("mbedtls_ecdh_compute_shared", "ECDH"),
    ("gnutls_x509_privkey_generate", "RSA"),
    ("wc_MakeRsaKey", "RSA"),
    ("wc_ecc_make_key", "ECDSA"),
    ("crypto_sign_ed25519", "Ed25519"),
    ("crypto_box_keypair", "X25519"),
    ("crypto_kx_keypair", "X25519"),
    ("CryptGenKey", "RSA"),
    ("CCCrypt", "AES"),
    ("OQS_KEM_new", "ML-KEM-768"),
    ("OQS_SIG_new", "ML-DSA-65"),
];

/// Go standard-library packages → algorithm. Function names stay in Go binaries even when stripped.
const GO_PACKAGES: &[(&str, &str)] = &[
    ("crypto/rsa.", "RSA"),
    ("crypto/ecdsa.", "ECDSA"),
    ("crypto/ecdh.", "ECDH"),
    ("crypto/ed25519.", "Ed25519"),
    ("crypto/dsa.", "DSA"),
    ("crypto/des.", "3DES"),
    ("crypto/rc4.", "RC4"),
    ("crypto/md5.", "MD5"),
    ("crypto/sha1.", "SHA-1"),
    ("crypto/mlkem.", "ML-KEM-768"),
];

fn openssl_banner() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(OpenSSL|LibreSSL) (\d+\.\d+\.\d+[a-z]?)(?:[- ][\w.-]+)?  ?\d{1,2} [A-Z][a-z]{2} \d{4}|(mbed TLS|Mbed TLS) (\d+\.\d+\.\d+)|(BoringSSL)|(wolfSSL) (\d+\.\d+\.\d+)")
            .unwrap()
    })
}

fn go_version() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"go1\.(\d+)(?:\.\d+)?").unwrap())
}

fn rust_crate() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?:index\.crates\.io|github\.com)-[0-9a-f]{6,}[/\\]([a-z0-9_-]+?)-(\d+\.\d+\.\d+)[/\\]").unwrap()
    })
}

#[allow(clippy::too_many_arguments)]
fn asset(
    path: &str,
    rule: &str,
    algorithm: &str,
    purpose: &str,
    library: Option<&str>,
    confidence: f64,
    evidence: String,
    recommendation: String,
) -> CryptoAsset {
    CryptoAsset {
        id: format!("{rule}:{path}:{algorithm}:{}", library.unwrap_or("")),
        asset_type: "binary".into(),
        path: path.into(),
        line: None,
        algorithm: algorithm.into(),
        family: family_of(algorithm).into(),
        purpose: purpose.into(),
        library: library.map(str::to_string),
        key_size: None,
        confidence,
        quantum_posture: risk_of(algorithm).into(),
        evidence: evidence.chars().take(240).collect(),
        rule_id: rule.into(),
        recommendation,
        snippet: String::new(),
        snippet_start: 0,
    }
}

fn purpose_of(algo: &str) -> &'static str {
    match family_of(algo) {
        "RSA" | "ECDSA" | "EdDSA" | "DSA" | "ML-DSA" => "Digital signature",
        "ECDH" | "DH" | "ML-KEM" | "Hybrid PQC" => "Key exchange",
        "MD5" | "SHA-1" | "SHA-2" | "SHA-3" => "Hashing",
        _ => "Data encryption",
    }
}

fn recommendation_for(algo: &str) -> String {
    match family_of(algo) {
        "RSA" | "ECDSA" | "EdDSA" | "DSA" => "Plan the move to ML-DSA (FIPS 204) for signatures, or a hybrid while ecosystems catch up.".into(),
        "ECDH" | "DH" => "Move key exchange to the X25519MLKEM768 hybrid (ML-KEM, FIPS 203).".into(),
        "MD5" | "SHA-1" => format!("{algo} is broken today. Use SHA-256 or SHA-3."),
        "3DES" | "RC4" => format!("{algo} is broken today. Use AES-256-GCM."),
        "ML-KEM" | "ML-DSA" | "Hybrid PQC" => "Post-quantum algorithm in use. Keep it current.".into(),
        _ => "Review for post-quantum readiness.".into(),
    }
}

/// Is this OpenSSL version past end of life, and does it ship ML-KEM natively (3.5+)?
fn openssl_status(version: &str) -> (bool, bool) {
    let mut it = version.split('.').map(|p| {
        p.trim_end_matches(|c: char| c.is_ascii_alphabetic())
            .parse::<u32>()
            .unwrap_or(0)
    });
    let (major, minor) = (it.next().unwrap_or(0), it.next().unwrap_or(0));
    let eol = major < 3 || (major == 3 && minor == 1);
    let pqc = major > 3 || (major == 3 && minor >= 5);
    (eol, pqc)
}

/// OpenSSL version from a shared-object name: libcrypto.so.1.1, libssl.so.3, libcrypto-1_1-x64.dll, libcrypto.3.dylib.
fn openssl_version_from_soname(lib: &str) -> Option<String> {
    let l = lib.to_ascii_lowercase();
    if !(l.contains("libcrypto") || l.contains("libssl")) {
        return None;
    }
    if l.contains(".so.1.0") || l.contains("1_0") || l.contains(".1.0.") {
        return Some("1.0".into());
    }
    if l.contains(".so.1.1") || l.contains("1_1") || l.contains(".1.1.") {
        return Some("1.1".into());
    }
    if l.contains(".so.3") || l.contains("-3") || l.contains(".3.") {
        return Some("3".into());
    }
    None
}

struct Parsed {
    libraries: Vec<String>,
    symbols: Vec<String>,
}

fn parse(bytes: &[u8]) -> Option<Parsed> {
    let mut libraries = Vec::new();
    let mut symbols = Vec::new();
    match Object::parse(bytes).ok()? {
        Object::Elf(elf) => {
            libraries.extend(elf.libraries.iter().map(|s| s.to_string()));
            for sym in elf.dynsyms.iter() {
                if let Some(n) = elf.dynstrtab.get_at(sym.st_name) {
                    symbols.push(n.to_string());
                }
            }
            for sym in elf.syms.iter() {
                if let Some(n) = elf.strtab.get_at(sym.st_name) {
                    symbols.push(n.to_string());
                }
            }
        }
        Object::Mach(goblin::mach::Mach::Binary(m)) => {
            libraries.extend(m.libs.iter().map(|s| s.to_string()));
            if let Ok(imports) = m.imports() {
                symbols.extend(
                    imports
                        .iter()
                        .map(|i| i.name.trim_start_matches('_').to_string()),
                );
            }
            for (name, _) in m.symbols().flatten() {
                symbols.push(name.trim_start_matches('_').to_string());
            }
        }
        Object::Mach(goblin::mach::Mach::Fat(fat)) => {
            for arch in fat.into_iter().flatten() {
                if let goblin::mach::SingleArch::MachO(m) = arch {
                    libraries.extend(m.libs.iter().map(|s| s.to_string()));
                    if let Ok(imports) = m.imports() {
                        symbols.extend(
                            imports
                                .iter()
                                .map(|i| i.name.trim_start_matches('_').to_string()),
                        );
                    }
                    break;
                }
            }
        }
        Object::PE(pe) => {
            libraries.extend(pe.libraries.iter().map(|s| s.to_string()));
            symbols.extend(pe.imports.iter().map(|i| i.name.to_string()));
            symbols.extend(pe.exports.iter().filter_map(|e| e.name.map(str::to_string)));
        }
        _ => return None,
    }
    libraries.sort();
    libraries.dedup();
    Some(Parsed { libraries, symbols })
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

/// Analyze one executable. `path` is the display path relative to the scan root.
pub fn analyze(path: &str, bytes: &[u8]) -> Vec<CryptoAsset> {
    let mut out = analyze_all(path, bytes);
    // One finding per rule and algorithm per binary: libssl.so.1.1 and libcrypto.so.1.1 are one old OpenSSL.
    let mut seen = std::collections::HashSet::new();
    out.retain(|a| seen.insert((a.rule_id.clone(), a.algorithm.clone())));
    out
}

fn analyze_all(path: &str, bytes: &[u8]) -> Vec<CryptoAsset> {
    let mut out = Vec::new();
    let parsed = parse(bytes).unwrap_or(Parsed {
        libraries: Vec::new(),
        symbols: Vec::new(),
    });

    // 1. Dynamically linked crypto libraries.
    for lib in &parsed.libraries {
        let l = lib.to_ascii_lowercase();
        let Some((_, name)) = LINKED_LIBS.iter().find(|(frag, _)| l.contains(frag)) else {
            continue;
        };
        if let Some(v) = openssl_version_from_soname(lib) {
            let (eol, _) = openssl_status(&v);
            if eol {
                out.push(asset(
                    path,
                    "BIN_EOL_CRYPTO_LIB",
                    &format!("OpenSSL {v} (end of life)"),
                    "Library",
                    Some(lib),
                    0.9,
                    format!("links {lib}"),
                    "OpenSSL 1.x gets no security fixes and has no post-quantum algorithms. Rebuild against OpenSSL 3.5 or later, which ships ML-KEM and ML-DSA.".into(),
                ));
                continue;
            }
        }
        out.push(asset(
            path,
            "BIN_LINKED_LIB",
            name,
            "Library",
            Some(lib),
            0.9,
            format!("links {lib}"),
            format!("{name} is linked. Check that the version in production supports hybrid post-quantum key exchange."),
        ));
    }

    // 2. Statically embedded library versions.
    let mut seen_banner = std::collections::HashSet::new();
    for c in openssl_banner().captures_iter(bytes) {
        let (name, version) = if let (Some(n), Some(v)) = (c.get(1), c.get(2)) {
            (
                String::from_utf8_lossy(n.as_bytes()).to_string(),
                Some(String::from_utf8_lossy(v.as_bytes()).to_string()),
            )
        } else if let (Some(_), Some(v)) = (c.get(3), c.get(4)) {
            (
                "Mbed TLS".to_string(),
                Some(String::from_utf8_lossy(v.as_bytes()).to_string()),
            )
        } else if c.get(5).is_some() {
            ("BoringSSL".to_string(), None)
        } else if let Some(v) = c.get(7) {
            (
                "wolfSSL".to_string(),
                Some(String::from_utf8_lossy(v.as_bytes()).to_string()),
            )
        } else {
            continue;
        };
        let label = match &version {
            Some(v) => format!("{name} {v}"),
            None => name.clone(),
        };
        if !seen_banner.insert(label.clone()) {
            continue;
        }
        if name == "OpenSSL" {
            let (eol, pqc) = openssl_status(version.as_deref().unwrap_or("0"));
            if eol {
                out.push(asset(path, "BIN_EOL_CRYPTO_LIB", &format!("{label} (end of life)"), "Library", Some("OpenSSL"), 0.95, format!("embedded version string: {label}"),
                    "This OpenSSL is past end of life and has no post-quantum algorithms. Upgrade to OpenSSL 3.5 or later.".into()));
                continue;
            }
            out.push(asset(path, "BIN_EMBEDDED_LIB", &label, "Library", Some("OpenSSL"), 0.95, format!("embedded version string: {label}"),
                if pqc { "OpenSSL 3.5+ ships ML-KEM and ML-DSA. Make sure the X25519MLKEM768 group is enabled.".into() }
                else { "OpenSSL before 3.5 has no native ML-KEM. Upgrade to 3.5 or later for hybrid key exchange.".into() }));
        } else {
            out.push(asset(
                path,
                "BIN_EMBEDDED_LIB",
                &label,
                "Library",
                Some(&name),
                0.9,
                format!("embedded version string: {label}"),
                format!("{name} is compiled in. Check its post-quantum support and upgrade path."),
            ));
        }
    }

    // 3. Algorithms from symbols (C libraries, CNG, CommonCrypto, liboqs).
    let mut algos: BTreeMap<String, String> = BTreeMap::new();
    for s in &parsed.symbols {
        if let Some((sym, algo)) = SYMBOLS.iter().find(|(sym, _)| s == sym) {
            algos
                .entry((*algo).to_string())
                .or_insert_with(|| format!("symbol {sym}"));
        }
    }

    // 4. Go binaries: standard-library crypto packages and Go version.
    if contains(bytes, b"\xff Go buildinf:") || parsed.symbols.iter().any(|s| s == "runtime.main") {
        // crypto/tls and crypto/x509 import RSA, ECDSA, Ed25519, DSA, DES, RC4, MD5 and SHA-1 themselves, so in
        // a binary with the standard TLS stack those packages say nothing about what the program chose to use.
        // They are listed as inventory (below the finding threshold); the TLS stack gets its own verdict.
        let std_tls = contains(bytes, b"crypto/tls.") || contains(bytes, b"crypto/x509.");
        for (pkg, algo) in GO_PACKAGES {
            if !contains(bytes, pkg.as_bytes()) {
                continue;
            }
            if std_tls && *algo != "ML-KEM-768" {
                let name = pkg.trim_end_matches('.');
                out.push(asset(path, "BIN_GO_STDLIB", algo, purpose_of(algo), Some(name), 0.5,
                    format!("Go package {name}, linked by the standard TLS/X.509 stack"),
                    "Part of Go's standard TLS and certificate code. Track the TLS stack verdict instead.".into()));
                continue;
            }
            algos
                .entry((*algo).to_string())
                .or_insert_with(|| format!("Go package {}", pkg.trim_end_matches('.')));
        }
        if contains(bytes, b"crypto/tls.") {
            if let Some(m) = go_version().captures(bytes).and_then(|c| c.get(1)) {
                let minor: u32 = String::from_utf8_lossy(m.as_bytes()).parse().unwrap_or(0);
                let v = format!("go1.{minor}");
                let (algo, rec) = if minor >= 24 {
                    ("X25519MLKEM768", format!("{v} crypto/tls offers X25519MLKEM768 by default. Keep it enabled (GODEBUG tlsmlkem=1)."))
                } else {
                    ("ECDH", format!("{v} crypto/tls has no post-quantum key exchange. Rebuild with Go 1.24 or later to get X25519MLKEM768 by default."))
                };
                out.push(asset(
                    path,
                    "BIN_GO_TLS",
                    algo,
                    "Key exchange",
                    Some("crypto/tls"),
                    0.85,
                    format!("Go TLS stack built with {v}"),
                    rec,
                ));
            }
        }
    }

    // 5. Rust binaries: crate names in panic locations, resolved through the dependency catalog.
    let mut crates = std::collections::BTreeSet::new();
    for c in rust_crate().captures_iter(bytes) {
        let name = String::from_utf8_lossy(&c[1]).to_string();
        let version = String::from_utf8_lossy(&c[2]).to_string();
        if crates.insert(name.clone()) {
            if let Some(mut a) = crate::deps::resolve(
                path,
                0,
                "cargo",
                &name,
                &format!("{name} {version} compiled in"),
            ) {
                a.id = format!("BIN_RUST_CRATE:{path}:{name}");
                a.rule_id = "BIN_RUST_CRATE".into();
                a.asset_type = "binary".into();
                a.line = None;
                out.push(a);
            }
        }
    }

    for (algo, evidence) in algos {
        let rec = recommendation_for(&algo);
        out.push(asset(
            path,
            "BIN_SYMBOL",
            &algo,
            purpose_of(&algo),
            None,
            0.8,
            evidence,
            rec,
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn magic() {
        let mut elf = vec![0u8; 64];
        elf[..4].copy_from_slice(b"\x7fELF");
        assert!(is_executable(&elf));
        let mut class = vec![0u8; 64];
        class[..8].copy_from_slice(&[0xca, 0xfe, 0xba, 0xbe, 0, 0, 0, 61]);
        assert!(!is_executable(&class));
        assert!(!is_executable(b"#!/bin/sh\necho hi\n"));
    }

    #[test]
    fn openssl_versions() {
        assert_eq!(openssl_status("1.1.1w"), (true, false));
        assert_eq!(openssl_status("3.0.13"), (false, false));
        assert_eq!(openssl_status("3.5.0"), (false, true));
        assert_eq!(
            openssl_version_from_soname("libcrypto.so.1.1").as_deref(),
            Some("1.1")
        );
        assert_eq!(
            openssl_version_from_soname("libssl.so.3").as_deref(),
            Some("3")
        );
        assert_eq!(
            openssl_version_from_soname("libcrypto-1_1-x64.dll").as_deref(),
            Some("1.1")
        );
    }

    #[test]
    fn embedded_banner_in_unparseable_blob() {
        let mut b = vec![0u8; 128];
        b.extend_from_slice(b"\0OpenSSL 1.0.2k-fips  26 Jan 2017\0");
        let out = analyze("app.bin", &b);
        assert!(
            out.iter()
                .any(|a| a.rule_id == "BIN_EOL_CRYPTO_LIB" && a.algorithm.contains("1.0.2k")),
            "{out:?}"
        );
    }

    #[test]
    fn scans_own_test_binary() {
        // The test binary itself is a real executable for this platform: it must parse without panicking.
        let exe = std::env::current_exe().unwrap();
        let bytes = std::fs::read(exe).unwrap();
        assert!(is_executable(&bytes));
        let _ = analyze("self", &bytes);
    }
}
