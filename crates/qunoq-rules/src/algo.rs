//! Algorithm knowledge base: name normalisation, family, posture, weakness.
//!
//! Posture vocabulary (part of the JSON output; keep it stable):
//! - `Vulnerable`: broken by Shor's algorithm (RSA, DH, ECC, DSA, EdDSA). Needs PQC migration.
//! - `PQC`: already post-quantum (ML-KEM, ML-DSA, SLH-DSA, hybrids).
//! - `Safe`: no known quantum or classical problem at the stated parameters.
//! - `Investigate`: not a quantum issue, but needs a human. This is where classically
//!   weak or broken primitives land (MD5, SHA-1, DES/3DES, RC4, ECB, SSL/old TLS,
//!   `alg=none`, low KDF cost, weak RNG): "quantum vulnerable" would misstate the
//!   problem, since they are already broken today. `is_weak` / `is_classically_broken`
//!   carry the weakness bit so scoring and findings still treat them as high priority.

/// NIST-aligned algorithm knowledge used by scoring and recommendations.
#[derive(Debug, Clone)]
pub struct AlgoInfo {
    pub family: &'static str,
    pub risk: &'static str,
    pub weak_classically: bool,
    pub replacement_kem: &'static str,
    pub replacement_sig: &'static str,
    pub nist: &'static str,
}

pub fn family_of(algo: &str) -> &'static str {
    let a = algo;
    if a.starts_with("X25519MLKEM")
        || a.contains("hybrid")
        || a.contains("MLKEM") && (a.contains("X25519") || a.starts_with("SecP"))
    {
        return "Hybrid PQC";
    }
    if a.starts_with("ML-KEM") {
        return "ML-KEM";
    }
    if a.starts_with("ML-DSA") {
        return "ML-DSA";
    }
    if a.starts_with("SLH-DSA") {
        return "SLH-DSA";
    }
    // HMAC-MD5 is judged by its hash, not by the (sound) HMAC construction.
    if a.starts_with("HMAC-MD5") {
        return "MD5";
    }
    if a.starts_with("RSA") {
        return "RSA";
    }
    // BIP-340 Schnorr is an elliptic-curve signature like ECDSA: same quantum exposure, same ML-DSA replacement.
    if a.starts_with("ECDSA") || a.starts_with("Schnorr") {
        return "ECDSA";
    }
    if a.starts_with("ECDH") || a.starts_with("X25519") || a.starts_with("X448") {
        return "ECDH";
    }
    if a.starts_with("DH") || a.starts_with("FFDHE") {
        return "DH";
    }
    if a.starts_with("Ed25519") || a.starts_with("Ed448") {
        return "EdDSA";
    }
    if a.starts_with("DSA") {
        return "DSA";
    }
    if a.starts_with("AES") {
        return "AES";
    }
    if a.starts_with("ChaCha") {
        return "ChaCha20";
    }
    if a.starts_with("3DES") || a.starts_with("DES") {
        return "3DES";
    }
    if a.starts_with("RC4") {
        return "RC4";
    }
    if a.starts_with("RC2") {
        return "RC2";
    }
    if a.starts_with("SHA-1") {
        return "SHA-1";
    }
    if a.starts_with("MD5") {
        return "MD5";
    }
    if a.starts_with("SHAKE") || a.starts_with("SHA3") || a.starts_with("SHA-3-") {
        return "SHA-3";
    }
    if a.starts_with("SHA") {
        return "SHA-2";
    }
    if a.starts_with("HMAC") {
        return "HMAC";
    }
    if a == "bcrypt" {
        return "bcrypt";
    }
    if a.starts_with("TLS1.") || a.starts_with("SSL") {
        return "Legacy TLS";
    }
    "Unknown"
}

/// Weak by classical cryptanalysis or misuse, independent of quantum computers.
pub fn is_classically_broken(algo: &str) -> bool {
    matches!(
        family_of(algo),
        "3DES" | "SHA-1" | "MD5" | "RC4" | "RC2" | "Legacy TLS"
    ) || algo.contains("ECB")
        || algo.contains("low-")
        || algo.contains("JWT-none")
        || algo.contains("Insecure-")
        || algo.contains("mcrypt")
}

pub fn risk_of(algo: &str) -> &'static str {
    if is_classically_broken(algo) {
        return "Investigate";
    }
    match family_of(algo) {
        "RSA" | "ECDSA" | "ECDH" | "DH" | "EdDSA" | "DSA" => "Vulnerable",
        "AES" | "ChaCha20" | "SHA-2" | "SHA-3" | "HMAC" | "bcrypt" => "Safe",
        "ML-KEM" | "ML-DSA" | "SLH-DSA" | "Hybrid PQC" => "PQC",
        _ => "Investigate",
    }
}

pub fn is_weak(algo: &str) -> bool {
    is_classically_broken(algo)
        || family_of(algo) == "DSA"
        || algo.contains("RSA-1024")
        || algo.contains("DH-1024")
}

pub fn target_algo(usage: &str, family: &str) -> &'static str {
    match usage {
        "Key exchange" => "X25519MLKEM768",
        "SSH" => "mlkem768x25519-sha256",
        "VPN" => "ML-KEM-768",
        "Code signing" => "ML-DSA-87",
        "Certificate" | "Digital signature" | "Authentication" => "ML-DSA-65",
        "Data encryption" if matches!(family, "RSA" | "DH" | "ECDH") => "ML-KEM-1024",
        "Data encryption" => "AES-256-GCM",
        "Hashing" => "SHA-384",
        "Library" if family == "SHA-1" => "SHA-256",
        "Library" => "ML-KEM-768",
        _ => "ML-KEM-768",
    }
}

fn curve_name(bits: &str) -> String {
    format!("ECDSA-P{bits}")
}

/// Map a raw captured token (JWT alg, JCA name, OpenSSL constant, protocol constant ...)
/// to a name `family_of` understands. `None` means "unrecognised, keep the rule default".
pub fn normalize_algorithm(raw: &str) -> Option<String> {
    let l = raw.trim().to_ascii_lowercase();
    if l.is_empty() {
        return None;
    }
    // Protocols first: "tlsv1" and "ssl3_version" must not fall through to hash/cipher checks.
    if l.contains("ssl") {
        return Some(if l.contains('2') { "SSL2.0" } else { "SSL3.0" }.into());
    }
    if l.starts_with("tls") || l.contains("versiontls") {
        let v11 = l.contains("1.1") || l.contains("1_1") || l.contains("11");
        return Some(if v11 { "TLS1.1" } else { "TLS1.0" }.into());
    }
    match l.as_str() {
        "rs256" | "rs384" | "rs512" | "ps256" | "ps384" | "ps512" => return Some("RSA".into()),
        "es256" => return Some(curve_name("256")),
        "es384" => return Some(curve_name("384")),
        "es512" => return Some(curve_name("521")),
        "es256k" | "secp256k1" => return Some("ECDSA-secp256k1".into()),
        "hs256" => return Some("HMAC-SHA256".into()),
        "hs384" => return Some("HMAC-SHA384".into()),
        "hs512" => return Some("HMAC-SHA512".into()),
        "none" => return Some("JWT-none".into()),
        "p256" => return Some(curve_name("256")),
        "p384" => return Some(curve_name("384")),
        "p521" => return Some(curve_name("521")),
        "ec" => return Some("ECDSA".into()),
        "ed25519" | "ssh-ed25519" => return Some("Ed25519".into()),
        "ed448" => return Some("Ed448".into()),
        "x25519" => return Some("X25519".into()),
        "x448" => return Some("X448".into()),
        "eddsa" => return Some("Ed25519".into()),
        "mldsa44" => return Some("ML-DSA-44".into()),
        "mldsa65" => return Some("ML-DSA-65".into()),
        "mldsa87" => return Some("ML-DSA-87".into()),
        // Go's crypto/tls names for key exchange groups.
        "x25519mlkem768" => return Some("X25519MLKEM768".into()),
        "secp256r1mlkem768" => return Some("SecP256r1MLKEM768".into()),
        "secp384r1mlkem1024" => return Some("SecP384r1MLKEM1024".into()),
        "curvep256" => return Some("ECDH-P256".into()),
        "curvep384" => return Some("ECDH-P384".into()),
        "curvep521" => return Some("ECDH-P521".into()),
        "xdh" => return Some("X25519".into()),
        "diffiehellman" => return Some("DH".into()),
        "arcfour" => return Some("RC4".into()),
        "ssh-rsa" => return Some("RSA".into()),
        "ecdsa-sha2-nistp256" => return Some(curve_name("256")),
        "ecdsa-sha2-nistp384" => return Some(curve_name("384")),
        "ecdsa-sha2-nistp521" => return Some(curve_name("521")),
        _ => {}
    }
    // JCA / x509 signature names: the hash decides weakness, else the key algorithm.
    if let Some(idx) = l.find("with") {
        let (hash, pk) = (&l[..idx], &l[idx + 4..]);
        if hash.contains("md5") {
            return Some("MD5".into());
        }
        if hash.contains("sha1") {
            return Some("SHA-1".into());
        }
        if pk.contains("sha1") {
            return Some("SHA-1".into());
        }
        return match pk {
            "rsa" => Some("RSA".into()),
            "ecdsa" => Some("ECDSA".into()),
            "dsa" => Some("DSA".into()),
            _ => None,
        };
    }
    if l.starts_with("des-ede") || l.starts_with("desede") || l == "3des" || l == "tripledes" {
        return Some("3DES".into());
    }
    if l.starts_with("des") {
        return Some("DES".into());
    }
    if l.starts_with("rc4") || l.starts_with("arc4") {
        return Some("RC4".into());
    }
    if l.starts_with("rc2") {
        return Some("RC2".into());
    }
    if l.starts_with("aes") {
        return Some(l.to_ascii_uppercase());
    }
    if l == "md5" {
        return Some("MD5".into());
    }
    if l == "sha1" || l == "sha-1" {
        return Some("SHA-1".into());
    }
    if l.starts_with("rsa") {
        return Some("RSA".into());
    }
    if l.starts_with("ecdsa") {
        return Some("ECDSA".into());
    }
    if l.starts_with("ecdh") {
        return Some("ECDH".into());
    }
    if l == "dsa" {
        return Some("DSA".into());
    }
    if l == "dh" {
        return Some("DH".into());
    }
    None
}

/// Key size in bits from a captured token: a number ("2048") or a named EC curve.
pub fn key_bits_from(raw: &str) -> Option<u32> {
    let t = raw.trim();
    if let Ok(n) = t.parse::<u32>() {
        return (n > 0).then_some(n);
    }
    let l = t.to_ascii_lowercase();
    for (needle, bits) in [("256", 256), ("384", 384), ("521", 521), ("224", 224)] {
        if l.contains(needle) {
            return Some(bits);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn family_and_risk() {
        assert_eq!(family_of("RSA-2048"), "RSA");
        assert_eq!(risk_of("RSA-2048"), "Vulnerable");
        assert_eq!(risk_of("X25519MLKEM768"), "PQC");
        assert_eq!(risk_of("AES-256-GCM"), "Safe");
        assert!(is_weak("SHA-1"));
        assert_eq!(target_algo("Key exchange", "RSA"), "X25519MLKEM768");
        assert_eq!(target_algo("Code signing", "RSA"), "ML-DSA-87");
    }

    #[test]
    fn broken_primitives_are_not_quantum_vulnerable() {
        for a in [
            "MD5",
            "SHA-1",
            "DES",
            "3DES",
            "RC4",
            "RC2",
            "AES-128-ECB",
            "TLS1.0",
            "TLS1.1",
            "SSL3.0",
            "SSL2.0",
            "HMAC-MD5",
            "JWT-none",
            "PBKDF2-low-iterations",
            "bcrypt-low-cost",
            "Insecure-RNG",
            "mcrypt",
        ] {
            assert_eq!(risk_of(a), "Investigate", "{a}");
            assert!(is_weak(a), "{a}");
        }
    }

    #[test]
    fn sound_algorithms_keep_their_posture() {
        assert_eq!(risk_of("AES-128-CBC"), "Safe");
        assert_eq!(risk_of("HMAC-SHA256"), "Safe");
        assert_eq!(risk_of("ECDSA-P256"), "Vulnerable");
        assert_eq!(risk_of("Ed25519"), "Vulnerable");
        assert_eq!(risk_of("DSA"), "Vulnerable");
        assert!(is_weak("DSA"));
        assert_eq!(risk_of("ML-DSA-65"), "PQC");
        assert!(!is_weak("RSA-2048"));
        assert!(is_weak("RSA-1024"));
    }

    #[test]
    fn families() {
        assert_eq!(family_of("DES"), "3DES");
        assert_eq!(family_of("3DES"), "3DES");
        assert_eq!(family_of("RC4"), "RC4");
        assert_eq!(family_of("SHA-1"), "SHA-1");
        assert_eq!(family_of("SHA-256"), "SHA-2");
        assert_eq!(family_of("SHAKE256"), "SHA-3");
        assert_eq!(family_of("SecP384r1MLKEM1024"), "Hybrid PQC");
        assert_eq!(risk_of("SecP256r1MLKEM768"), "PQC");
        assert_eq!(risk_of("SHAKE256"), "Safe");
        assert_eq!(risk_of("bcrypt"), "Safe");
        assert_eq!(risk_of("bcrypt-low-cost"), "Investigate");
        assert_eq!(risk_of("ECDH-P256"), "Vulnerable");
        assert_eq!(family_of("MD5"), "MD5");
        assert_eq!(family_of("HMAC-MD5"), "MD5");
        assert_eq!(family_of("TLS1.0"), "Legacy TLS");
        assert_eq!(family_of("SSL3.0"), "Legacy TLS");
        assert_eq!(family_of("TLS"), "Unknown");
        assert_eq!(family_of("AES-128-ECB"), "AES");
    }

    #[test]
    fn normalizes_tokens() {
        let n = |s: &str| normalize_algorithm(s).unwrap_or_default();
        assert_eq!(n("RS256"), "RSA");
        assert_eq!(n("PS384"), "RSA");
        assert_eq!(n("ES256"), "ECDSA-P256");
        assert_eq!(n("ES512"), "ECDSA-P521");
        assert_eq!(n("ES256K"), "ECDSA-secp256k1");
        assert_eq!(n("HS256"), "HMAC-SHA256");
        assert_eq!(n("none"), "JWT-none");
        assert_eq!(n("md5"), "MD5");
        assert_eq!(n("SHA1"), "SHA-1");
        assert_eq!(n("SHA-1"), "SHA-1");
        assert_eq!(n("des-ede3"), "3DES");
        assert_eq!(n("des-ede3-cbc"), "3DES");
        assert_eq!(n("DESede"), "3DES");
        assert_eq!(n("des-ecb"), "DES");
        assert_eq!(n("rc4"), "RC4");
        assert_eq!(n("aes-128-ecb"), "AES-128-ECB");
        assert_eq!(n("TLSv1"), "TLS1.0");
        assert_eq!(n("TLSv1.1"), "TLS1.1");
        assert_eq!(n("TLSv1_1"), "TLS1.1");
        assert_eq!(n("TLS1_1_VERSION"), "TLS1.1");
        assert_eq!(n("TLS1_VERSION"), "TLS1.0");
        assert_eq!(n("VersionTLS10"), "TLS1.0");
        assert_eq!(n("Tls11"), "TLS1.1");
        assert_eq!(n("Tls"), "TLS1.0");
        assert_eq!(n("SSLv3"), "SSL3.0");
        assert_eq!(n("SSL3_VERSION"), "SSL3.0");
        assert_eq!(n("VersionSSL30"), "SSL3.0");
        assert_eq!(n("Ssl2"), "SSL2.0");
        assert_eq!(n("SHA256withRSA"), "RSA");
        assert_eq!(n("SHA384withECDSA"), "ECDSA");
        assert_eq!(n("MD5withRSA"), "MD5");
        assert_eq!(n("SHA1WithRSA"), "SHA-1");
        assert_eq!(n("DSAWithSHA1"), "SHA-1");
        assert_eq!(n("ssh-ed25519"), "Ed25519");
        assert_eq!(n("ecdsa-sha2-nistp384"), "ECDSA-P384");
        assert_eq!(n("RSASSA-PKCS1-v1_5"), "RSA");
        assert_eq!(n("RSA-OAEP"), "RSA");
        assert_eq!(n("EC"), "ECDSA");
        assert!(normalize_algorithm("   ").is_none());
        assert!(normalize_algorithm("frobnicate").is_none());
    }

    #[test]
    fn key_bits() {
        assert_eq!(key_bits_from("2048"), Some(2048));
        assert_eq!(key_bits_from("0"), None);
        assert_eq!(key_bits_from("prime256v1"), Some(256));
        assert_eq!(key_bits_from("secp384r1"), Some(384));
        assert_eq!(key_bits_from("P-521"), Some(521));
        assert_eq!(key_bits_from("weird"), None);
    }
}
