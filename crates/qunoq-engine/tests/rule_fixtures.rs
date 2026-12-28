//! End-to-end rule checks through `detect_in_file`: every extended rule's fixtures must behave
//! the same through the real engine (path routing, per-rule gate, capture handling) as they
//! do against the bare regex, plus a per-file time budget on adversarial input.

use std::fs;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use qunoq_engine::detect::detect_in_file;
use qunoq_rules::RULES;

fn path_for(lang: &str) -> &'static str {
    match lang {
        "js" => "src/a.js",
        "ts" => "src/a.ts",
        "c" => "src/a.c",
        "cpp" => "src/a.cpp",
        "java" => "src/A.java",
        "kotlin" => "src/A.kt",
        "python" => "src/a.py",
        "go" => "src/a.go",
        "rust" => "src/a.rs",
        "csharp" => "src/A.cs",
        "php" => "src/a.php",
        "ruby" => "lib/a.rb",
        "swift" => "Sources/a.swift",
        "shell" => "scripts/a.sh",
        "ssh" => "home/.ssh/authorized_keys",
        other => panic!("no path for language {other}"),
    }
}

fn fixtures(id: &str, kind: &str) -> Vec<String> {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../qunoq-rules/fixtures")
        .join(id)
        .join(kind);
    let mut v: Vec<_> = fs::read_dir(dir)
        .unwrap()
        .map(|e| fs::read_to_string(e.unwrap().path()).unwrap())
        .collect();
    v.sort();
    v
}

#[test]
fn engine_agrees_with_fixtures_for_every_extended_rule() {
    let mut checked = 0;
    for r in RULES.iter().filter(|r| r.is_extended()) {
        let path = path_for(&r.languages[0]);
        for text in fixtures(&r.id, "positive") {
            let hits = detect_in_file(path, &text);
            assert!(
                hits.iter().any(|a| a.rule_id == r.id),
                "{}: engine missed positive fixture {text:?}",
                r.id
            );
            for a in hits.iter().filter(|a| a.rule_id == r.id) {
                assert!(
                    matches!(
                        a.quantum_posture.as_str(),
                        "Vulnerable" | "Safe" | "PQC" | "Investigate"
                    ),
                    "{}: bad posture {}",
                    r.id,
                    a.quantum_posture
                );
                assert!(a.evidence.chars().count() <= 240);
                assert!(!a.recommendation.is_empty(), "{}: no recommendation", r.id);
            }
        }
        for text in fixtures(&r.id, "negative") {
            let hits = detect_in_file(path, &text);
            assert!(
                !hits.iter().any(|a| a.rule_id == r.id),
                "{}: engine fired on negative fixture {text:?}",
                r.id
            );
        }
        checked += 1;
    }
    assert!(checked >= 150);
}

fn algos(path: &str, text: &str) -> Vec<(String, String, Option<u32>)> {
    detect_in_file(path, text)
        .into_iter()
        .map(|a| (a.algorithm, a.quantum_posture, a.key_size))
        .collect()
}

#[test]
fn algorithm_and_key_size_come_from_capture_groups() {
    let a = algos("K.java", "KeyPairGenerator.getInstance(\"RSA\");\n");
    assert!(a
        .iter()
        .any(|(alg, p, _)| alg == "RSA" && p == "Vulnerable"));

    let a = algos("a.go", "k, _ := rsa.GenerateKey(rand.Reader, 1024)\n");
    assert!(a
        .iter()
        .any(|(alg, p, k)| alg == "RSA-1024" && p == "Vulnerable" && *k == Some(1024)));

    let a = algos("a.js", "const h = crypto.createHash('md5');\n");
    assert!(a
        .iter()
        .any(|(alg, p, _)| alg == "MD5" && p == "Investigate"));

    let a = algos("a.js", "crypto.createCipheriv('aes-128-ecb', key, null)\n");
    assert!(a
        .iter()
        .any(|(alg, p, _)| alg == "AES-128-ECB" && p == "Investigate"));

    let a = algos("A.java", "Cipher.getInstance(\"AES/ECB/PKCS5Padding\");\n");
    assert!(a
        .iter()
        .any(|(alg, p, _)| alg == "AES-ECB" && p == "Investigate"));

    let a = algos("a.go", "tls.Config{MinVersion: tls.VersionTLS10}\n");
    assert!(a
        .iter()
        .any(|(alg, p, _)| alg == "TLS1.0" && p == "Investigate"));

    let a = algos("a.py", "jwt.encode(p, k, algorithm=\"ES256\")\n");
    assert!(a
        .iter()
        .any(|(alg, p, _)| alg == "ECDSA-P256" && p == "Vulnerable"));

    let a = algos("a.py", "jwt.encode(p, k, algorithm=\"HS256\")\n");
    assert!(a
        .iter()
        .any(|(alg, p, _)| alg == "HMAC-SHA256" && p == "Safe"));

    let a = algos("a.py", "jwt.encode(p, k, algorithm=\"none\")\n");
    assert!(a
        .iter()
        .any(|(alg, p, _)| alg == "JWT-none" && p == "Investigate"));

    let a = algos(
        "a.go",
        "import \"github.com/cloudflare/circl/kem/kyber/kyber768\"\n",
    );
    assert!(a
        .iter()
        .any(|(alg, p, _)| alg.starts_with("ML-") && p == "PQC"));

    let a = algos(
        "authorized_keys",
        "ssh-ed25519 AAAAC3Nza user@example.com\n",
    );
    assert!(a
        .iter()
        .any(|(alg, p, _)| alg == "Ed25519" && p == "Vulnerable"));

    let a = algos("a.sh", "openssl genrsa -out k.pem 2048\n");
    assert!(a
        .iter()
        .any(|(alg, _, k)| alg == "RSA-2048" && *k == Some(2048)));
}

#[test]
fn java_weak_signature_hash_is_never_only_quantum_vulnerable() {
    let a = algos("A.java", "Signature.getInstance(\"MD5withRSA\");\n");
    assert!(
        a.iter()
            .any(|(alg, p, _)| alg == "MD5" && p == "Investigate"),
        "{a:?}"
    );
}

#[test]
fn adversarial_files_stay_within_time_budget() {
    let budget = Duration::from_secs(5);
    for lang in [
        "js", "c", "java", "python", "go", "rust", "csharp", "php", "ruby", "swift", "shell",
    ] {
        let path = path_for(lang);
        let long = format!(
            "{}\n{}\n{}\n{}\n",
            "a".repeat(500_000),
            "createCipheriv(('\"".repeat(30_000),
            "(".repeat(500_000),
            ", ".repeat(250_000),
        );
        let start = Instant::now();
        let _ = detect_in_file(path, &long);
        let took = start.elapsed();
        assert!(took < budget, "{lang}: {took:?} on adversarial file");
    }
}

/// Scans one Go file the way the CLI does, dedupe included.
fn scan_go(text: &str) -> qunoq_engine::ScanResult {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("a.go"), text).unwrap();
    qunoq_engine::scan_path(dir.path(), &qunoq_engine::ScanOptions::default()).unwrap()
}

fn names(r: &qunoq_engine::ScanResult) -> Vec<&str> {
    let mut v: Vec<&str> = r.assets.iter().map(|a| a.algorithm.as_str()).collect();
    v.sort();
    v
}

#[test]
fn go_quantum_safe_crypto_is_inventory_and_never_graded() {
    let r = scan_go(
        "package a\n\nimport \"golang.org/x/crypto/bcrypt\"\nimport \"github.com/pquerna/otp\"\n\nfunc f() {\n\tcipher.NewGCM(b)\n\thmac.New(sha256.New, k)\n\tsha256.Sum256(d)\n\tsha512.Sum384(d)\n\tsha512.New()\n\tsha3.SumSHAKE256(d, 64)\n\tbcrypt.CompareHashAndPassword(h, p)\n\t_ = otp.AlgorithmSHA1\n\tmldsa.GenerateKey(mldsa.MLDSA65())\n}\n",
    );
    assert_eq!(
        names(&r),
        [
            "AES-GCM",
            "HMAC-SHA1",
            "HMAC-SHA256",
            "ML-DSA-65",
            "SHA-256",
            "SHA-384",
            "SHA-512",
            "SHAKE256",
            "bcrypt"
        ]
    );
    assert!(r.findings.is_empty(), "{:?}", r.findings);
}

#[test]
fn go_tls_curves_on_one_line_are_all_reported() {
    let r = scan_go("c.CurvePreferences = []tls.CurveID{tls.X25519, tls.CurveP256, tls.X25519}\n");
    assert_eq!(names(&r), ["ECDH-P256", "X25519"]);
    assert_eq!(r.findings.len(), 2, "classical only: graded");
    let ids: std::collections::HashSet<_> = r.assets.iter().map(|a| &a.id).collect();
    assert_eq!(ids.len(), 2);
}

#[test]
fn go_tls_curves_next_to_a_hybrid_are_inventory_only() {
    let r = scan_go(
        "c.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024, tls.X25519, tls.CurveP521}\n",
    );
    assert_eq!(
        names(&r),
        [
            "ECDH-P521",
            "SecP256r1MLKEM768",
            "SecP384r1MLKEM1024",
            "X25519",
            "X25519MLKEM768"
        ]
    );
    assert!(r.findings.is_empty(), "{:?}", r.findings);
}

#[test]
fn go_mldsa_parameter_sets_are_named() {
    let r = scan_go(
        "import \"crypto/mldsa\"\nvar all = []mldsa.Parameters{mldsa.MLDSA44(), mldsa.MLDSA65(), mldsa.MLDSA87()}\n",
    );
    assert_eq!(names(&r), ["ML-DSA", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87"]);
}
