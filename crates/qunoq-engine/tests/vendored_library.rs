//! Bitcoin-style layout: the project's own code calls libsecp256k1, and a bundled copy of the library sits in
//! src/secp256k1/. Only the project's calls are findings; the library's tests and examples calling its own API are not.

use qunoq_engine::{scan_path, ScanOptions};
use std::fs;

#[test]
fn calls_into_a_bundled_libsecp256k1_are_found_but_the_library_itself_is_not() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let write = |p: &str, s: &str| {
        let f = root.join(p);
        fs::create_dir_all(f.parent().unwrap()).unwrap();
        fs::write(f, s).unwrap();
    };
    write(
        "src/key.cpp",
        "#include <secp256k1.h>\n#include <secp256k1_schnorrsig.h>\n\
         int a = secp256k1_ecdsa_sign(ctx, &sig, h, k, nullptr, nullptr);\n\
         int b = secp256k1_schnorrsig_sign32(ctx, out, h, &kp, aux);\n",
    );
    write(
        "src/secp256k1/src/tests.c",
        "#include \"../include/secp256k1.h\"\nCHECK(secp256k1_ecdsa_sign(CTX, &sig, msg, key, NULL, NULL) == 1);\n",
    );
    write(
        "src/secp256k1/examples/schnorr.c",
        "#include <secp256k1_schnorrsig.h>\nreturn_val = secp256k1_schnorrsig_sign32(ctx, signature, msg_hash, &keypair, auxiliary_rand);\n",
    );
    let r = scan_path(root, &ScanOptions::default()).unwrap();
    let mut found: Vec<(String, String)> = r
        .assets
        .iter()
        .filter(|a| a.rule_id.starts_with("c-secp256k1"))
        .map(|a| (a.path.clone(), a.algorithm.clone()))
        .collect();
    found.sort();
    found.dedup();
    assert_eq!(
        found,
        vec![
            ("src/key.cpp".to_string(), "ECDSA-secp256k1".to_string()),
            ("src/key.cpp".to_string(), "Schnorr-secp256k1".to_string()),
        ]
    );
    // Both are quantum-vulnerable signatures, graded as findings.
    assert!(r
        .assets
        .iter()
        .filter(|a| a.path == "src/key.cpp")
        .all(|a| a.quantum_posture == "Vulnerable"));
}
