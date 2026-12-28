//! The CBOM export must validate against the official CycloneDX 1.6 JSON schema. The schema and the two
//! schemas it references (SPDX licence ids, JSF signatures) are vendored from
//! https://github.com/CycloneDX/specification/tree/1.6.1/schema under tests/fixtures/cyclonedx-1.6.

use std::path::{Path, PathBuf};

use chrono::Utc;
use qunoq_engine::export::{cbom_primitive, to_cbom, to_cbom_for, to_sbom, CbomSubject};
use qunoq_engine::model::{CryptoAsset, ScanOptions, ScanResult};
use qunoq_engine::scan::scan_path;
use serde_json::Value;

fn schema_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/cyclonedx-1.6")
}

fn load(name: &str) -> Value {
    serde_json::from_str(&std::fs::read_to_string(schema_dir().join(name)).unwrap()).unwrap()
}

fn validator() -> jsonschema::Validator {
    let mut opts = jsonschema::options()
        .with_draft(jsonschema::Draft::Draft7)
        .should_validate_formats(true);
    for f in ["spdx.schema.json", "jsf-0.82.schema.json"] {
        opts = opts.with_resource(
            format!("http://cyclonedx.org/schema/{f}"),
            jsonschema::Resource::from_contents(load(f)).unwrap(),
        );
    }
    opts.build(&load("bom-1.6.schema.json"))
        .expect("schema compiles")
}

fn schema_errors(cbom: &str) -> Vec<String> {
    let doc: Value = serde_json::from_str(cbom).unwrap();
    validator()
        .iter_errors(&doc)
        .map(|e| format!("{} at {}", e, e.instance_path))
        .collect()
}

fn asset(id: &str, asset_type: &str, algorithm: &str, purpose: &str) -> CryptoAsset {
    CryptoAsset {
        id: id.into(),
        asset_type: asset_type.into(),
        path: "src/a.go".into(),
        line: Some(3),
        algorithm: algorithm.into(),
        family: qunoq_rules::family_of(algorithm).into(),
        purpose: purpose.into(),
        library: None,
        key_size: None,
        confidence: 0.9,
        quantum_posture: qunoq_rules::risk_of(algorithm).into(),
        evidence: String::new(),
        rule_id: "RSA_CRYPTO_GO".into(),
        recommendation: String::new(),
        snippet: String::new(),
        snippet_start: 0,
    }
}

fn result(assets: Vec<CryptoAsset>) -> ScanResult {
    ScanResult {
        root: PathBuf::from("."),
        started_at: Utc::now(),
        finished_at: Utc::now(),
        assets,
        engine_version: "0.1.0".into(),
        ..Default::default()
    }
}

#[test]
fn every_asset_kind_validates() {
    let mut dep = asset(
        "dep:go.mod:3:golang.org/x/crypto",
        "dependency",
        "ECDH",
        "Library",
    );
    dep.library = Some("golang.org/x/crypto".into());
    let mut cert = asset("cert:a.crt:0", "certificate", "RSA-2048", "Certificate");
    cert.key_size = Some(2048);
    let mut key = asset("key:k.pem:0", "key_file", "Ed25519", "Key material");
    key.evidence = "PEM PRIVATE KEY (material redacted)".into();
    let ssh = asset("ssh:id.pub:1", "key_file", "RSA", "SSH");
    let mut rsa = asset("rsa:1", "code_pattern", "RSA-2048", "Key exchange");
    rsa.key_size = Some(2048);
    let assets = vec![
        dep,
        cert,
        key,
        ssh,
        rsa,
        asset("ec:1", "code_pattern", "ECDSA-P256", "Digital signature"),
        asset("ed:1", "code_pattern", "Ed25519", "Digital signature"),
        asset("kem:1", "code_pattern", "ML-KEM-768", "Key exchange"),
        asset("aes:1", "code_pattern", "AES-ECB", "Data encryption"),
        asset("tls:1", "tls_config", "TLS1.0", "Key exchange"),
        asset("tls:2", "tls_config", "RSA", "Key exchange"),
        asset("md5:1", "code_pattern", "MD5", "Hashing"),
        asset("dup", "code_pattern", "SHA-1", "Hashing"),
        asset("dup", "code_pattern", "SHA-1", "Hashing"),
    ];
    let cbom = to_cbom(&result(assets)).unwrap();
    let errors = schema_errors(&cbom);
    assert!(
        errors.is_empty(),
        "{} schema errors:\n{}",
        errors.len(),
        errors.join("\n")
    );

    let doc: Value = serde_json::from_str(&cbom).unwrap();
    let c = &doc["components"];
    assert_eq!(c[0]["type"], "library");
    assert_eq!(c[0]["name"], "golang.org/x/crypto");
    assert_eq!(c[1]["cryptoProperties"]["assetType"], "certificate");
    assert!(c[1]["cryptoProperties"]
        .get("algorithmProperties")
        .is_none());
    assert_eq!(
        c[2]["cryptoProperties"]["relatedCryptoMaterialProperties"]["type"],
        "private-key"
    );
    assert!(c[2]["cryptoProperties"]
        .get("algorithmProperties")
        .is_none());
    assert_eq!(
        c[3]["cryptoProperties"]["relatedCryptoMaterialProperties"]["type"],
        "public-key"
    );
    // An RSA import gives no evidence of how RSA is used: no primitive and no usage claimed.
    assert_eq!(
        c[4]["cryptoProperties"]["algorithmProperties"]["primitive"],
        "unknown"
    );
    assert_eq!(
        c[4]["cryptoProperties"]["algorithmProperties"]["parameterSetIdentifier"],
        "2048"
    );
    assert!(c[4]["properties"]
        .as_array()
        .unwrap()
        .iter()
        .all(|p| p["name"] != "qunoq:purpose"));
    assert_eq!(
        c[5]["cryptoProperties"]["algorithmProperties"]["curve"],
        "P-256"
    );
    assert_eq!(
        c[6]["cryptoProperties"]["algorithmProperties"]["primitive"],
        "signature"
    );
    assert_eq!(
        c[7]["cryptoProperties"]["algorithmProperties"]["primitive"],
        "kem"
    );
    assert_eq!(
        c[7]["cryptoProperties"]["algorithmProperties"]["nistQuantumSecurityLevel"],
        3
    );
    assert_eq!(
        c[8]["cryptoProperties"]["algorithmProperties"]["mode"],
        "ecb"
    );
    assert_eq!(
        c[9]["cryptoProperties"]["protocolProperties"]["version"],
        "1.0"
    );
    assert_eq!(c[12]["bom-ref"], "dup");
    assert_eq!(c[13]["bom-ref"], "dup#2");
}

#[test]
fn rsa_primitive_comes_from_evidence_not_a_guess() {
    let mut a = asset("r", "code_pattern", "RSA", "Digital signature");
    assert_eq!(cbom_primitive(&a), "signature");
    a.purpose = "Data encryption".into();
    a.evidence = "Cipher.getInstance(\"RSA/ECB/OAEPWithSHA-256AndMGF1Padding\")".into();
    assert_eq!(cbom_primitive(&a), "pke");
    a.purpose = "Key exchange".into();
    a.evidence = "\"crypto/rsa\"".into();
    assert_eq!(cbom_primitive(&a), "unknown");
}

/// A real scan over every rule fixture exercises every rule's output shape.
#[test]
fn scan_of_all_rule_fixtures_validates() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../qunoq-rules/fixtures");
    let r = scan_path(&root, &ScanOptions::default()).unwrap();
    assert!(r.assets.len() > 200, "only {} assets", r.assets.len());
    let errors = schema_errors(&to_cbom(&r).unwrap());
    assert!(
        errors.is_empty(),
        "{} schema errors:\n{}",
        errors.len(),
        errors
            .iter()
            .take(40)
            .cloned()
            .collect::<Vec<_>>()
            .join("\n")
    );
}

#[test]
fn the_schema_rejects_the_old_output() {
    let old = r#"{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"components":[{"type":"cryptographic-asset","name":"RSA","cryptoProperties":{"assetType":"code_pattern","algorithmProperties":{"primitive":"Key exchange"}}}]}"#;
    assert_eq!(schema_errors(old).len(), 2);
}

/// Lockfiles add library components, a dependencies graph and compositions, all of which must validate.
#[test]
fn dependency_graph_validates() {
    let dir = tempfile::tempdir().unwrap();
    let w = |p: &str, t: &str| {
        let f = dir.path().join(p);
        std::fs::create_dir_all(f.parent().unwrap()).unwrap();
        std::fs::write(f, t).unwrap();
    };
    w(
        "package-lock.json",
        r#"{ "lockfileVersion": 3, "packages": {
            "": { "name": "app", "dependencies": { "@panva/hkdf": "1", "express-jwt": "8" } },
            "node_modules/@panva/hkdf": { "version": "1.1.1" },
            "node_modules/express-jwt": { "version": "8.4.1", "dependencies": { "jsonwebtoken": "9" } },
            "node_modules/jsonwebtoken": { "version": "9.0.2" } } }"#,
    );
    w(
        "package.json",
        r#"{ "dependencies": { "@panva/hkdf": "^1", "express-jwt": "^8" } }"#,
    );
    w("py/requirements.txt", "cryptography>=42\n");
    let r = scan_path(dir.path(), &ScanOptions::default()).unwrap();
    let g = r.dependency_graph.as_ref().expect("graph");
    assert!(g
        .crypto_paths
        .iter()
        .any(|c| c.target == "pkg:npm/jsonwebtoken@9.0.2"));
    let cbom = to_cbom(&r).unwrap();
    let errors = schema_errors(&cbom);
    assert!(errors.is_empty(), "{errors:#?}");
    let v: Value = serde_json::from_str(&cbom).unwrap();
    let deps = v["dependencies"].as_array().unwrap();
    let of = |id: &str| deps.iter().find(|d| d["ref"] == id).cloned();
    assert_eq!(
        of("pkg:npm/express-jwt@8.4.1").unwrap()["dependsOn"][0],
        "pkg:npm/jsonwebtoken@9.0.2"
    );
    // A leaf of a complete lockfile has no dependencies; a direct-only manifest's package is unknown.
    assert_eq!(
        of("pkg:npm/jsonwebtoken@9.0.2").unwrap()["dependsOn"],
        serde_json::json!([])
    );
    assert!(of("pkg:pypi/cryptography").is_none());
    let aggregates: Vec<&str> = v["compositions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["aggregate"].as_str().unwrap())
        .collect();
    assert_eq!(aggregates, ["complete", "incomplete"]);
}

#[test]
fn sbom_lists_every_package_and_validates() {
    let dir = tempfile::tempdir().unwrap();
    let w = |p: &str, t: &str| {
        let f = dir.path().join(p);
        std::fs::create_dir_all(f.parent().unwrap()).unwrap();
        std::fs::write(f, t).unwrap();
    };
    w(
        "package-lock.json",
        r#"{ "lockfileVersion": 3, "packages": {
            "": { "name": "app", "dependencies": { "express": "4", "jsonwebtoken": "9" } },
            "node_modules/express": { "version": "4.19.2", "dependencies": { "qs": "6" } },
            "node_modules/qs": { "version": "6.11.0" },
            "node_modules/jsonwebtoken": { "version": "9.0.2" } } }"#,
    );
    w(
        "src/app.js",
        "const jwt = require('jsonwebtoken');\njwt.sign(p, key, { algorithm: 'RS256' });\n",
    );
    let opts = ScanOptions {
        full_graph: true,
        ..ScanOptions::default()
    };
    let r = scan_path(dir.path(), &opts).unwrap();
    // The report keeps the crypto subgraph only; the SBOM has every package.
    let g = r.dependency_graph.as_ref().expect("graph");
    assert!(!g.packages.iter().any(|p| p.name == "qs"));
    let sbom = to_sbom(&r).unwrap();
    let errors = schema_errors(&sbom);
    assert!(errors.is_empty(), "{errors:#?}");
    let v: Value = serde_json::from_str(&sbom).unwrap();
    let names: Vec<&str> = v["components"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|c| c["name"].as_str())
        .collect();
    for n in ["express", "qs", "jsonwebtoken"] {
        assert!(names.contains(&n), "{n} missing from {names:?}");
    }
    assert!(v["dependencies"]
        .as_array()
        .unwrap()
        .iter()
        .any(|d| d["ref"] == "pkg:npm/express@4.19.2" && d["dependsOn"][0] == "pkg:npm/qs@6.11.0"));
    // The code imports jsonwebtoken: the report says so.
    let jwt = g
        .crypto_paths
        .iter()
        .find(|c| c.target == "pkg:npm/jsonwebtoken@9.0.2")
        .unwrap();
    assert_eq!(jwt.used_in[0].path, "src/app.js");

    // Without full_graph there is no SBOM content.
    let r = scan_path(dir.path(), &ScanOptions::default()).unwrap();
    let v: Value = serde_json::from_str(&to_sbom(&r).unwrap()).unwrap();
    assert!(v["components"].as_array().unwrap().is_empty());
}

#[test]
fn the_scanned_project_is_named_and_validates() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("a.go"), "h := sha256.New()\n").unwrap();
    let r = scan_path(dir.path(), &ScanOptions::default()).unwrap();
    let subject = CbomSubject {
        component_type: "application",
        group: Some("dexidp".into()),
        name: "dex".into(),
        commit: Some("dc2cc7843fc2af154db93173772d8c50509cbcec".into()),
        branch: Some("main".into()),
        path: Some("server".into()),
    };
    let cbom = to_cbom_for(&r, Some(&subject)).unwrap();
    let errors = schema_errors(&cbom);
    assert!(errors.is_empty(), "{errors:#?}");
    let v: Value = serde_json::from_str(&cbom).unwrap();
    let c = &v["metadata"]["component"];
    assert_eq!(c["group"], "dexidp");
    assert_eq!(c["name"], "dex");
    assert_eq!(c["version"], "dc2cc7843fc2af154db93173772d8c50509cbcec");
}
