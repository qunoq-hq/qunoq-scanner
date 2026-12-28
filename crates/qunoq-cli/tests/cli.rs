use std::process::Command;
use tempfile::tempdir;

fn bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_qunoq"))
}

#[test]
fn scan_json_finds_rsa() {
    let dir = tempdir().unwrap();
    std::fs::write(
        dir.path().join("a.py"),
        "from cryptography.hazmat.primitives.asymmetric import rsa\n",
    )
    .unwrap();
    let out = bin()
        .args(["scan", dir.path().to_str().unwrap(), "--format", "json"])
        .output()
        .unwrap();
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("RSA"), "{stdout}");
}

#[test]
fn ci_fails_on_high_finding() {
    let dir = tempdir().unwrap();
    std::fs::write(
        dir.path().join("K.java"),
        r#"KeyPairGenerator.getInstance("RSA")"#,
    )
    .unwrap();
    let out = bin()
        .args(["ci", dir.path().to_str().unwrap(), "--format", "sarif"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
}

fn repo_with_rsa() -> tempfile::TempDir {
    let dir = tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join("src/legacy")).unwrap();
    std::fs::write(
        dir.path().join("src/legacy/K.java"),
        r#"KeyPairGenerator.getInstance("RSA")"#,
    )
    .unwrap();
    dir
}

#[test]
fn policy_allow_entry_suppresses_and_passes() {
    let dir = repo_with_rsa();
    std::fs::write(
        dir.path().join("qunoq.toml"),
        "fail_on = \"high\"\n[[allow]]\nalgorithm = \"RSA\"\npath = \"src/legacy/**\"\nreason = \"partner API\"\n",
    )
    .unwrap();
    let out = bin()
        .args([
            "ci",
            dir.path().to_str().unwrap(),
            "--format",
            "sarif",
            "-q",
        ])
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let sarif: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let r = &sarif["runs"][0]["results"][0];
    assert_eq!(r["suppressions"][0]["justification"], "partner API");
}

#[test]
fn tests_folder_does_not_fail_ci_by_default() {
    let dir = tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join("tests")).unwrap();
    std::fs::write(
        dir.path().join("tests/K.java"),
        r#"KeyPairGenerator.getInstance("RSA")"#,
    )
    .unwrap();
    let ok = bin()
        .args(["ci", dir.path().to_str().unwrap(), "-q"])
        .output()
        .unwrap();
    assert_eq!(ok.status.code(), Some(0));
    let fail = bin()
        .args(["ci", dir.path().to_str().unwrap(), "-q", "--gate-all-paths"])
        .output()
        .unwrap();
    assert_eq!(fail.status.code(), Some(1));
}

#[test]
fn writes_every_report_format() {
    let dir = repo_with_rsa();
    let out_dir = tempdir().unwrap();
    let p = |n: &str| out_dir.path().join(n).to_str().unwrap().to_string();
    let out = bin()
        .args([
            "scan",
            dir.path().to_str().unwrap(),
            "-q",
            "--format",
            "markdown",
            "--sarif",
            &p("q.sarif"),
            "--cbom",
            &p("q.cdx.json"),
            "--json",
            &p("q.json"),
            "--html",
            &p("r.html"),
        ])
        .output()
        .unwrap();
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).starts_with("## Qunoq post-quantum scan: grade"));
    let html = std::fs::read_to_string(p("r.html")).unwrap();
    assert!(html.to_ascii_lowercase().starts_with("<!doctype html>"));
    assert!(html.contains(r#"<script id="qunoq-data" type="application/json">{"#));
    assert!(html.contains("src/legacy/K.java") && !html.contains("__QUNOQ_DATA__"));
    let cbom: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(p("q.cdx.json")).unwrap()).unwrap();
    assert_eq!(cbom["specVersion"], "1.6");
    let json: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(p("q.json")).unwrap()).unwrap();
    assert!(json["summary"]["grade"].is_string());
    assert!(json.get("file_hashes").is_none());
}

#[test]
fn upload_dry_run_has_no_code() {
    let dir = repo_with_rsa();
    let report = dir.path().join("report.json");
    let out = bin()
        .args([
            "scan",
            dir.path().to_str().unwrap(),
            "-q",
            "--format",
            "json",
            "-o",
            report.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(out.status.success());
    let out = bin()
        .args(["upload", report.to_str().unwrap(), "--dry-run"])
        .env_remove("QUNOQ_TOKEN")
        .output()
        .unwrap();
    assert!(out.status.success());
    let payload = String::from_utf8_lossy(&out.stdout);
    assert!(payload.contains("qunoq.scan-metadata/v1"));
    assert!(!payload.contains("KeyPairGenerator"), "{payload}");
}

#[test]
fn unknown_policy_key_is_an_error() {
    let dir = repo_with_rsa();
    std::fs::write(dir.path().join("qunoq.toml"), "fail_onn = \"high\"\n").unwrap();
    let out = bin()
        .args(["scan", dir.path().to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
}

#[test]
fn cbom_names_the_scanned_project_and_commit() {
    let dir = repo_with_rsa();
    let git = dir.path().join(".git");
    std::fs::create_dir(&git).unwrap();
    let sha = "0123456789abcdef0123456789abcdef01234567";
    std::fs::write(git.join("HEAD"), format!("{sha}\n")).unwrap();
    std::fs::write(
        git.join("config"),
        "[remote \"origin\"]\n\turl = https://user:secret@example.com/acme/shop.git\n",
    )
    .unwrap();
    let out = bin()
        .args(["scan", dir.path().to_str().unwrap(), "--format", "cbom"])
        .env_remove("QUNOQ_PROJECT")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(!stdout.contains("secret"));
    let v: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    let c = &v["metadata"]["component"];
    assert_eq!(c["type"], "application");
    assert_eq!(c["group"], "acme");
    assert_eq!(c["name"], "shop");
    assert_eq!(c["version"], sha);
}
