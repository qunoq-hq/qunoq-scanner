//! Opt-in upload of scan metadata to a Qunoq account.
//!
//! Off unless `--upload` is passed (or `qunoq upload` is run) AND a token is set in QUNOQ_TOKEN.
//! The payload is built from an allow-list of fields: source code, code snippets, evidence lines,
//! file contents and file hashes are never included. `--dry-run` prints the exact payload instead
//! of sending it. docs/upload.md lists every field.

use anyhow::{bail, Context, Result};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::path::Path;
use std::time::Duration;

pub const DEFAULT_API: &str = "https://api.qunoq.com";
pub const SCHEMA: &str = "qunoq.scan-metadata/v1";

/// Asset fields that may leave the machine. Anything not listed here is dropped.
const ASSET_FIELDS: &[&str] = &[
    "rule_id",
    "asset_type",
    "algorithm",
    "family",
    "purpose",
    "library",
    "key_size",
    "quantum_posture",
    "confidence",
];

fn short_hash(s: &str) -> String {
    hex::encode(&Sha256::digest(s.as_bytes())[..8])
}

fn env(k: &str) -> Option<String> {
    std::env::var(k).ok().filter(|v| !v.is_empty())
}

/// Repository, commit, branch and CI run, from the CI system's environment (or local git as a fallback).
pub fn source_context(scan_root: Option<&Path>) -> Value {
    let (ci, name, commit, branch, run) = if env("GITHUB_ACTIONS").is_some() {
        let run = match (
            env("GITHUB_SERVER_URL"),
            env("GITHUB_REPOSITORY"),
            env("GITHUB_RUN_ID"),
        ) {
            (Some(s), Some(r), Some(id)) => Some(format!("{s}/{r}/actions/runs/{id}")),
            _ => None,
        };
        (
            "github-actions",
            env("GITHUB_REPOSITORY"),
            env("GITHUB_SHA"),
            env("GITHUB_HEAD_REF").or_else(|| env("GITHUB_REF_NAME")),
            run,
        )
    } else if env("GITLAB_CI").is_some() {
        (
            "gitlab-ci",
            env("CI_PROJECT_PATH"),
            env("CI_COMMIT_SHA"),
            env("CI_COMMIT_REF_NAME"),
            env("CI_PIPELINE_URL"),
        )
    } else if env("BITBUCKET_BUILD_NUMBER").is_some() {
        (
            "bitbucket-pipelines",
            env("BITBUCKET_REPO_FULL_NAME"),
            env("BITBUCKET_COMMIT"),
            env("BITBUCKET_BRANCH"),
            None,
        )
    } else if env("CIRCLECI").is_some() {
        let name = env("CIRCLE_PROJECT_USERNAME")
            .zip(env("CIRCLE_PROJECT_REPONAME"))
            .map(|(u, r)| format!("{u}/{r}"));
        (
            "circleci",
            name,
            env("CIRCLE_SHA1"),
            env("CIRCLE_BRANCH"),
            env("CIRCLE_BUILD_URL"),
        )
    } else if env("TF_BUILD").is_some() {
        (
            "azure-pipelines",
            env("BUILD_REPOSITORY_NAME"),
            env("BUILD_SOURCEVERSION"),
            env("BUILD_SOURCEBRANCHNAME"),
            None,
        )
    } else if env("JENKINS_URL").is_some() {
        (
            "jenkins",
            env("JOB_NAME"),
            env("GIT_COMMIT"),
            env("GIT_BRANCH"),
            env("BUILD_URL"),
        )
    } else {
        let (commit, branch) = scan_root.map(local_git).unwrap_or((None, None));
        let name = scan_root
            .and_then(|p| p.canonicalize().ok())
            .and_then(|p| p.file_name().map(|n| n.to_string_lossy().to_string()));
        ("local", name, commit, branch, None)
    };
    json!({ "ci": ci, "name": env("QUNOQ_PROJECT").or(name), "commit": commit, "branch": branch, "run_url": run })
}

/// HEAD commit and branch read straight from .git, without running git.
fn local_git(root: &Path) -> (Option<String>, Option<String>) {
    let mut dir = root.canonicalize().ok();
    while let Some(d) = dir {
        let git = d.join(".git");
        if let Ok(head) = std::fs::read_to_string(git.join("HEAD")) {
            let head = head.trim();
            if let Some(r) = head.strip_prefix("ref: ") {
                let commit = std::fs::read_to_string(git.join(r))
                    .ok()
                    .map(|s| s.trim().to_string())
                    .or_else(|| {
                        std::fs::read_to_string(git.join("packed-refs"))
                            .ok()?
                            .lines()
                            .find(|l| l.ends_with(r))
                            .map(|l| l[..40.min(l.len())].to_string())
                    });
                return (commit, r.strip_prefix("refs/heads/").map(str::to_string));
            }
            return (Some(head.to_string()), None);
        }
        dir = d.parent().map(Path::to_path_buf);
    }
    (None, None)
}

/// Build the upload payload from `qunoq scan --format json` output. Only allow-listed fields are copied.
pub fn scan_payload(report: &Value, source: Value, redact_paths: bool) -> Result<Value> {
    let assets = report["assets"]
        .as_array()
        .context("not a qunoq scan report (no assets)")?;
    let path_of = |p: &str| {
        if redact_paths {
            format!("sha256:{}", short_hash(p))
        } else {
            p.to_string()
        }
    };
    let mut seen: HashMap<String, usize> = HashMap::new();
    let mut fp_by_id: HashMap<String, String> = HashMap::new();
    let mut out_assets = Vec::new();
    for a in assets {
        let path = a["path"].as_str().unwrap_or_default();
        let key = format!(
            "{}|{}|{}",
            a["rule_id"].as_str().unwrap_or(""),
            path,
            a["algorithm"].as_str().unwrap_or("")
        );
        let n = seen.entry(key.clone()).or_insert(0);
        *n += 1;
        // Stable across scans and line moves; built only from fields that are uploaded anyway.
        let fp = short_hash(&format!("{key}|{n}"));
        fp_by_id.insert(a["id"].as_str().unwrap_or_default().to_string(), fp.clone());
        let mut m = Map::new();
        m.insert("fingerprint".into(), json!(fp));
        for k in ASSET_FIELDS {
            m.insert((*k).into(), a.get(*k).cloned().unwrap_or(Value::Null));
        }
        m.insert("path".into(), json!(path_of(path)));
        m.insert("line".into(), a.get("line").cloned().unwrap_or(Value::Null));
        m.insert(
            "path_kind".into(),
            json!(qunoq_engine::report::path_kind(path).as_str()),
        );
        out_assets.push(Value::Object(m));
    }
    let finding = |f: &Value, suppressed: bool| {
        json!({
            "asset": fp_by_id.get(f["asset_id"].as_str().unwrap_or_default()),
            "severity": f["severity"],
            "score": f["score"],
            "suppressed": suppressed,
        })
    };
    let mut findings: Vec<Value> = report["findings"]
        .as_array()
        .map(|v| v.iter().map(|f| finding(f, false)).collect())
        .unwrap_or_default();
    if let Some(s) = report["suppressed"].as_array() {
        findings.extend(s.iter().map(|x| finding(&x["finding"], true)));
    }
    let summary = &report["summary"];
    Ok(json!({
        "schema": SCHEMA,
        "scanner": { "name": "qunoq-scanner", "version": crate::report::VERSION },
        "kind": report["target"]["kind"].as_str().unwrap_or("directory"),
        "image": report["target"]["image"],
        "source": source,
        "scanned_at": report["finished_at"],
        "summary": {
            "grade": summary["grade"],
            "score": summary["score"],
            "counts": summary["counts"],
            "files_scanned": report["files_scanned"],
            "assets": out_assets.len(),
        },
        "gate": report["gate"],
        "assets": out_assets,
        "findings": findings,
    }))
}

/// Endpoint results are metadata already (host, protocol, algorithms, certificate facts).
pub fn endpoint_payload(report: &Value, source: Value) -> Value {
    json!({
        "schema": SCHEMA,
        "scanner": { "name": "qunoq-scanner", "version": crate::report::VERSION },
        "kind": "endpoints",
        "source": source,
        "scanned_at": chrono::Utc::now().to_rfc3339(),
        "tls": report["tls"],
        "ssh": report["ssh"],
    })
}

pub fn token() -> Result<String> {
    match env("QUNOQ_TOKEN") {
        Some(t) => Ok(t),
        None => bail!("upload needs an API token in the QUNOQ_TOKEN environment variable (create one in your Qunoq account settings)"),
    }
}

/// POST the payload. Returns the server's response body (it may include a link to the results).
pub fn send(api: &str, token: &str, payload: &Value) -> Result<String> {
    let url = format!("{}/v1/ingest/scans", api.trim_end_matches('/'));
    if !(url.starts_with("https://")
        || url.starts_with("http://localhost")
        || url.starts_with("http://127.0.0.1"))
    {
        bail!("refusing to send a token over plain HTTP to {api}; use https://");
    }
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(30)))
        .http_status_as_error(false)
        .user_agent(format!("qunoq-scanner/{}", crate::report::VERSION))
        .build()
        .into();
    let body = serde_json::to_string(payload)?;
    let mut resp = agent
        .post(&url)
        .header("Authorization", &format!("Bearer {token}"))
        .header("Content-Type", "application/json")
        .send(body.as_str())
        .with_context(|| format!("could not reach {api}"))?;
    let status = resp.status().as_u16();
    let text = resp.body_mut().read_to_string().unwrap_or_default();
    match status {
        200..=299 => Ok(text),
        401 | 403 => bail!("the Qunoq API rejected the token (HTTP {status}); check QUNOQ_TOKEN"),
        _ => bail!(
            "upload failed: HTTP {status} {}",
            text.chars().take(300).collect::<String>()
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn payload_never_contains_code() {
        let report = json!({
            "files_scanned": 1,
            "finished_at": "2026-12-09T00:00:00Z",
            "target": { "kind": "directory" },
            "summary": { "grade": "C", "score": 70, "counts": { "critical": 0, "high": 1, "medium": 0, "low": 0 } },
            "assets": [{
                "id": "R:src/a.py:3", "rule_id": "R", "asset_type": "code", "path": "src/a.py", "line": 3,
                "algorithm": "RSA-2048", "family": "RSA", "purpose": "Key exchange", "library": null, "key_size": 2048,
                "confidence": 0.9, "quantum_posture": "Vulnerable",
                "evidence": "SECRET_EVIDENCE_LINE", "snippet": "SECRET_SNIPPET", "recommendation": "x"
            }],
            "findings": [{ "id": "F", "asset_id": "R:src/a.py:3", "severity": "high", "score": 80 }],
            "file_hashes": { "src/a.py": "SECRET_HASH" }
        });
        let p = scan_payload(&report, json!({}), false).unwrap();
        let s = p.to_string();
        assert!(!s.contains("SECRET"), "{s}");
        assert!(s.contains("RSA-2048") && s.contains("src/a.py"));
        let p = scan_payload(&report, json!({}), true).unwrap();
        assert!(!p.to_string().contains("src/a.py"));
        assert_eq!(p["findings"][0]["asset"], p["assets"][0]["fingerprint"]);
    }

    #[test]
    fn refuses_plain_http() {
        assert!(send("http://example.com", "t", &json!({})).is_err());
    }
}
