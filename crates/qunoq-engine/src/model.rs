use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::PathBuf;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Critical,
    High,
    Medium,
    Low,
    Info,
}

impl Severity {
    pub fn from_rule(s: &str) -> Self {
        match s {
            "critical" => Self::Critical,
            "high" => Self::High,
            "medium" => Self::Medium,
            "low" => Self::Low,
            _ => Self::Info,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Critical => "critical",
            Self::High => "high",
            Self::Medium => "medium",
            Self::Low => "low",
            Self::Info => "info",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CryptoAsset {
    pub id: String,
    pub asset_type: String,
    pub path: String,
    pub line: Option<u32>,
    pub algorithm: String,
    pub family: String,
    pub purpose: String,
    pub library: Option<String>,
    pub key_size: Option<u32>,
    pub confidence: f64,
    pub quantum_posture: String,
    pub evidence: String,
    pub rule_id: String,
    pub recommendation: String,
    /// Matched line plus up to two lines of context, redacted and capped. Empty for non-code assets.
    #[serde(default)]
    pub snippet: String,
    /// 1-based line number of the first snippet line (0 when there is no snippet).
    #[serde(default)]
    pub snippet_start: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    pub id: String,
    pub asset_id: String,
    pub severity: Severity,
    pub status: String,
    pub title: String,
    pub score: Option<u8>,
    pub tier: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct ScanOptions {
    pub exclude: Vec<String>,
    pub include: Vec<String>,
    pub prior_hashes: HashMap<String, String>,
    pub max_file_bytes: usize,
    pub jobs: usize,
    /// Skip compiled binaries (ELF, Mach-O, PE). By default they get a linked-library and symbol inventory.
    pub skip_binaries: bool,
    /// Third-party audit: read every file in the tree. Ignore files (.gitignore, .ignore) are not honored, docs are
    /// read, and the size limit rises to [`AUDIT_MAX_FILE_BYTES`]. For scanning someone else's repository, where the
    /// repository must not decide what the scan sees.
    pub audit: bool,
    /// Also keep the whole dependency graph (every package), for an SBOM.
    pub full_graph: bool,
}

/// Size limit in audit mode: above GitHub's 100 MB per-file limit, so in practice every committed file is read.
pub const AUDIT_MAX_FILE_BYTES: usize = 128 * 1024 * 1024;

impl ScanOptions {
    pub fn for_ci() -> Self {
        Self {
            exclude: vec![
                "node_modules/**".into(),
                "target/**".into(),
                "dist/**".into(),
                ".git/**".into(),
                "corpus/**".into(),
            ],
            max_file_bytes: 4 * 1024 * 1024,
            jobs: 0,
            ..Self::default()
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ScanResult {
    pub root: PathBuf,
    pub started_at: DateTime<Utc>,
    pub finished_at: DateTime<Utc>,
    pub files_walked: usize,
    pub files_scanned: usize,
    pub files_skipped_cache: usize,
    pub assets: Vec<CryptoAsset>,
    pub findings: Vec<Finding>,
    pub file_hashes: HashMap<String, String>,
    pub engine_version: String,
    /// Files the walk found but did not analyze, each with the reason. Reports list them so nothing is skipped silently.
    #[serde(default)]
    pub files_not_read: Vec<NotRead>,
    /// Every dependency the manifests declare (direct dependencies; lockfiles are not read).
    #[serde(default)]
    pub dependencies: Vec<Dependency>,
    /// How packages reach each cryptography library, from committed lockfiles (see `graph`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dependency_graph: Option<crate::graph::DependencyGraph>,
    /// Every package the lockfiles name, not only the crypto subgraph, for an SBOM. Only with
    /// [`ScanOptions::full_graph`]; never part of the JSON report.
    #[serde(skip)]
    pub full_graph: Option<crate::graph::DependencyGraph>,
}

/// A dependency declared in a manifest such as package.json, go.mod or Cargo.toml.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Dependency {
    /// npm, pypi, cargo, go, maven, rubygems, composer, nuget, swift or cocoapods.
    pub ecosystem: String,
    pub name: String,
    /// The version requirement as written (`^1.2`, `>=42`, `v0.21.0`); absent when the manifest gives none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// runtime, dev, optional, peer, build, test or indirect.
    pub scope: String,
    /// The manifest that declares it, and the line.
    pub path: String,
    pub line: u32,
    /// The algorithm a known cryptography library provides; absent for other packages.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub crypto: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quantum_posture: Option<String>,
}

/// A file the scan found but did not analyze.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NotRead {
    pub path: String,
    pub reason: String,
}
