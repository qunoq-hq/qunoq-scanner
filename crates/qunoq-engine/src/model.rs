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
}

/// A file the scan found but did not analyze.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NotRead {
    pub path: String,
    pub reason: String,
}
