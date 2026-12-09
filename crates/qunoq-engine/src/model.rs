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
}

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
}
