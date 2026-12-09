//! `qunoq.toml`: what fails the build, what to skip, and which findings are accepted for now.

use anyhow::{bail, Context, Result};
use globset::{Glob, GlobMatcher};
use qunoq_engine::report::{path_kind, PathKind};
use qunoq_engine::{CryptoAsset, Finding, Severity};
use serde::Deserialize;
use std::path::Path;

pub const FILE_NAME: &str = "qunoq.toml";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailOn {
    Never,
    At(Severity),
}

impl FailOn {
    pub fn parse(s: &str) -> Result<Self> {
        Ok(match s.to_ascii_lowercase().as_str() {
            "never" | "none" | "off" => Self::Never,
            "critical" => Self::At(Severity::Critical),
            "high" => Self::At(Severity::High),
            "medium" => Self::At(Severity::Medium),
            "low" => Self::At(Severity::Low),
            other => bail!("unknown severity {other:?} (use critical, high, medium, low or never)"),
        })
    }
    pub fn label(self) -> &'static str {
        match self {
            Self::Never => "never",
            Self::At(s) => s.as_str(),
        }
    }
    pub fn blocks(self, s: Severity) -> bool {
        let rank = |s: Severity| match s {
            Severity::Critical => 4,
            Severity::High => 3,
            Severity::Medium => 2,
            Severity::Low => 1,
            Severity::Info => 0,
        };
        match self {
            Self::Never => false,
            Self::At(min) => rank(s) >= rank(min) && s != Severity::Info,
        }
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawPolicy {
    fail_on: Option<String>,
    #[serde(default)]
    exclude: Vec<String>,
    /// "source" (default): only first-party source can fail the build. "all": tests and vendored code too.
    gate: Option<String>,
    #[serde(default)]
    allow: Vec<RawAllow>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawAllow {
    algorithm: Option<String>,
    rule: Option<String>,
    path: Option<String>,
    reason: String,
    expires: Option<String>,
}

pub struct Allow {
    algorithm: Option<String>,
    rule: Option<String>,
    path: Option<GlobMatcher>,
    pub reason: String,
    expires: Option<chrono::NaiveDate>,
}

pub struct Policy {
    pub fail_on: FailOn,
    pub exclude: Vec<String>,
    pub gate_all_paths: bool,
    pub allow: Vec<Allow>,
    pub source: Option<String>,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            fail_on: FailOn::Never,
            exclude: Vec::new(),
            gate_all_paths: false,
            allow: Vec::new(),
            source: None,
        }
    }
}

impl Policy {
    pub fn load(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("reading policy {}", path.display()))?;
        let raw: RawPolicy =
            toml::from_str(&text).with_context(|| format!("parsing policy {}", path.display()))?;
        let mut allow = Vec::new();
        for a in raw.allow {
            if a.algorithm.is_none() && a.rule.is_none() && a.path.is_none() {
                bail!(
                    "{}: every [[allow]] needs at least one of algorithm, rule or path",
                    path.display()
                );
            }
            let expires = a
                .expires
                .as_deref()
                .map(|d| chrono::NaiveDate::parse_from_str(d, "%Y-%m-%d"))
                .transpose()
                .with_context(|| format!("{}: expires must be YYYY-MM-DD", path.display()))?;
            allow.push(Allow {
                algorithm: a.algorithm,
                rule: a.rule,
                path: a
                    .path
                    .map(|p| Glob::new(&p).map(|g| g.compile_matcher()))
                    .transpose()?,
                reason: a.reason,
                expires,
            });
        }
        Ok(Self {
            fail_on: raw
                .fail_on
                .as_deref()
                .map(FailOn::parse)
                .transpose()?
                .unwrap_or(FailOn::At(Severity::High)),
            exclude: raw.exclude,
            gate_all_paths: match raw.gate.as_deref() {
                None | Some("source") => false,
                Some("all") => true,
                Some(other) => bail!(
                    "{}: gate must be \"source\" or \"all\", not {other:?}",
                    path.display()
                ),
            },
            allow,
            source: Some(path.display().to_string()),
        })
    }

    /// The reason a finding is accepted, if an unexpired allow entry matches it.
    pub fn allowed(&self, asset: &CryptoAsset) -> Option<&str> {
        let today = chrono::Utc::now().date_naive();
        self.allow.iter().find_map(|a| {
            if a.expires.map(|d| today > d).unwrap_or(false) {
                return None;
            }
            let algo_ok = a
                .algorithm
                .as_deref()
                .map(|x| {
                    asset.algorithm.eq_ignore_ascii_case(x)
                        || asset.family.eq_ignore_ascii_case(x)
                        || asset.algorithm.starts_with(x)
                })
                .unwrap_or(true);
            let rule_ok = a
                .rule
                .as_deref()
                .map(|r| asset.rule_id == r)
                .unwrap_or(true);
            let path_ok = a
                .path
                .as_ref()
                .map(|g| g.is_match(&asset.path))
                .unwrap_or(true);
            (algo_ok && rule_ok && path_ok).then_some(a.reason.as_str())
        })
    }

    /// Does this finding fail the build?
    pub fn blocks(&self, f: &Finding, asset: &CryptoAsset) -> bool {
        self.fail_on.blocks(f.severity)
            && (self.gate_all_paths || path_kind(&asset.path) == PathKind::Source)
    }
}

/// Starter policy written by `qunoq init`.
pub const TEMPLATE: &str = r#"# Qunoq policy. Docs: https://github.com/qunoq-hq/qunoq-scanner/blob/main/docs/policy.md

# Fail the build when a finding is at or above this severity: critical, high, medium, low or never.
fail_on = "high"

# Which findings can fail the build: "source" (first-party code only) or "all" (tests and vendored code too).
gate = "source"

# Paths to skip, as gitignore-style globs.
exclude = []

# Accepted findings. They still appear in reports (as suppressed in SARIF) but never fail the build.
# Every entry needs a reason; add an expiry date so exceptions get reviewed.
#
# [[allow]]
# algorithm = "RSA"
# path = "src/legacy/**"
# reason = "Partner API only accepts RSA signatures until its 2027 upgrade"
# expires = "2027-06-30"
"#;

#[cfg(test)]
mod tests {
    use super::*;

    fn asset(path: &str, algo: &str) -> CryptoAsset {
        CryptoAsset {
            id: "a".into(),
            asset_type: "code".into(),
            path: path.into(),
            line: Some(1),
            algorithm: algo.into(),
            family: "RSA".into(),
            purpose: "Key exchange".into(),
            library: None,
            key_size: None,
            confidence: 0.9,
            quantum_posture: "Vulnerable".into(),
            evidence: String::new(),
            rule_id: "R1".into(),
            recommendation: String::new(),
            snippet: String::new(),
            snippet_start: 0,
        }
    }

    #[test]
    fn parses_and_matches() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("qunoq.toml");
        std::fs::write(&p, "fail_on = \"medium\"\n[[allow]]\nalgorithm = \"RSA\"\npath = \"legacy/**\"\nreason = \"partner\"\n[[allow]]\nrule = \"R1\"\nreason = \"old\"\nexpires = \"2001-01-01\"\n").unwrap();
        let pol = Policy::load(&p).unwrap();
        assert_eq!(pol.fail_on, FailOn::At(Severity::Medium));
        assert_eq!(
            pol.allowed(&asset("legacy/a.go", "RSA-2048")),
            Some("partner")
        );
        assert_eq!(
            pol.allowed(&asset("src/a.go", "RSA-2048")),
            None,
            "expired entry must not apply"
        );
    }

    #[test]
    fn rejects_unknown_keys_and_empty_allow() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("qunoq.toml");
        std::fs::write(&p, "fail_onn = \"high\"\n").unwrap();
        assert!(Policy::load(&p).is_err());
        std::fs::write(&p, "[[allow]]\nreason = \"x\"\n").unwrap();
        assert!(Policy::load(&p).is_err());
        std::fs::write(&p, TEMPLATE).unwrap();
        assert!(Policy::load(&p).is_ok());
    }

    #[test]
    fn gate_ignores_tests_by_default() {
        let pol = Policy {
            fail_on: FailOn::At(Severity::High),
            ..Policy::default()
        };
        let f = Finding {
            id: "f".into(),
            asset_id: "a".into(),
            severity: Severity::High,
            status: "Open".into(),
            title: String::new(),
            score: None,
            tier: None,
        };
        assert!(pol.blocks(&f, &asset("src/a.go", "RSA")));
        assert!(!pol.blocks(&f, &asset("tests/a.go", "RSA")));
    }
}
