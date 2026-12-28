//! Detection rule packs ported from the quantum-scanner YAML plus the
//! algorithm knowledge base used for scoring and recommendations.

mod algo;
mod catalog;

use aho_corasick::AhoCorasick;
use once_cell::sync::Lazy;
use regex::Regex;
use serde::Deserialize;
use thiserror::Error;

pub use algo::{
    family_of, is_classically_broken, is_weak, key_bits_from, normalize_algorithm, risk_of,
    target_algo, AlgoInfo,
};
pub use catalog::{
    remediation, LibEntry, LibraryCatalog, Remediation, LIBRARY_CATALOG, LIBS_YAML, REMEDIATIONS,
    REMEDIATION_YAML,
};

pub const CODE_PATTERNS_YAML: &str = include_str!("../code_patterns.yaml");
pub const CODE_PATTERNS_EXTENDED_YAML: &str = include_str!("../code_patterns_extended.yaml");
pub const DEPENDENCIES_YAML: &str = include_str!("../dependencies.yaml");
pub const CERTIFICATES_YAML: &str = include_str!("../certificates.yaml");
pub const TLS_CONFIG_YAML: &str = include_str!("../tls_config.yaml");

#[derive(Debug, Error)]
pub enum RuleError {
    #[error("yaml: {0}")]
    Yaml(String),
    #[error("invalid regex in {id}: {reason}")]
    Regex { id: String, reason: String },
}

#[derive(Debug, Clone, Deserialize)]
pub struct RuleFile {
    pub rules: Vec<RawRule>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct RawRule {
    pub id: String,
    pub title: String,
    pub category: String,
    pub algorithm: String,
    pub severity: String,
    pub confidence: f64,
    pub patterns: Vec<String>,
    #[serde(default)]
    pub file_patterns: Vec<String>,
    /// Paths the rule never applies to, even when `file_patterns` match (e.g. a bundled copy of the very library
    /// whose API the rule looks for: its own tests and examples call that API, the project does not).
    #[serde(default)]
    pub exclude_paths: Vec<String>,
    /// File-level context: the rule only applies to files where one of these also matches
    /// (e.g. `sodium` for a libsodium call whose name other libraries share).
    #[serde(default)]
    pub requires: Vec<String>,
    /// File-level context: the rule does not apply to files where one of these matches
    /// (e.g. X25519 in a file that also does ML-KEM is one half of a post-quantum hybrid).
    #[serde(default)]
    pub requires_absent: Vec<String>,
    /// A matching line is skipped when one of these also matches it (e.g. `usedforsecurity=False`).
    #[serde(default)]
    pub not_patterns: Vec<String>,
    #[serde(default)]
    pub recommendation: String,
    #[serde(default)]
    pub extract_key_info: bool,
    /// Named capture group holding the algorithm token (normalised by `normalize_algorithm`).
    #[serde(default)]
    pub algorithm_group: Option<String>,
    /// Appended to a captured algorithm, e.g. `-ECB` for a cipher-mode rule.
    #[serde(default)]
    pub algorithm_suffix: Option<String>,
    /// Report every distinct algorithm on a matching line, not only the first, and keep them apart when several
    /// belong to one family (`[]tls.CurveID{tls.X25519, tls.CurveP256}`).
    #[serde(default)]
    pub all_algorithms: bool,
    /// Named capture group holding a key size in bits or an EC curve name.
    #[serde(default)]
    pub key_size_group: Option<String>,
    /// Forces the posture (`Vulnerable|Safe|PQC|Investigate`). Presence marks an "extended" rule.
    #[serde(default)]
    pub posture: Option<String>,
    /// Posture word of the source rule pack (vulnerable|weak|review|safe|pqc), docs only.
    #[serde(default)]
    pub source_status: Option<String>,
    #[serde(default)]
    pub primitive: Option<String>,
    #[serde(default)]
    pub usage: Option<String>,
    #[serde(default)]
    pub remediation_id: Option<String>,
    #[serde(default)]
    pub languages: Vec<String>,
    #[serde(default)]
    pub refs: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct CompiledRule {
    pub id: String,
    pub title: String,
    pub category: String,
    pub algorithm: String,
    pub severity: String,
    pub confidence: f64,
    pub patterns: Vec<Regex>,
    pub literals: Vec<String>,
    pub file_patterns: Vec<Regex>,
    pub exclude_paths: Vec<Regex>,
    pub requires: Vec<Regex>,
    pub requires_absent: Vec<Regex>,
    pub not_patterns: Vec<Regex>,
    pub recommendation: String,
    pub extract_key_info: bool,
    pub algorithm_group: Option<String>,
    pub algorithm_suffix: Option<String>,
    pub all_algorithms: bool,
    pub key_size_group: Option<String>,
    pub posture: Option<String>,
    pub source_status: Option<String>,
    pub primitive: Option<String>,
    pub usage: Option<String>,
    pub remediation_id: Option<String>,
    pub languages: Vec<String>,
    pub refs: Vec<String>,
    /// Sound per-rule literal gate: every match of any pattern starts with one of these.
    /// `None` when no such literal set exists, in which case the rule always runs.
    pub gate: Option<AhoCorasick>,
    /// The literals behind `gate`, so the engine can check every rule in one pass over a file.
    pub gate_literals: Option<Vec<Vec<u8>>>,
}

impl CompiledRule {
    /// Extended rules carry their own classification and are gated per rule instead of by
    /// the global prefilter.
    pub fn is_extended(&self) -> bool {
        self.posture.is_some()
    }

    /// Cheap pre-check: can this rule possibly match somewhere in `text`?
    pub fn may_match(&self, text: &str) -> bool {
        match &self.gate {
            Some(g) => g.is_match(text),
            None => true,
        }
    }

    /// Does the file give the context this rule needs (see `requires` and `requires_absent`)?
    pub fn context_ok(&self, text: &str) -> bool {
        (self.requires.is_empty() || self.requires.iter().any(|re| re.is_match(text)))
            && !self.requires_absent.iter().any(|re| re.is_match(text))
    }

    /// Is this matching line excluded by a `not_patterns` entry?
    pub fn line_excluded(&self, line: &str) -> bool {
        self.not_patterns.iter().any(|re| re.is_match(line))
    }

    pub fn matches_path(&self, path: &str) -> bool {
        if self.exclude_paths.iter().any(|re| re.is_match(path)) {
            return false;
        }
        self.file_patterns.is_empty() || self.file_patterns.iter().any(|re| re.is_match(path))
    }
}

fn compile(raw: RawRule) -> Result<CompiledRule, RuleError> {
    let mut patterns = Vec::new();
    let mut literals = Vec::new();
    for p in &raw.patterns {
        if let Some(lit) = extract_literal(p) {
            literals.push(lit);
        }
        let re = Regex::new(p).map_err(|e| RuleError::Regex {
            id: raw.id.clone(),
            reason: e.to_string(),
        })?;
        patterns.push(re);
    }
    let regexes = |list: &[String]| {
        list.iter()
            .map(|p| {
                Regex::new(p).map_err(|e| RuleError::Regex {
                    id: raw.id.clone(),
                    reason: e.to_string(),
                })
            })
            .collect::<Result<Vec<_>, _>>()
    };
    let file_patterns = regexes(&raw.file_patterns)?;
    let exclude_paths = regexes(&raw.exclude_paths)?;
    let requires = regexes(&raw.requires)?;
    let requires_absent = regexes(&raw.requires_absent)?;
    let not_patterns = regexes(&raw.not_patterns)?;
    // Every rule gets a sound literal gate when one exists; legacy rules without one fall back to the
    // global prefilter in the engine.
    let gate_literals = gate_literals(&raw.patterns);
    let gate = gate_literals
        .as_ref()
        .and_then(|l| AhoCorasick::new(l).ok());
    let recommendation = if raw.recommendation.trim().is_empty() {
        raw.remediation_id
            .as_deref()
            .and_then(remediation)
            .map(Remediation::text)
            .unwrap_or_default()
    } else {
        raw.recommendation.trim().to_string()
    };
    // Extended rules are gated per rule; legacy rules feed the global prefilter.
    if raw.posture.is_some() {
        literals.clear();
    }
    Ok(CompiledRule {
        id: raw.id,
        title: raw.title,
        category: raw.category,
        algorithm: raw.algorithm,
        severity: raw.severity,
        confidence: raw.confidence,
        patterns,
        literals,
        file_patterns,
        exclude_paths,
        requires,
        requires_absent,
        not_patterns,
        recommendation,
        extract_key_info: raw.extract_key_info,
        algorithm_group: raw.algorithm_group,
        algorithm_suffix: raw.algorithm_suffix,
        all_algorithms: raw.all_algorithms,
        key_size_group: raw.key_size_group,
        posture: raw.posture,
        source_status: raw.source_status,
        primitive: raw.primitive,
        usage: raw.usage,
        remediation_id: raw.remediation_id,
        languages: raw.languages,
        refs: raw.refs,
        gate,
        gate_literals,
    })
}

/// Required-prefix literals for a pattern set, via regex-syntax's literal extractor.
/// Returns `None` if any pattern can match without a known prefix (so the gate would be unsound).
/// Literals such that every match of any pattern contains one of them, or `None` if no such set exists.
fn gate_literals(patterns: &[String]) -> Option<Vec<Vec<u8>>> {
    let mut lits: Vec<Vec<u8>> = Vec::new();
    for p in patterns {
        let hir = regex_syntax::parse(p).ok()?;
        let seq = regex_syntax::hir::literal::Extractor::new().extract(&hir);
        let found = seq.literals()?;
        if found.is_empty() || found.iter().any(|l| l.as_bytes().is_empty()) {
            return None;
        }
        lits.extend(found.iter().map(|l| l.as_bytes().to_vec()));
    }
    Some(lits)
}

/// Pull a long alphanumeric literal out of a regex for the Aho-Corasick prefilter.
fn extract_literal(pat: &str) -> Option<String> {
    let mut best = String::new();
    let mut cur = String::new();
    for ch in pat.chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' || ch == '-' || ch == '.' || ch == '/' {
            cur.push(ch);
        } else {
            if cur.len() > best.len() {
                best = cur.clone();
            }
            cur.clear();
        }
    }
    if cur.len() > best.len() {
        best = cur;
    }
    if best.len() >= 4 {
        Some(best)
    } else {
        None
    }
}

fn load(yaml: &str) -> Result<Vec<CompiledRule>, RuleError> {
    let file: RuleFile = serde_yaml::from_str(yaml).map_err(|e| RuleError::Yaml(e.to_string()))?;
    file.rules.into_iter().map(compile).collect()
}

pub fn load_all() -> Result<Vec<CompiledRule>, RuleError> {
    let mut all = Vec::new();
    all.extend(load(CODE_PATTERNS_YAML)?);
    all.extend(load(CODE_PATTERNS_EXTENDED_YAML)?);
    all.extend(load(DEPENDENCIES_YAML)?);
    all.extend(load(CERTIFICATES_YAML)?);
    all.extend(load(TLS_CONFIG_YAML)?);
    Ok(all)
}

pub static RULES: Lazy<Vec<CompiledRule>> = Lazy::new(|| load_all().expect("bundled rules parse"));

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bundled_rules_compile() {
        let rules = load_all().unwrap();
        assert!(
            rules.len() >= 20,
            "expected ported YAML rules, got {}",
            rules.len()
        );
        assert!(rules.iter().any(|r| r.id == "RSA_KEYGEN_JAVA"));
        assert!(rules.iter().any(|r| r.id == "CERT_PEM_FILE"));
        assert!(rules.iter().any(|r| r.id == "TLS_RSA_CIPHER"));
        assert!(rules.iter().any(|r| r.id == "DEP_PYTHON_CRYPTO"));
    }

    #[test]
    fn java_rsa_pattern_hits() {
        let rules = load_all().unwrap();
        let r = rules.iter().find(|r| r.id == "RSA_KEYGEN_JAVA").unwrap();
        assert!(r
            .patterns
            .iter()
            .any(|p| p.is_match(r#"KeyPairGenerator.getInstance("RSA")"#)));
    }

    #[test]
    fn gate_is_sound_for_alternations_and_anchors() {
        let g =
            AhoCorasick::new(gate_literals(&["ssh-rsa|ssh-ed25519".to_string()]).unwrap()).unwrap();
        assert!(g.is_match("x ssh-rsa y"));
        assert!(g.is_match("x ssh-ed25519 y"));
        assert!(gate_literals(&["(?:^|\\s)(ssh-rsa)".to_string()]).is_none());
        assert!(gate_literals(&["\\w+".to_string()]).is_none());
    }

    #[test]
    fn extract_literal_finds_api() {
        assert_eq!(
            extract_literal(r"KeyPairGenerator\.getInstance"),
            Some("KeyPairGenerator".into())
        );
    }
}
