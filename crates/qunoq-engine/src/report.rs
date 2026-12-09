//! Readiness summary: grade, counts, inventory and the fixes that would move the grade most.
//!
//! The formula matches the free scan on qunoq.com, so a repository gets the same grade from the CLI
//! and from the website.

use crate::model::{CryptoAsset, Finding, ScanResult, Severity};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::sync::OnceLock;

/// Findings in tests, examples and vendored code count for a quarter in the grade.
pub const NON_SOURCE_WEIGHT: f64 = 0.25;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PathKind {
    Source,
    Test,
    Vendor,
}

impl PathKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Source => "source",
            Self::Test => "test",
            Self::Vendor => "vendor",
        }
    }
}

fn vendor_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(^|/)(vendor|vendored|node_modules|bower_components|third[_-]?party|3rd[_-]?party|external|externals|deps|libs|pods|carthage|site-packages|dist-packages|\.venv|venv|[^/]+-sdk)/|(^|/)[a-z][\w.]*-v?\d+\.\d+(\.\d+)?/")
            .unwrap()
    })
}

fn test_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(^|/)(tests?|__tests__|spec|specs|e2e|fixtures?|testdata|examples?|samples?)/|[._-](test|spec)\.[a-z]+$")
            .unwrap()
    })
}

/// Whether a path holds first-party code, tests/examples, or someone else's code.
pub fn path_kind(path: &str) -> PathKind {
    let p = path.to_ascii_lowercase();
    if vendor_re().is_match(&p) {
        PathKind::Vendor
    } else if test_re().is_match(&p) {
        PathKind::Test
    } else {
        PathKind::Source
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
pub struct Counts {
    pub critical: usize,
    pub high: usize,
    pub medium: usize,
    pub low: usize,
}

impl Counts {
    pub fn total(&self) -> usize {
        self.critical + self.high + self.medium + self.low
    }
    pub fn add(&mut self, s: Severity) {
        match s {
            Severity::Critical => self.critical += 1,
            Severity::High => self.high += 1,
            Severity::Medium => self.medium += 1,
            Severity::Low | Severity::Info => self.low += 1,
        }
    }
}

/// 0-100 readiness score from severity counts (non-source findings already down-weighted).
pub fn readiness(critical: f64, high: f64, medium: f64, low: f64) -> u8 {
    let penalty = critical * 12.0 + high * 6.0 + medium * 2.5 + low * 0.5;
    (100.0 * (-penalty / 60.0).exp()).round() as u8
}

pub fn letter(score: u8) -> &'static str {
    match score {
        90..=255 => "A",
        75..=89 => "B",
        60..=74 => "C",
        40..=59 => "D",
        _ => "F",
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InventoryRow {
    pub algorithm: String,
    pub family: String,
    pub posture: String,
    pub purpose: String,
    pub count: usize,
    pub files: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TopFix {
    pub algorithm: String,
    pub findings: usize,
    pub score_after: u8,
    pub lift: u8,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Posture {
    pub vulnerable: usize,
    pub investigate: usize,
    pub safe: usize,
    pub pqc: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Summary {
    pub grade: String,
    pub score: u8,
    pub counts: Counts,
    /// Findings outside first-party source (tests, examples, vendored code).
    pub non_source: usize,
    pub posture: Posture,
    pub inventory: Vec<InventoryRow>,
    pub top_fixes: Vec<TopFix>,
}

/// One finding joined with its asset, in display order.
pub struct Row<'a> {
    pub finding: &'a Finding,
    pub asset: &'a CryptoAsset,
    pub kind: PathKind,
}

fn sev_rank(s: Severity) -> u8 {
    match s {
        Severity::Critical => 0,
        Severity::High => 1,
        Severity::Medium => 2,
        Severity::Low => 3,
        Severity::Info => 4,
    }
}

/// Findings joined to assets: severity first, first-party source before tests and vendored code, then priority.
pub fn rows<'a>(result: &'a ScanResult, findings: &'a [Finding]) -> Vec<Row<'a>> {
    let by_id: HashMap<&str, &CryptoAsset> =
        result.assets.iter().map(|a| (a.id.as_str(), a)).collect();
    let mut out: Vec<Row> = findings
        .iter()
        .filter_map(|f| {
            let asset = by_id.get(f.asset_id.as_str())?;
            Some(Row {
                finding: f,
                asset,
                kind: path_kind(&asset.path),
            })
        })
        .collect();
    out.sort_by(|x, y| {
        sev_rank(x.finding.severity)
            .cmp(&sev_rank(y.finding.severity))
            .then((x.kind != PathKind::Source).cmp(&(y.kind != PathKind::Source)))
            .then(
                y.finding
                    .score
                    .unwrap_or(0)
                    .cmp(&x.finding.score.unwrap_or(0)),
            )
            .then(x.asset.path.cmp(&y.asset.path))
            .then(x.asset.line.cmp(&y.asset.line))
    });
    out
}

/// Summarize a scan. `findings` is passed separately so callers can drop findings a policy allows.
pub fn summarize(result: &ScanResult, findings: &[Finding]) -> Summary {
    let rows = rows(result, findings);
    let mut counts = Counts::default();
    let mut weighted = [0f64; 4];
    let mut non_source = 0;
    let mut by_algo: BTreeMap<String, ([f64; 4], usize)> = BTreeMap::new();
    for r in &rows {
        counts.add(r.finding.severity);
        let w = if r.kind == PathKind::Source {
            1.0
        } else {
            NON_SOURCE_WEIGHT
        };
        if r.kind != PathKind::Source {
            non_source += 1;
        }
        let i = (sev_rank(r.finding.severity) as usize).min(3);
        weighted[i] += w;
        let e = by_algo.entry(r.asset.algorithm.clone()).or_default();
        e.0[i] += w;
        e.1 += 1;
    }
    let score = readiness(weighted[0], weighted[1], weighted[2], weighted[3]);
    let mut top_fixes: Vec<TopFix> = by_algo
        .into_iter()
        .map(|(algorithm, (w, n))| {
            let after = readiness(
                weighted[0] - w[0],
                weighted[1] - w[1],
                weighted[2] - w[2],
                weighted[3] - w[3],
            );
            TopFix {
                algorithm,
                findings: n,
                score_after: after,
                lift: after.saturating_sub(score),
            }
        })
        .filter(|f| f.lift > 0)
        .collect();
    top_fixes.sort_by(|a, b| b.lift.cmp(&a.lift).then(a.algorithm.cmp(&b.algorithm)));
    top_fixes.truncate(3);

    let mut posture = Posture {
        vulnerable: 0,
        investigate: 0,
        safe: 0,
        pqc: 0,
    };
    let mut inv: BTreeMap<String, (InventoryRow, std::collections::HashSet<&str>)> =
        BTreeMap::new();
    for a in &result.assets {
        match a.quantum_posture.as_str() {
            "Vulnerable" => posture.vulnerable += 1,
            "Investigate" => posture.investigate += 1,
            "PQC" => posture.pqc += 1,
            _ => posture.safe += 1,
        }
        let e = inv.entry(a.algorithm.clone()).or_insert_with(|| {
            (
                InventoryRow {
                    algorithm: a.algorithm.clone(),
                    family: a.family.clone(),
                    posture: a.quantum_posture.clone(),
                    purpose: a.purpose.clone(),
                    count: 0,
                    files: 0,
                },
                Default::default(),
            )
        });
        e.0.count += 1;
        e.1.insert(a.path.as_str());
    }
    let rank = |p: &str| match p {
        "Vulnerable" => 0,
        "Investigate" => 1,
        "PQC" => 2,
        _ => 3,
    };
    let mut inventory: Vec<InventoryRow> = inv
        .into_values()
        .map(|(mut row, files)| {
            row.files = files.len();
            row
        })
        .collect();
    inventory.sort_by(|a, b| {
        rank(&a.posture)
            .cmp(&rank(&b.posture))
            .then(b.count.cmp(&a.count))
    });

    Summary {
        grade: letter(score).into(),
        score,
        counts,
        non_source,
        posture,
        inventory,
        top_fixes,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn path_kinds() {
        assert_eq!(path_kind("src/main.go"), PathKind::Source);
        assert_eq!(path_kind("src/tests/a.py"), PathKind::Test);
        assert_eq!(path_kind("pkg/a_test.go"), PathKind::Test);
        assert_eq!(path_kind("node_modules/x/index.js"), PathKind::Vendor);
        assert_eq!(
            path_kind("usr/lib/python3/site-packages/x.py"),
            PathKind::Vendor
        );
        assert_eq!(
            path_kind("third_party/guzzle-7.8.1/src/a.php"),
            PathKind::Vendor
        );
    }

    #[test]
    fn grades_match_site() {
        assert_eq!(readiness(0.0, 0.0, 0.0, 0.0), 100);
        assert_eq!(letter(readiness(0.0, 1.0, 0.0, 0.0)), "A"); // 90
        assert_eq!(readiness(0.0, 1.0, 0.0, 0.0), 90);
        assert_eq!(readiness(1.0, 1.0, 0.0, 0.0), 74);
        assert_eq!(letter(74), "C");
        assert_eq!(letter(readiness(5.0, 5.0, 0.0, 0.0)), "F");
    }
}
