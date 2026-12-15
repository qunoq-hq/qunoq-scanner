//! Readiness summary: grade, counts, inventory and the fixes that would move the grade most.
//!
//! The formula matches the free scan on qunoq.com, so a repository gets the same grade from the CLI
//! and from the website.

use crate::model::{CryptoAsset, Finding, ScanResult, Severity};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::sync::OnceLock;

/// Vendored code ships with the product, so its findings count, but for a quarter: you fix them by upgrading,
/// not by changing your own code.
pub const VENDOR_WEIGHT: f64 = 0.25;
/// Tests, examples, fixtures and docs don't ship. Their findings are listed but don't move the grade.
pub const TEST_WEIGHT: f64 = 0.0;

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
        Regex::new(concat!(
            r"(^|/)(vendor|vendored|node_modules|bower_components|third[_-]?party|3rd[_-]?party|external|externals|deps|libs|pods|carthage|site-packages|dist-packages|\.venv|venv|[^/]*upstream|[^/]+-sdk)/|(^|/)[a-z][\w.]*-v?\d+\.\d+(\.\d+)?/",
            // A bundled copy of libsecp256k1 (bitcoin's src/secp256k1/, rust-secp256k1's depend/secp256k1/): the
            // library's own sources, tests and examples, not calls the project makes. The library's own repository
            // has no secp256k1/ folder above include/ or src/, so it still reads as source there.
            r"|(^|/)(lib)?secp256k1(-zkp)?/(include|src|examples|contrib|ci|tools|doc|cmake)/",
        ))
            .unwrap()
    })
}

fn test_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(concat!(
            r"(^|/)(tests?|__tests__|spec|specs|e2e|it|fixtures?|testdata|test[-_]?data|testing|testutils?|",
            r"test[-_]?(ca|certs?|keys?|vectors?|utils?|support|resources|helpers?|files|assets)|",
            r"mocks?|__mocks__|stubs?|benches|benchmarks?|bogo|examples?|samples?|demos?|docs?|documentation|",
            // Fuzzing inputs (libsignal's fuzz/seeds/, a corpus of sample files) and CI configuration with its
            // fixtures (vault's .github/actions/.../reject_chains/): none of it ships.
            r"fuzz|fuzzing|fuzzers?|fuzz[-_]targets?|corpus|corpora|\.github)/",
            // certbot_integration_tests/, certbot-compatibility-test/, nginx-roundtrip-testdata/
            r"|(^|/)[^/]*[a-z0-9][-_](tests?|testdata|test[-_]data|fixtures)/",
            // a_test.go, a.test.ts, a.spec.js, a.tests.js, test_a.py, conftest.py
            r"|[._-](test|tests|spec|specs)\.[a-z]+$|(^|/)test_[^/]*\.py$|(^|/)conftest\.py$",
        ))
            .unwrap()
    })
}

/// `CacheStoreTest.php`, `RsaKeyTests.java`: a capital T, so `latest.java` stays source.
fn camel_test_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"[a-z0-9]Tests?\.(java|kt|scala|groovy|cs|swift|php|m)$").unwrap()
    })
}

/// Whether a path holds first-party code, tests/examples, or someone else's code.
pub fn path_kind(path: &str) -> PathKind {
    let p = path.to_ascii_lowercase();
    if vendor_re().is_match(&p) {
        PathKind::Vendor
    } else if test_re().is_match(&p) || camel_test_re().is_match(path) {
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
    /// What to move to, e.g. "ML-DSA" or "X25519MLKEM768 (hybrid)". Empty when there is no single answer.
    pub replace_with: String,
    /// Graded findings only (tests excluded).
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
    /// Findings outside first-party code (`in_tests + in_vendor`).
    pub non_source: usize,
    pub in_tests: usize,
    pub in_vendor: usize,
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

/// What to move an algorithm to, judged by what the code uses it for.
pub fn replacement_for(
    algorithm: &str,
    purposes: Option<&std::collections::BTreeSet<&str>>,
) -> String {
    let a = algorithm.to_ascii_uppercase();
    let uses = |p: &[&str]| purposes.is_some_and(|set| set.iter().any(|u| p.contains(u)));
    let signing = uses(&[
        "Digital signature",
        "Certificate",
        "Code signing",
        "Authentication",
    ]);
    let exchange = uses(&["Key exchange", "Data encryption", "SSH", "VPN"]);
    // A key generated or loaded with no use in sight: next to signatures of the same algorithm it is most likely
    // one of their keys; alone, it is treated like key exchange, the riskier use.
    let unsure = uses(&["Encryption or signing", "Key generation"]);
    let r = if a.contains("ECB") {
        "AES-GCM"
    } else if a.starts_with("MD5") || a.starts_with("MD4") || a.starts_with("SHA-1") || a == "SHA1"
    {
        "SHA-256"
    } else if a.starts_with("3DES")
        || a.starts_with("DES")
        || a.starts_with("TRIPLE")
        || a.starts_with("RC4")
        || a.starts_with("RC2")
        || a.starts_with("BLOWFISH")
    {
        "AES-256-GCM"
    } else if a.starts_with("OPENSSL 1")
        || a.starts_with("OPENSSL 3.0")
        || a.starts_with("OPENSSL 3.1")
    {
        "OpenSSL 3.5 or later"
    } else if a.starts_with("TLS") || a.starts_with("SSL") {
        "TLS 1.3"
    } else if a.starts_with("ECDH")
        || a.starts_with("X25519")
        || a.starts_with("X448")
        || a == "DH"
        || a.starts_with("DH-")
    {
        "X25519MLKEM768 (hybrid)"
    } else if a.starts_with("ECDSA")
        || a.starts_with("SCHNORR")
        || a.starts_with("ED25519")
        || a.starts_with("ED448")
        || a.starts_with("EDDSA")
        || a.starts_with("DSA")
    {
        "ML-DSA"
    } else if a.starts_with("RSA") {
        match (signing, exchange || (unsure && !signing)) {
            (true, false) => "ML-DSA",
            (false, true) => "ML-KEM",
            _ => "ML-KEM or ML-DSA",
        }
    } else {
        ""
    };
    r.to_string()
}

/// Summarize a scan. `findings` is passed separately so callers can drop findings a policy allows.
pub fn summarize(result: &ScanResult, findings: &[Finding]) -> Summary {
    let rows = rows(result, findings);
    let mut counts = Counts::default();
    let mut weighted = [0f64; 4];
    let (mut in_tests, mut in_vendor) = (0, 0);
    let mut by_algo: BTreeMap<String, ([f64; 4], usize)> = BTreeMap::new();
    let mut purposes: HashMap<String, std::collections::BTreeSet<&str>> = HashMap::new();
    for r in &rows {
        counts.add(r.finding.severity);
        let w = match r.kind {
            PathKind::Source => 1.0,
            PathKind::Vendor => {
                in_vendor += 1;
                VENDOR_WEIGHT
            }
            PathKind::Test => {
                in_tests += 1;
                TEST_WEIGHT
            }
        };
        let i = (sev_rank(r.finding.severity) as usize).min(3);
        weighted[i] += w;
        let e = by_algo.entry(r.asset.algorithm.clone()).or_default();
        e.0[i] += w;
        if w > 0.0 {
            e.1 += 1;
            purposes
                .entry(r.asset.algorithm.clone())
                .or_default()
                .insert(r.asset.purpose.as_str());
        }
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
                replace_with: replacement_for(&algorithm, purposes.get(&algorithm)),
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
        // Detectors spell an unidentified algorithm "unknown" or "Unknown": one row either way.
        let name = if a.algorithm.eq_ignore_ascii_case("unknown") {
            "Unknown".to_string()
        } else {
            a.algorithm.clone()
        };
        let e = inv.entry(name.clone()).or_insert_with(|| {
            (
                InventoryRow {
                    algorithm: name,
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
        non_source: in_tests + in_vendor,
        in_tests,
        in_vendor,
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
        let set = |v: &[&'static str]| {
            v.iter()
                .copied()
                .collect::<std::collections::BTreeSet<&str>>()
        };
        assert_eq!(
            replacement_for("RSA-2048", Some(&set(&["Certificate"]))),
            "ML-DSA"
        );
        assert_eq!(
            replacement_for("RSA", Some(&set(&["Key exchange"]))),
            "ML-KEM"
        );
        assert_eq!(
            replacement_for("RSA", Some(&set(&["Key exchange", "Digital signature"]))),
            "ML-KEM or ML-DSA"
        );
        // Keys with no use in sight follow the rest of the algorithm's uses.
        assert_eq!(
            replacement_for("RSA", Some(&set(&["Key generation", "Digital signature"]))),
            "ML-DSA"
        );
        assert_eq!(
            replacement_for("RSA-2048", Some(&set(&["Key generation", "Certificate"]))),
            "ML-DSA"
        );
        assert_eq!(
            replacement_for("RSA", Some(&set(&["Key generation"]))),
            "ML-KEM"
        );
        assert_eq!(
            replacement_for(
                "RSA",
                Some(&set(&[
                    "Encryption or signing",
                    "Data encryption",
                    "Digital signature"
                ]))
            ),
            "ML-KEM or ML-DSA"
        );
        assert_eq!(replacement_for("ECDSA-P256", None), "ML-DSA");
        assert_eq!(replacement_for("X25519", None), "X25519MLKEM768 (hybrid)");
        assert_eq!(replacement_for("AES-ECB", None), "AES-GCM");
        assert_eq!(replacement_for("SHA-1", None), "SHA-256");
        assert_eq!(path_kind("src/tests/a.py"), PathKind::Test);
        assert_eq!(path_kind("pkg/a_test.go"), PathKind::Test);
        for p in [
            "test-ca/rsa-2048/end.cert",
            "bogo/keys/key.pem",
            "test/schema.tests.js",
            "tests/test_pkey.py",
            "src/conftest.py",
            "src/test/java/io/jsonwebtoken/RsaTest.java",
            "lib/Cache/CacheFileStoreTest.php",
            "pkg/testutil/certs.go",
            "internal/mocks/signer.go",
            "docs/guide/example.py",
            "certbot-ci/src/certbot_integration_tests/assets/key.pem",
            "certbot-compatibility-test/nginx/a.conf",
            "nginx/nginx-roundtrip-testdata/ssl.conf",
            // libsignal's fuzz seed, a sample corpus, vault's CI test chains
            "rust/attest/fuzz/seeds/dcap/cds2_test",
            "fuzzing/corpus/x509/cert.der",
            "corpus/a.pem",
            ".github/actions/containerize/reject_chains/a.pem",
        ] {
            assert_eq!(path_kind(p), PathKind::Test, "{p}");
        }
        for p in [
            "src/latest.java",
            "src/contest.py",
            "src/attestation.go",
            "src/testimonial.rb",
            "src/latest/keys.go",
            "src/protest_api.py",
        ] {
            assert_eq!(path_kind(p), PathKind::Source, "{p}");
        }
        assert_eq!(
            path_kind("scripts/copy_from_upstream/faest/api.h"),
            PathKind::Vendor
        );
        assert_eq!(path_kind("node_modules/x/index.js"), PathKind::Vendor);
        // A bundled libsecp256k1 is vendored; the library's own repository and Go wrappers around it are not.
        for p in [
            "src/secp256k1/src/secp256k1.c",
            "crypto/secp256k1/libsecp256k1/include/secp256k1.h",
            "secp256k1-sys/depend/secp256k1/src/tests.c",
        ] {
            assert_eq!(path_kind(p), PathKind::Vendor, "{p}");
        }
        assert_eq!(path_kind("src/secp256k1.c"), PathKind::Source);
        assert_eq!(path_kind("crypto/secp256k1/secp256.go"), PathKind::Source);
        assert_eq!(path_kind("src/key.cpp"), PathKind::Source);
        assert_eq!(replacement_for("Schnorr-secp256k1", None), "ML-DSA");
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
