//! Generic rule-quality suite. Every extended rule must ship >= 2 positive and >= 2 negative
//! fixtures (crates/qunoq-rules/fixtures/<rule-id>/{positive,negative}/*), every positive must
//! match, no negative may match, and no pattern may blow a time budget on adversarial lines.

use std::collections::HashSet;
use std::fs;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use qunoq_rules::{remediation, CompiledRule, LIBRARY_CATALOG, RULES};

fn fixture_dir(id: &str, kind: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("fixtures")
        .join(id)
        .join(kind)
}

fn read_fixtures(id: &str, kind: &str) -> Vec<(String, String)> {
    let Ok(dir) = fs::read_dir(fixture_dir(id, kind)) else {
        return Vec::new();
    };
    let mut out: Vec<_> = dir
        .filter_map(|e| e.ok())
        .filter(|e| e.path().is_file())
        .map(|e| {
            let name = e.file_name().to_string_lossy().into_owned();
            let text = fs::read_to_string(e.path()).expect("fixture is utf-8");
            (name, text)
        })
        .collect();
    out.sort();
    out
}

/// Matches the way the engine does: file context (`requires`), then per line, minus `not_patterns`.
fn matches_per_line(rule: &CompiledRule, text: &str) -> bool {
    rule.context_ok(text)
        && text
            .lines()
            .any(|line| rule.patterns.iter().any(|p| p.is_match(line)) && !rule.line_excluded(line))
}

fn extended() -> Vec<&'static CompiledRule> {
    RULES.iter().filter(|r| r.is_extended()).collect()
}

#[test]
fn rule_ids_are_unique() {
    let mut seen = HashSet::new();
    for r in RULES.iter() {
        assert!(seen.insert(r.id.clone()), "duplicate rule id {}", r.id);
    }
}

#[test]
fn extended_pack_has_at_least_150_rules() {
    assert!(extended().len() >= 150, "got {}", extended().len());
}

#[test]
fn every_extended_rule_has_two_positive_and_two_negative_fixtures() {
    for r in extended() {
        assert!(
            read_fixtures(&r.id, "positive").len() >= 2,
            "{}: positives",
            r.id
        );
        assert!(
            read_fixtures(&r.id, "negative").len() >= 2,
            "{}: negatives",
            r.id
        );
    }
}

#[test]
fn positive_fixtures_match_and_negative_fixtures_do_not() {
    for r in extended() {
        for (name, text) in read_fixtures(&r.id, "positive") {
            assert!(
                matches_per_line(r, &text),
                "{}: positive fixture {name} does not match",
                r.id
            );
            assert!(
                r.may_match(&text),
                "{}: literal gate rejects positive fixture {name}",
                r.id
            );
        }
        for (name, text) in read_fixtures(&r.id, "negative") {
            assert!(
                !matches_per_line(r, &text),
                "{}: negative fixture {name} matches",
                r.id
            );
        }
    }
}

#[test]
fn capture_groups_named_by_rules_exist_and_fire() {
    for r in extended() {
        for (label, group) in [
            ("algorithm_group", &r.algorithm_group),
            ("key_size_group", &r.key_size_group),
        ] {
            let Some(g) = group else { continue };
            let defined = r
                .patterns
                .iter()
                .any(|p| p.capture_names().flatten().any(|n| n == g));
            assert!(defined, "{}: {label} {g} not defined in pattern", r.id);
            let fired = read_fixtures(&r.id, "positive").iter().any(|(_, text)| {
                text.lines().any(|l| {
                    r.patterns
                        .iter()
                        .filter_map(|p| p.captures(l))
                        .any(|c| c.name(g).is_some())
                })
            });
            assert!(fired, "{}: {label} {g} never captured in positives", r.id);
        }
    }
}

#[test]
fn every_remediation_id_resolves() {
    for r in RULES.iter() {
        if let Some(id) = &r.remediation_id {
            assert!(
                remediation(id).is_some(),
                "{}: unknown remediation {id}",
                r.id
            );
        }
        if r.is_extended() {
            assert!(
                r.remediation_id.is_some(),
                "{}: missing remediation_id",
                r.id
            );
            assert!(
                !r.recommendation.is_empty(),
                "{}: empty recommendation",
                r.id
            );
        }
    }
    for e in LIBRARY_CATALOG.entries() {
        if let Some(id) = &e.remediation_id {
            assert!(
                remediation(id).is_some(),
                "lib {}: unknown remediation {id}",
                e.name
            );
        }
    }
}

#[test]
fn extended_rules_declare_classification_and_file_patterns() {
    for r in extended() {
        assert!(
            matches!(
                r.posture.as_deref(),
                Some("Vulnerable" | "Safe" | "PQC" | "Investigate")
            ),
            "{}: bad posture",
            r.id
        );
        assert!(!r.file_patterns.is_empty(), "{}: no file_patterns", r.id);
        assert!(!r.languages.is_empty(), "{}: no languages", r.id);
    }
}

/// The regex crate is linear-time, so there is no catastrophic backtracking to detect;
/// instead assert a wall-clock budget on adversarial long lines (guards against huge
/// bounded repeats and accidental quadratic behaviour in our own gate code).
#[test]
fn adversarial_long_lines_stay_within_time_budget() {
    const N: usize = 100_000;
    // Generous: debug builds of the regex engine are far slower than release.
    let budget = Duration::from_millis(1500);
    for r in extended() {
        let mut inputs: Vec<String> = vec![
            "a".repeat(N),
            " ".repeat(N),
            "(".repeat(N),
            ",".repeat(N),
            "\"'".repeat(N / 2),
            "0".repeat(N),
        ];
        if let Some((_, text)) = read_fixtures(&r.id, "positive").first() {
            let line = text.lines().next().unwrap_or("");
            let head: String = line.chars().take(24).collect();
            if !head.is_empty() {
                inputs.push(head.repeat(N / head.len().max(1)));
                inputs.push(format!("{line}{}", " ".repeat(N)));
                inputs.push(format!("{}{line}", "x".repeat(N)));
            }
        }
        let start = Instant::now();
        for input in &inputs {
            if r.may_match(input) {
                for p in &r.patterns {
                    let _ = p.is_match(input);
                    let _ = p.captures(input);
                }
            }
        }
        let took = start.elapsed();
        assert!(took < budget, "{} took {took:?} on adversarial input", r.id);
    }
}
