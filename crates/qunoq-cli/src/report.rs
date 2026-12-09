//! What one CLI run produced, and how it is rendered: terminal text, Markdown, JSON and HTML.

use crate::policy::FailOn;
use crate::style::Style;
use qunoq_engine::report::{path_kind, rows, PathKind, Summary};
use qunoq_engine::{Finding, ScanResult};
use qunoq_probe::ssh::SshReport;
use qunoq_probe::tls::TlsReport;
use serde_json::{json, Value};
use std::fmt::Write as _;
use std::time::Duration;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

pub struct Gate {
    pub fail_on: FailOn,
    pub all_paths: bool,
    pub blocking: usize,
    pub policy: Option<String>,
}

impl Gate {
    pub fn failed(&self) -> bool {
        self.blocking > 0
    }
    fn describe(&self) -> String {
        match self.fail_on {
            FailOn::Never => "report only (no fail threshold)".into(),
            FailOn::At(s) => format!(
                "fail on {} or above{}",
                s.as_str(),
                if self.all_paths {
                    ""
                } else {
                    " in first-party code"
                }
            ),
        }
    }
}

pub struct ScanReport {
    pub target: String,
    pub kind: &'static str,
    pub image: Option<String>,
    pub result: ScanResult,
    pub active: Vec<Finding>,
    pub suppressed: Vec<(Finding, String)>,
    pub summary: Summary,
    pub gate: Gate,
    pub elapsed: Duration,
}

pub struct EndpointReport {
    pub tls: Vec<TlsReport>,
    pub ssh: Vec<SshReport>,
    pub errors: Vec<(String, String)>,
    pub gate: Gate,
}

fn plural(n: usize, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

fn loc(path: &str, line: Option<u32>) -> String {
    match line {
        Some(l) if l > 0 => format!("{path}:{l}"),
        _ => path.to_string(),
    }
}

fn clip(s: &str, n: usize) -> String {
    if s.chars().count() <= n {
        s.to_string()
    } else {
        format!("{}…", s.chars().take(n - 1).collect::<String>())
    }
}

// ---------- terminal ----------

pub fn text_scan(r: &ScanReport, st: Style, all: bool) -> String {
    let s = &r.summary;
    let mut o = String::new();
    let _ = writeln!(o);
    let _ = writeln!(
        o,
        " {}  {}",
        st.bold(&format!("qunoq {VERSION}")),
        st.dim("post-quantum readiness scan")
    );
    let _ = writeln!(o);
    let target = match &r.image {
        Some(tag) => format!("{} ({tag})", r.target),
        None => r.target.clone(),
    };
    let _ = writeln!(
        o,
        " {}  {} {}",
        st.dim("Target "),
        target,
        st.dim(&format!("({})", r.kind))
    );
    let _ = writeln!(
        o,
        " {}  {} in {:.1}s, {} found",
        st.dim("Scanned"),
        plural(r.result.files_scanned, "file", "files"),
        r.elapsed.as_secs_f64(),
        plural(r.result.assets.len(), "crypto asset", "crypto assets"),
    );
    let _ = writeln!(o);
    let _ = writeln!(
        o,
        " {}  {} {}",
        st.grade(&s.grade),
        st.bold(&format!("{}/100", s.score)),
        st.dim("quantum readiness")
    );
    let c = &s.counts;
    let mut parts = Vec::new();
    if c.critical > 0 {
        parts.push(st.bold(&format!("{} critical", c.critical)));
    }
    parts.push(format!("{} high", c.high));
    parts.push(format!("{} medium", c.medium));
    parts.push(format!("{} low", c.low));
    let mut notes = Vec::new();
    if s.in_tests > 0 {
        notes.push(format!("{} in tests, not graded", s.in_tests));
    }
    if s.in_vendor > 0 {
        notes.push(format!("{} in vendored code, weighted lower", s.in_vendor));
    }
    let extra = if notes.is_empty() {
        String::new()
    } else {
        st.dim(&format!("   ({})", notes.join("; ")))
    };
    let _ = writeln!(
        o,
        " {}  {}{}",
        st.dim("Findings"),
        parts.join(st.dim(" · ").as_str()),
        extra
    );
    if !r.suppressed.is_empty() {
        let _ = writeln!(
            o,
            " {}  {}",
            st.dim("Allowed "),
            plural(
                r.suppressed.len(),
                "finding accepted by policy",
                "findings accepted by policy"
            )
        );
    }

    let list = rows(&r.result, &r.active);
    if list.is_empty() {
        let _ = writeln!(o);
        let _ = writeln!(
            o,
            " {}",
            st.green("No quantum-vulnerable or broken cryptography found.")
        );
    } else {
        let _ = writeln!(o);
        let _ = writeln!(o, " {}", st.bold("Findings"));
        let limit = if all { list.len() } else { 10 };
        for row in list.iter().take(limit) {
            let a = row.asset;
            let tag = match row.kind {
                PathKind::Source => String::new(),
                k => st.dim(&format!(" [{}]", k.as_str())),
            };
            let _ = writeln!(
                o,
                "  {} {:<22} {:<18} {}{}",
                st.severity(row.finding.severity),
                clip(&a.algorithm, 22),
                clip(&a.purpose, 18),
                st.cyan(&loc(&a.path, a.line)),
                tag
            );
            if !a.recommendation.is_empty() {
                let _ = writeln!(
                    o,
                    "  {}{}",
                    " ".repeat(9),
                    st.dim(&format!("→ {}", clip(&a.recommendation, 110)))
                );
            }
        }
        if list.len() > limit {
            let _ = writeln!(o, "  {}", st.dim(&format!("… {} more. Use --all to list everything, or --html report.html for the full report.", list.len() - limit)));
        }
    }

    if !s.top_fixes.is_empty() {
        let _ = writeln!(o);
        let _ = writeln!(o, " {}", st.bold("Biggest wins"));
        for f in &s.top_fixes {
            let _ = writeln!(
                o,
                "  Replace {:<26} {}  {} → {}",
                f.algorithm,
                st.dim(&format!(
                    "{:>14}",
                    plural(f.findings, "finding", "findings")
                )),
                s.score,
                st.green(&format!("{} (+{})", f.score_after, f.lift))
            );
        }
    }

    if !s.inventory.is_empty() {
        let _ = writeln!(o);
        let _ = writeln!(o, " {}", st.bold("Inventory"));
        for (label, posture) in [
            ("Quantum-vulnerable", "Vulnerable"),
            ("Review", "Investigate"),
            ("Post-quantum", "PQC"),
            ("Quantum-safe", "Safe"),
        ] {
            let items: Vec<String> = s
                .inventory
                .iter()
                .filter(|i| i.posture == posture)
                .map(|i| format!("{} ×{}", i.algorithm, i.count))
                .collect();
            if items.is_empty() {
                continue;
            }
            let shown: Vec<String> = items.iter().take(8).cloned().collect();
            let more = if items.len() > 8 {
                st.dim(&format!(" +{} more", items.len() - 8))
            } else {
                String::new()
            };
            let _ = writeln!(o, "  {:<19} {}{}", st.dim(label), shown.join(", "), more);
        }
    }

    let _ = writeln!(o);
    let g = &r.gate;
    let verdict = if g.failed() {
        st.red(&st.bold(&format!(
            "FAILED: {} the build",
            plural(g.blocking, "finding blocks", "findings block")
        )))
    } else if g.fail_on == FailOn::Never {
        st.dim("not gating")
    } else {
        st.green(&st.bold("PASSED"))
    };
    let src = g
        .policy
        .as_deref()
        .map(|p| st.dim(&format!("  ({p})")))
        .unwrap_or_default();
    let _ = writeln!(
        o,
        " {}  {} → {}{}",
        st.dim("Policy "),
        g.describe(),
        verdict,
        src
    );
    let _ = writeln!(o);
    o
}

pub fn text_endpoints(r: &EndpointReport, st: Style) -> String {
    let mut o = String::new();
    let _ = writeln!(o);
    for t in &r.tls {
        let _ = writeln!(
            o,
            " {}  {}  {} {}",
            st.grade(&t.grade),
            st.bold(&format!("{}:{}", t.host, t.port)),
            st.dim("TLS"),
            st.dim(&format!("({}, {}/100)", t.address, t.score))
        );
        let _ = writeln!(
            o,
            "     {:<14} {}",
            st.dim("Protocol"),
            t.protocol.clone().unwrap_or_else(|| "-".into())
        );
        let _ = writeln!(
            o,
            "     {:<14} {}",
            st.dim("Versions"),
            if t.versions.is_empty() {
                "-".into()
            } else {
                t.versions.join(", ")
            }
        );
        let _ = writeln!(
            o,
            "     {:<14} {}",
            st.dim("Cipher"),
            t.cipher.clone().unwrap_or_else(|| "-".into())
        );
        let kex = t.key_exchange.clone().unwrap_or_else(|| "-".into());
        let pq = if t.pq_hybrid {
            st.green("post-quantum hybrid supported")
        } else {
            st.red("no post-quantum key exchange")
        };
        let _ = writeln!(o, "     {:<14} {}  {}", st.dim("Key exchange"), kex, pq);
        if let Some(c) = &t.certificate {
            let _ = writeln!(
                o,
                "     {:<14} {}, {}, expires in {} days{}",
                st.dim("Certificate"),
                c.key,
                c.signature,
                c.days_to_expiry,
                if c.publicly_trusted {
                    ""
                } else {
                    ", not publicly trusted"
                }
            );
        }
        for i in &t.issues {
            let _ = writeln!(o, "     {} {}", st.probe_severity(i.severity), i.title);
            let _ = writeln!(
                o,
                "     {}{}",
                " ".repeat(9),
                st.dim(&format!("→ {}", i.fix))
            );
        }
        let _ = writeln!(o);
    }
    for s in &r.ssh {
        let _ = writeln!(
            o,
            " {}  {}  {} {}",
            st.grade(&s.grade),
            st.bold(&format!("{}:{}", s.host, s.port)),
            st.dim("SSH"),
            st.dim(&format!("({}, {}/100)", s.address, s.score))
        );
        let _ = writeln!(o, "     {:<14} {}", st.dim("Server"), s.banner);
        let pq = if s.pq_kex.is_empty() {
            st.red("none")
        } else {
            st.green(&s.pq_kex.join(", "))
        };
        let _ = writeln!(o, "     {:<14} {}", st.dim("PQ key exch."), pq);
        let _ = writeln!(
            o,
            "     {:<14} {}",
            st.dim("Key exchange"),
            clip(&s.kex.join(", "), 110)
        );
        let _ = writeln!(
            o,
            "     {:<14} {}",
            st.dim("Host keys"),
            clip(&s.host_keys.join(", "), 110)
        );
        for i in &s.issues {
            let _ = writeln!(o, "     {} {}", st.probe_severity(i.severity), i.title);
            let _ = writeln!(
                o,
                "     {}{}",
                " ".repeat(9),
                st.dim(&format!("→ {}", i.fix))
            );
        }
        let _ = writeln!(o);
    }
    for (t, e) in &r.errors {
        let _ = writeln!(o, " {}  {}  {}", st.red(" ! "), st.bold(t), e);
    }
    if r.gate.fail_on != FailOn::Never {
        let verdict = if r.gate.failed() {
            st.red(&st.bold("FAILED"))
        } else {
            st.green(&st.bold("PASSED"))
        };
        let _ = writeln!(
            o,
            " {}  fail on {} or above → {}",
            st.dim("Policy"),
            r.gate.fail_on.label(),
            verdict
        );
        let _ = writeln!(o);
    }
    o
}

// ---------- JSON ----------

pub fn json_scan(r: &ScanReport) -> Value {
    let mut v = serde_json::to_value(&r.result).unwrap_or(Value::Null);
    if let Some(obj) = v.as_object_mut() {
        obj.remove("file_hashes");
        obj.insert(
            "scanner".into(),
            json!({ "name": "qunoq-scanner", "version": VERSION }),
        );
        obj.insert(
            "target".into(),
            json!({ "name": r.target, "kind": r.kind, "image": r.image }),
        );
        obj.insert(
            "summary".into(),
            serde_json::to_value(&r.summary).unwrap_or(Value::Null),
        );
        obj.insert(
            "findings".into(),
            serde_json::to_value(&r.active).unwrap_or(Value::Null),
        );
        obj.insert(
            "suppressed".into(),
            Value::Array(
                r.suppressed
                    .iter()
                    .map(|(f, why)| json!({ "finding": f, "reason": why }))
                    .collect(),
            ),
        );
        obj.insert(
            "gate".into(),
            json!({ "fail_on": r.gate.fail_on.label(), "all_paths": r.gate.all_paths, "blocking": r.gate.blocking, "failed": r.gate.failed(), "policy": r.gate.policy }),
        );
    }
    v
}

pub fn json_endpoints(r: &EndpointReport) -> Value {
    json!({
        "scanner": { "name": "qunoq-scanner", "version": VERSION },
        "tls": r.tls,
        "ssh": r.ssh,
        "errors": r.errors.iter().map(|(t, e)| json!({ "target": t, "error": e })).collect::<Vec<_>>(),
        "gate": { "fail_on": r.gate.fail_on.label(), "blocking": r.gate.blocking, "failed": r.gate.failed() },
    })
}

// ---------- Markdown (CI job summaries, PR comments) ----------

fn md(s: &str) -> String {
    s.replace('|', "\\|")
        .replace('\n', " ")
        .replace('<', "&lt;")
}

pub fn markdown_scan(r: &ScanReport) -> String {
    let s = &r.summary;
    let mut o = String::new();
    let _ = writeln!(
        o,
        "## Qunoq post-quantum scan: grade {} ({}/100)\n",
        s.grade, s.score
    );
    let verdict = if r.gate.failed() {
        format!(
            "**Failed**: {} the build ({})",
            plural(r.gate.blocking, "finding blocks", "findings block"),
            r.gate.describe()
        )
    } else if r.gate.fail_on == FailOn::Never {
        "Report only".to_string()
    } else {
        format!("**Passed** ({})", r.gate.describe())
    };
    let _ = writeln!(o, "{verdict}\n");
    let _ = writeln!(
        o,
        "| Critical | High | Medium | Low | Crypto assets | Files scanned |"
    );
    let _ = writeln!(o, "|---:|---:|---:|---:|---:|---:|");
    let _ = writeln!(
        o,
        "| {} | {} | {} | {} | {} | {} |\n",
        s.counts.critical,
        s.counts.high,
        s.counts.medium,
        s.counts.low,
        r.result.assets.len(),
        r.result.files_scanned
    );
    let list = rows(&r.result, &r.active);
    if !list.is_empty() {
        let _ = writeln!(
            o,
            "<details><summary>Top findings ({} of {})</summary>\n",
            list.len().min(25),
            list.len()
        );
        let _ = writeln!(o, "| Severity | Algorithm | Use | Location | Fix |");
        let _ = writeln!(o, "|---|---|---|---|---|");
        for row in list.iter().take(25) {
            let a = row.asset;
            let _ = writeln!(
                o,
                "| {} | {} | {} | `{}` | {} |",
                row.finding.severity.as_str(),
                md(&a.algorithm),
                md(&a.purpose),
                md(&loc(&a.path, a.line)),
                md(&clip(&a.recommendation, 140))
            );
        }
        let _ = writeln!(o, "\n</details>\n");
    }
    if !s.top_fixes.is_empty() {
        let _ = writeln!(
            o,
            "**Biggest wins:** {}\n",
            s.top_fixes
                .iter()
                .map(|f| format!("replace {} ({} → {})", f.algorithm, s.score, f.score_after))
                .collect::<Vec<_>>()
                .join(", ")
        );
    }
    let _ = writeln!(
        o,
        "<sub>qunoq-scanner {VERSION}. Source code never leaves the runner.</sub>"
    );
    o
}

pub fn markdown_endpoints(r: &EndpointReport) -> String {
    let mut o = String::from("## Qunoq endpoint check\n\n| Endpoint | Type | Grade | Post-quantum key exchange | Issues |\n|---|---|---|---|---|\n");
    for t in &r.tls {
        let _ = writeln!(
            o,
            "| `{}:{}` | TLS | {} ({}) | {} | {} |",
            t.host,
            t.port,
            t.grade,
            t.score,
            if t.pq_hybrid { "yes" } else { "**no**" },
            md(&t
                .issues
                .iter()
                .filter(|i| i.severity != qunoq_probe::Severity::Info)
                .map(|i| i.title.as_str())
                .collect::<Vec<_>>()
                .join("; "))
        );
    }
    for s in &r.ssh {
        let _ = writeln!(
            o,
            "| `{}:{}` | SSH | {} ({}) | {} | {} |",
            s.host,
            s.port,
            s.grade,
            s.score,
            if s.pq_kex.is_empty() {
                "**no**".to_string()
            } else {
                s.pq_kex.join(", ")
            },
            md(&s
                .issues
                .iter()
                .filter(|i| i.severity != qunoq_probe::Severity::Info)
                .map(|i| i.title.as_str())
                .collect::<Vec<_>>()
                .join("; "))
        );
    }
    for (t, e) in &r.errors {
        let _ = writeln!(o, "| `{}` | - | error | - | {} |", md(t), md(e));
    }
    o
}

// ---------- HTML ----------

/// The report page: a React + shadcn/ui app built from `ui/` into one self-contained HTML file.
/// Rebuild it with `npm --prefix ui run build` after changing the UI.
const TEMPLATE: &str = include_str!("../assets/report.html");
const PLACEHOLDER: &str = ">__QUNOQ_DATA__<";

/// Fill the page with report data. `<` is escaped so no string in the data can close the script tag.
pub fn render_page(view: &Value) -> String {
    let json = serde_json::to_string(view)
        .unwrap_or_else(|_| "{}".into())
        .replace('<', "\\u003c");
    TEMPLATE.replacen(PLACEHOLDER, &format!(">{json}<"), 1)
}

fn finding_view(
    f: &Finding,
    a: &qunoq_engine::CryptoAsset,
    blocking: bool,
    reason: Option<&str>,
) -> Value {
    json!({
        "id": f.id,
        "severity": f.severity.as_str(),
        "algorithm": a.algorithm,
        "family": a.family,
        "posture": a.quantum_posture,
        "purpose": a.purpose,
        "path": a.path,
        "line": a.line.filter(|l| *l > 0),
        "pathKind": path_kind(&a.path).as_str(),
        "ruleId": a.rule_id,
        "recommendation": a.recommendation,
        "snippet": a.snippet,
        "snippetStart": a.snippet_start,
        "blocking": blocking,
        "reason": reason,
    })
}

/// Data for the HTML report of a scan.
pub fn scan_view(r: &ScanReport) -> Value {
    let s = &r.summary;
    let blocking = |f: &Finding, a: &qunoq_engine::CryptoAsset| {
        r.gate.fail_on.blocks(f.severity)
            && (r.gate.all_paths || path_kind(&a.path) == PathKind::Source)
    };
    let by_id: std::collections::HashMap<&str, &qunoq_engine::CryptoAsset> =
        r.result.assets.iter().map(|a| (a.id.as_str(), a)).collect();
    let findings: Vec<Value> = rows(&r.result, &r.active)
        .iter()
        .map(|row| {
            finding_view(
                row.finding,
                row.asset,
                blocking(row.finding, row.asset),
                None,
            )
        })
        .collect();
    let suppressed: Vec<Value> = r
        .suppressed
        .iter()
        .filter_map(|(f, why)| {
            by_id
                .get(f.asset_id.as_str())
                .map(|a| finding_view(f, a, false, Some(why)))
        })
        .collect();
    json!({
        "type": "scan",
        "version": VERSION,
        "generatedAt": r.result.finished_at.to_rfc3339(),
        "target": r.target,
        "targetKind": r.kind,
        "image": r.image,
        "filesScanned": r.result.files_scanned,
        "assets": r.result.assets.len(),
        "durationMs": r.elapsed.as_millis() as u64,
        "grade": s.grade,
        "score": s.score,
        "counts": s.counts,
        "nonSource": s.non_source,
        "inTests": s.in_tests,
        "inVendor": s.in_vendor,
        "posture": s.posture,
        "gate": { "failOn": r.gate.fail_on.label(), "allPaths": r.gate.all_paths, "blocking": r.gate.blocking, "failed": r.gate.failed(), "policy": r.gate.policy },
        "topFixes": s.top_fixes.iter().map(|f| json!({ "algorithm": f.algorithm, "findings": f.findings, "scoreAfter": f.score_after, "lift": f.lift })).collect::<Vec<_>>(),
        "findings": findings,
        "suppressed": suppressed,
        "inventory": s.inventory,
    })
}

/// Data for the HTML report of `qunoq tls` / `qunoq ssh`.
pub fn endpoint_view(r: &EndpointReport) -> Value {
    json!({
        "type": "endpoints",
        "version": VERSION,
        "generatedAt": chrono::Utc::now().to_rfc3339(),
        "tls": r.tls,
        "ssh": r.ssh,
        "errors": r.errors.iter().map(|(t, e)| json!({ "target": t, "error": e })).collect::<Vec<_>>(),
        "gate": { "failOn": r.gate.fail_on.label(), "blocking": r.gate.blocking, "failed": r.gate.failed() },
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn template_has_one_placeholder() {
        assert_eq!(
            TEMPLATE.matches(PLACEHOLDER).count(),
            1,
            "rebuild the UI: npm --prefix ui run build"
        );
    }

    #[test]
    fn data_cannot_close_the_script_tag() {
        let page = render_page(
            &json!({ "type": "scan", "target": "</script><img src=x onerror=alert(1)>" }),
        );
        assert!(!page.contains("</script><img"));
        assert!(page.contains("\\u003c/script>"));
        assert!(!page.contains(PLACEHOLDER));
    }
}
