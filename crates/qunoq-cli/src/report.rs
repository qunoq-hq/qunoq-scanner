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
    let line = |o: &mut String, text: String| {
        let _ = writeln!(o, "{text}");
    };

    // Header: what was scanned, in one line.
    line(&mut o, String::new());
    line(
        &mut o,
        format!(
            " {} {}",
            st.bold("qunoq"),
            st.dim(&format!("{VERSION} · post-quantum readiness"))
        ),
    );
    let target = match &r.image {
        Some(tag) => format!("{} ({tag})", r.target),
        None => r.target.clone(),
    };
    line(
        &mut o,
        format!(
            " {}  {}",
            target,
            st.dim(&format!(
                "{} · {} in {:.1}s · {}",
                r.kind,
                plural(r.result.files_scanned, "file", "files"),
                r.elapsed.as_secs_f64(),
                plural(r.result.assets.len(), "crypto asset", "crypto assets"),
            ))
        ),
    );

    if !r.result.files_not_read.is_empty() {
        line(
            &mut o,
            format!(
                " {}",
                st.dim(&format!(
                    "{} not read; the JSON report lists each with the reason",
                    plural(r.result.files_not_read.len(), "file", "files"),
                ))
            ),
        );
    }

    // The answer: grade, one sentence, and what the counts refer to.
    let list = rows(&r.result, &r.active);
    let graded: Vec<_> = list.iter().filter(|x| x.kind != PathKind::Test).collect();
    let tests = list.len() - graded.len();
    let mut c = qunoq_engine::report::Counts::default();
    for x in &graded {
        c.add(x.finding.severity);
    }
    line(&mut o, String::new());
    line(
        &mut o,
        format!(
            " {} {}  {}",
            st.grade(&s.grade),
            st.bold(&format!("{:>3}/100", s.score)),
            verdict(&c, s.score, &st)
        ),
    );
    let mut counts = Vec::new();
    for (n, label) in [
        (c.critical, "critical"),
        (c.high, "high"),
        (c.medium, "medium"),
        (c.low, "low"),
    ] {
        if n > 0 {
            counts.push(format!("{n} {label}"));
        }
    }
    let mut detail = Vec::new();
    if !counts.is_empty() {
        let scope = if s.in_vendor > 0 {
            "in your code and vendored code"
        } else {
            "in your code"
        };
        detail.push(format!("{} {scope}", counts.join(" · ")));
    }
    if tests > 0 {
        detail.push(format!(
            "{} in tests and examples, not graded{}",
            plural(tests, "finding", "findings"),
            if all { "" } else { " (--all lists them)" }
        ));
    }
    if !r.suppressed.is_empty() {
        detail.push(format!("{} accepted by policy", r.suppressed.len()));
    }
    if !detail.is_empty() {
        line(
            &mut o,
            // Lined up under the verdict: " X " + " " + "nnn/100" + "  ".
            format!("{}{}", " ".repeat(14), st.dim(&detail.join("  ·  "))),
        );
    }

    // Instant value: the few changes that move the grade most.
    if !s.top_fixes.is_empty() {
        line(&mut o, String::new());
        line(&mut o, format!(" {}", st.bold("Fix first")));
        let width = s
            .top_fixes
            .iter()
            .map(|f| f.algorithm.chars().count())
            .max()
            .unwrap_or(0)
            .min(22);
        for (i, f) in s.top_fixes.iter().enumerate() {
            let to = if f.replace_with.is_empty() {
                String::new()
            } else {
                format!("→ {}", f.replace_with)
            };
            line(
                &mut o,
                format!(
                    "  {}  {:<width$}  {}  {:<26} {} {}",
                    st.dim(&format!("{}", i + 1)),
                    clip(&f.algorithm, 22),
                    st.dim(&format!("{:>9}", plural(f.findings, "use", "uses"))),
                    to,
                    st.dim(&format!("{} →", s.score)),
                    st.green(&st.bold(&f.score_after.to_string())),
                ),
            );
        }
    }

    // The findings themselves, one line each. Tests only with --all.
    let shown: Vec<_> = if all {
        list.iter().collect()
    } else {
        graded.clone()
    };
    if !shown.is_empty() {
        line(&mut o, String::new());
        let title = if all { "Findings" } else { "In your code" };
        line(&mut o, format!(" {}", st.bold(title)));
        let limit = if all { shown.len() } else { 12 };
        for row in shown.iter().take(limit) {
            let a = row.asset;
            let tag = match row.kind {
                PathKind::Source => String::new(),
                k => st.dim(&format!("  {}", k.as_str())),
            };
            line(
                &mut o,
                format!(
                    "  {} {:<16} {} {}{}",
                    st.severity(row.finding.severity),
                    clip(&a.algorithm, 16),
                    st.dim(&format!("{:<23}", clip(&a.purpose, 23))),
                    st.cyan(&loc(&a.path, a.line)),
                    tag
                ),
            );
        }
        let hidden = shown.len().saturating_sub(limit);
        let mut more = Vec::new();
        if hidden > 0 {
            more.push(format!("{hidden} more"));
        }

        if !more.is_empty() {
            line(
                &mut o,
                format!(
                    "  {}",
                    st.dim(&format!("… {}: add --all to list them", more.join(", ")))
                ),
            );
        }
    }

    // What is in there, quantum-vulnerable or not: one line per posture.
    if !s.inventory.is_empty() {
        line(&mut o, String::new());
        line(&mut o, format!(" {}", st.bold("Inventory")));
        for (label, posture) in [
            ("Quantum-vulnerable", "Vulnerable"),
            ("Broken or review", "Investigate"),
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
            let more = if items.len() > 8 {
                st.dim(&format!(" +{} more", items.len() - 8))
            } else {
                String::new()
            };
            line(
                &mut o,
                format!(
                    "  {:<19} {}{}",
                    st.dim(label),
                    items[..items.len().min(8)].join(", "),
                    more
                ),
            );
        }
    }

    // Policy result when there is one; otherwise, the next useful commands.
    line(&mut o, String::new());
    let g = &r.gate;
    if g.fail_on == FailOn::Never {
        line(&mut o, format!(" {}", st.bold("Next")));
        let mut next = vec![
            (
                "Full report in your browser",
                "qunoq scan . --html report.html",
            ),
            ("Fail CI on high findings", "qunoq ci --fail-on high"),
        ];
        if r.active.is_empty() {
            next.push(("Check your servers too", "qunoq tls example.com"));
        } else {
            next.push(("Accept what you can't fix yet", "qunoq init"));
        }
        for (label, cmd) in next {
            // Pad before styling: escape codes would count toward the width.
            line(
                &mut o,
                format!("  {}  {}", st.dim(&format!("{label:<29}")), st.cyan(cmd)),
            );
        }
    } else {
        let verdict = if g.failed() {
            st.red(&st.bold(&format!(
                "FAILED: {} the build",
                plural(g.blocking, "finding blocks", "findings block")
            )))
        } else {
            st.green(&st.bold("PASSED"))
        };
        let src = g
            .policy
            .as_deref()
            .map(|p| st.dim(&format!("  ({p})")))
            .unwrap_or_default();
        line(
            &mut o,
            format!(
                " {}  {} → {}{}",
                st.dim("Policy"),
                g.describe(),
                verdict,
                src
            ),
        );
    }
    line(&mut o, String::new());
    o
}

/// One plain sentence that says what the grade means. An F made of many medium findings (go-ethereum: 92 ECDSA uses)
/// is not "some" cryptography to plan for.
fn verdict(c: &qunoq_engine::report::Counts, score: u8, st: &Style) -> String {
    let text = if c.total() == 0 {
        "Nothing to fix in the code you ship."
    } else if c.critical + c.high > 0 {
        "Your code relies on cryptography a quantum computer can break."
    } else if score < 40 {
        "Quantum-vulnerable or weak cryptography in many places."
    } else if c.medium > 0 {
        "Some quantum-vulnerable or weak cryptography to plan for."
    } else {
        "Only minor issues to review."
    };
    st.bold(text)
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
        "topFixes": s.top_fixes.iter().map(|f| json!({ "algorithm": f.algorithm, "replaceWith": f.replace_with, "findings": f.findings, "scoreAfter": f.score_after, "lift": f.lift })).collect::<Vec<_>>(),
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
