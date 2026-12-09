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
    let extra = if s.non_source > 0 {
        st.dim(&format!(
            "   ({} in tests or vendored code, weighted lower)",
            s.non_source
        ))
    } else {
        String::new()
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

pub fn esc(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

const CSS: &str = include_str!("report.css");
const JS: &str = include_str!("report.js");

fn page(title: &str, body: &str) -> String {
    format!(
        "<!DOCTYPE html>\n<html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\
<title>{}</title><style>{CSS}</style></head><body><main>{body}\
<footer>Generated by <a href=\"https://github.com/qunoq-hq/qunoq-scanner\">qunoq-scanner</a> {VERSION}. This report was built on your machine; nothing was uploaded.</footer>\
</main><script>{JS}</script></body></html>\n",
        esc(title)
    )
}

fn grade_class(g: &str) -> &'static str {
    match g {
        "A" => "ga",
        "B" => "gb",
        "C" => "gc",
        "D" => "gd",
        _ => "gf",
    }
}

pub fn html_scan(r: &ScanReport) -> String {
    let s = &r.summary;
    let mut b = String::new();
    let when = r.result.finished_at.format("%Y-%m-%d %H:%M UTC");
    let _ = write!(
        b,
        "<header><div class=\"grade {}\">{}</div><div><h1>Post-quantum readiness: {}</h1><p class=\"muted\">{} · {} · {} files · {} crypto assets · {}</p></div></header>",
        grade_class(&s.grade),
        esc(&s.grade),
        esc(&r.target),
        esc(r.kind),
        r.image.as_deref().map(esc).unwrap_or_else(|| "scan".into()),
        r.result.files_scanned,
        r.result.assets.len(),
        when
    );
    let verdict = if r.gate.failed() {
        format!(
            "<span class=\"bad\">Failed</span>: {} the build",
            plural(r.gate.blocking, "finding blocks", "findings block")
        )
    } else if r.gate.fail_on == FailOn::Never {
        "Report only".into()
    } else {
        "<span class=\"ok\">Passed</span>".into()
    };
    let _ = write!(
        b,
        "<section class=\"cards\">\
<div class=\"card\"><b>{}</b><span>score / 100</span></div>\
<div class=\"card crit\"><b>{}</b><span>critical</span></div>\
<div class=\"card high\"><b>{}</b><span>high</span></div>\
<div class=\"card med\"><b>{}</b><span>medium</span></div>\
<div class=\"card low\"><b>{}</b><span>low</span></div>\
<div class=\"card\"><b>{}</b><span>quantum-vulnerable assets</span></div>\
<div class=\"card\"><b>{}</b><span>post-quantum assets</span></div>\
</section><p>Policy: {}{}</p>",
        s.score,
        s.counts.critical,
        s.counts.high,
        s.counts.medium,
        s.counts.low,
        s.posture.vulnerable,
        s.posture.pqc,
        esc(&r.gate.describe()),
        if r.gate.fail_on == FailOn::Never {
            String::new()
        } else {
            format!(" — {verdict}")
        }
    );
    if !s.top_fixes.is_empty() {
        b.push_str("<h2>Biggest wins</h2><ul class=\"wins\">");
        for f in &s.top_fixes {
            let _ = write!(
                b,
                "<li>Replace <b>{}</b> ({}) to go from {} to <b>{}</b></li>",
                esc(&f.algorithm),
                plural(f.findings, "finding", "findings"),
                s.score,
                f.score_after
            );
        }
        b.push_str("</ul>");
    }
    let list = rows(&r.result, &r.active);
    let _ = write!(
        b,
        "<h2>Findings <small>{}</small></h2>\
<div class=\"filters\"><input id=\"q\" type=\"search\" placeholder=\"Filter by algorithm, path or text\" aria-label=\"Filter findings\">\
<label><input type=\"checkbox\" class=\"sevf\" value=\"critical\" checked> critical</label>\
<label><input type=\"checkbox\" class=\"sevf\" value=\"high\" checked> high</label>\
<label><input type=\"checkbox\" class=\"sevf\" value=\"medium\" checked> medium</label>\
<label><input type=\"checkbox\" class=\"sevf\" value=\"low\" checked> low</label>\
<label><input type=\"checkbox\" id=\"src\"> first-party only</label></div>",
        list.len()
    );
    if list.is_empty() {
        b.push_str("<p class=\"ok\">No quantum-vulnerable or broken cryptography found.</p>");
    } else {
        b.push_str("<table id=\"findings\"><thead><tr><th>Severity</th><th>Algorithm</th><th>Use</th><th>Location</th><th>What to do</th></tr></thead><tbody>");
        for row in &list {
            let a = row.asset;
            let snippet = if a.snippet.is_empty() {
                String::new()
            } else {
                format!("<pre>{}</pre>", esc(&a.snippet))
            };
            let kind = if row.kind == PathKind::Source {
                String::new()
            } else {
                format!(" <span class=\"tag\">{}</span>", row.kind.as_str())
            };
            let _ = write!(
                b,
                "<tr data-sev=\"{}\" data-kind=\"{}\"><td><span class=\"sev s-{}\">{}</span></td><td><b>{}</b><div class=\"muted\">{}</div></td><td>{}</td><td><code>{}</code>{}{}</td><td>{}</td></tr>",
                row.finding.severity.as_str(),
                row.kind.as_str(),
                row.finding.severity.as_str(),
                row.finding.severity.as_str(),
                esc(&a.algorithm),
                esc(&a.quantum_posture),
                esc(&a.purpose),
                esc(&loc(&a.path, a.line)),
                kind,
                snippet,
                esc(&a.recommendation)
            );
        }
        b.push_str("</tbody></table>");
    }
    if !r.suppressed.is_empty() {
        let by_id: std::collections::HashMap<&str, &qunoq_engine::CryptoAsset> =
            r.result.assets.iter().map(|a| (a.id.as_str(), a)).collect();
        b.push_str("<h2>Accepted by policy</h2><table><thead><tr><th>Severity</th><th>Algorithm</th><th>Location</th><th>Reason</th></tr></thead><tbody>");
        for (f, why) in &r.suppressed {
            if let Some(a) = by_id.get(f.asset_id.as_str()) {
                let _ = write!(
                    b,
                    "<tr><td>{}</td><td>{}</td><td><code>{}</code></td><td>{}</td></tr>",
                    f.severity.as_str(),
                    esc(&a.algorithm),
                    esc(&loc(&a.path, a.line)),
                    esc(why)
                );
            }
        }
        b.push_str("</tbody></table>");
    }
    b.push_str("<h2>Cryptography inventory</h2><table><thead><tr><th>Algorithm</th><th>Family</th><th>Posture</th><th>Typical use</th><th>Uses</th><th>Files</th></tr></thead><tbody>");
    for i in &s.inventory {
        let _ = write!(
            b,
            "<tr><td><b>{}</b></td><td>{}</td><td><span class=\"p p-{}\">{}</span></td><td>{}</td><td>{}</td><td>{}</td></tr>",
            esc(&i.algorithm),
            esc(&i.family),
            esc(&i.posture.to_ascii_lowercase()),
            esc(&i.posture),
            esc(&i.purpose),
            i.count,
            i.files
        );
    }
    b.push_str("</tbody></table>");
    let non_source = r
        .active
        .iter()
        .filter(|f| {
            r.result
                .assets
                .iter()
                .any(|a| a.id == f.asset_id && path_kind(&a.path) != PathKind::Source)
        })
        .count();
    if non_source > 0 {
        let _ = write!(b, "<p class=\"muted\">{} in tests, examples or vendored code count for a quarter in the grade.</p>", plural(non_source, "finding", "findings"));
    }
    page(&format!("Qunoq report: {}", r.target), &b)
}

pub fn html_endpoints(r: &EndpointReport) -> String {
    let mut b = String::from("<header><div><h1>Endpoint post-quantum check</h1></div></header>");
    for t in &r.tls {
        let _ = write!(
            b,
            "<section class=\"endpoint\"><div class=\"grade {}\">{}</div><div><h2>{}:{} <small>TLS · {}</small></h2>\
<p>Protocol {} · versions {} · cipher {}</p><p>Key exchange <b>{}</b> — {}</p>{}<ul>",
            grade_class(&t.grade),
            esc(&t.grade),
            esc(&t.host),
            t.port,
            esc(&t.address),
            esc(t.protocol.as_deref().unwrap_or("-")),
            esc(&t.versions.join(", ")),
            esc(t.cipher.as_deref().unwrap_or("-")),
            esc(t.key_exchange.as_deref().unwrap_or("-")),
            if t.pq_hybrid { "<span class=\"ok\">post-quantum hybrid supported</span>" } else { "<span class=\"bad\">no post-quantum key exchange</span>" },
            t.certificate.as_ref().map(|c| format!("<p>Certificate {} · {} · expires in {} days</p>", esc(&c.key), esc(&c.signature), c.days_to_expiry)).unwrap_or_default()
        );
        for i in &t.issues {
            let _ = write!(
                b,
                "<li><span class=\"sev s-{}\">{}</span> {} <div class=\"muted\">{}</div></li>",
                i.severity.as_str(),
                i.severity.as_str(),
                esc(&i.title),
                esc(&i.fix)
            );
        }
        b.push_str("</ul></div></section>");
    }
    for s in &r.ssh {
        let _ = write!(
            b,
            "<section class=\"endpoint\"><div class=\"grade {}\">{}</div><div><h2>{}:{} <small>SSH · {}</small></h2><p>{}</p><p>Post-quantum key exchange: {}</p><ul>",
            grade_class(&s.grade),
            esc(&s.grade),
            esc(&s.host),
            s.port,
            esc(&s.address),
            esc(&s.banner),
            if s.pq_kex.is_empty() { "<span class=\"bad\">none</span>".to_string() } else { format!("<span class=\"ok\">{}</span>", esc(&s.pq_kex.join(", "))) }
        );
        for i in &s.issues {
            let _ = write!(
                b,
                "<li><span class=\"sev s-{}\">{}</span> {} <div class=\"muted\">{}</div></li>",
                i.severity.as_str(),
                i.severity.as_str(),
                esc(&i.title),
                esc(&i.fix)
            );
        }
        b.push_str("</ul></div></section>");
    }
    for (t, e) in &r.errors {
        let _ = write!(b, "<p class=\"bad\">{}: {}</p>", esc(t), esc(e));
    }
    page("Qunoq endpoint check", &b)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escapes_html() {
        assert_eq!(
            esc("<script>\"x\"&'y'</script>"),
            "&lt;script&gt;&quot;x&quot;&amp;&#39;y&#39;&lt;/script&gt;"
        );
    }
}
