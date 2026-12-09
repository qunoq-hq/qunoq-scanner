//! Evidence snippets: the matched line with up to two lines of context on each side.
//!
//! Source is untrusted and never retained wholesale, so the snippet is capped at `MAX_CHARS`, each line is
//! shortened, and anything that looks like a secret value is replaced before it leaves the engine.

use crate::model::CryptoAsset;
use regex::Regex;
use std::sync::OnceLock;

const MAX_CHARS: usize = 240;
const MAX_LINE: usize = 110;
const CONTEXT: usize = 2;
const CODE_TYPES: [&str; 4] = ["code_pattern", "treesitter", "dependency", "tls_config"];

fn secret_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r#"(?i)((?:pass(?:word|wd)?|secret|token|api[_-]?key|private[_-]?key|credential|auth)[\w.-]*\s*[:=]\s*)(?:"[^"]{4,}"|'[^']{4,}'|[^\s,;]{6,})|(-----BEGIN [A-Z ]*PRIVATE KEY-----).*|\b[A-Za-z0-9+/_-]{40,}={0,2}\b"#,
        )
        .expect("static regex")
    })
}

fn redact(line: &str) -> String {
    secret_re()
        .replace_all(line, |c: &regex::Captures| match c.get(1) {
            Some(prefix) => format!("{}\"«redacted»\"", prefix.as_str()),
            None => "«redacted»".to_string(),
        })
        .into_owned()
}

fn clip(line: &str) -> String {
    let t = line.trim_end().replace('\t', "  ");
    if t.chars().count() <= MAX_LINE {
        return t;
    }
    let mut s: String = t.chars().take(MAX_LINE).collect();
    s.push('…');
    s
}

/// Fills `snippet` / `snippet_start` for code-like assets from the file text.
pub fn attach(assets: &mut [CryptoAsset], text: &str) {
    if assets.iter().all(|a| a.line.is_none()) {
        return;
    }
    let lines: Vec<&str> = text.lines().collect();
    for a in assets.iter_mut() {
        let Some(line) = a.line else { continue };
        if !CODE_TYPES.contains(&a.asset_type.as_str()) || line == 0 || line as usize > lines.len()
        {
            continue;
        }
        let idx = line as usize - 1;
        let from = idx.saturating_sub(CONTEXT);
        let to = (idx + CONTEXT).min(lines.len() - 1);
        let mut picked: Vec<String> = (from..=to).map(|i| clip(&redact(lines[i]))).collect();
        let mut start = from;
        let mut hit = idx - from;
        // Trim context (furthest lines first, trailing before leading) until the whole block fits.
        let total = |p: &[String]| p.iter().map(|l| l.chars().count() + 1).sum::<usize>();
        while total(&picked) > MAX_CHARS && picked.len() > 1 {
            if picked.len() - 1 > hit {
                picked.pop();
            } else {
                picked.remove(0);
                start += 1;
                hit -= 1;
            }
        }
        if total(&picked) > MAX_CHARS {
            picked[0] = picked[0].chars().take(MAX_CHARS - 1).collect::<String>() + "…";
        }
        a.snippet = picked.join("\n");
        a.snippet_start = (start + 1) as u32;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn asset(line: u32) -> CryptoAsset {
        CryptoAsset {
            id: "x".into(),
            asset_type: "code_pattern".into(),
            path: "a.js".into(),
            line: Some(line),
            algorithm: "RSA".into(),
            family: "RSA".into(),
            purpose: "p".into(),
            library: None,
            key_size: None,
            confidence: 1.0,
            quantum_posture: "Vulnerable".into(),
            evidence: String::new(),
            rule_id: "r".into(),
            snippet: String::new(),
            snippet_start: 0,
            recommendation: String::new(),
        }
    }

    #[test]
    fn takes_two_lines_of_context_either_side() {
        let text = "l1\nl2\nl3\nl4\nl5\nl6\nl7";
        let mut a = [asset(4)];
        attach(&mut a, text);
        assert_eq!(a[0].snippet, "l2\nl3\nl4\nl5\nl6");
        assert_eq!(a[0].snippet_start, 2);
    }

    #[test]
    fn clips_at_file_edges() {
        let mut a = [asset(1)];
        attach(&mut a, "a\nb\nc\nd");
        assert_eq!(a[0].snippet, "a\nb\nc");
        assert_eq!(a[0].snippet_start, 1);
    }

    #[test]
    fn redacts_secret_assignments_and_long_tokens() {
        let text = "const password = \"hunter2hunter2\";\nconst k = crypto.generateKeyPairSync('rsa');\nconst t = 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA';";
        let mut a = [asset(2)];
        attach(&mut a, text);
        assert!(!a[0].snippet.contains("hunter2"));
        assert!(!a[0].snippet.contains("AAAAAAAAAAAAAAAAAAAA"));
        assert!(a[0].snippet.contains("«redacted»"));
        assert!(a[0].snippet.contains("generateKeyPairSync"));
    }

    #[test]
    fn stays_within_the_cap_and_keeps_the_match_line() {
        let long = "x ".repeat(200);
        let text = format!("{long}\n{long}\nMATCH rsa\n{long}\n{long}");
        let mut a = [asset(3)];
        attach(&mut a, &text);
        assert!(a[0].snippet.chars().count() <= MAX_CHARS);
        assert!(a[0].snippet.contains("MATCH rsa"));
        let first = a[0].snippet_start;
        assert!((1..=3).contains(&first));
    }

    #[test]
    fn skips_non_code_assets_and_out_of_range_lines() {
        let mut c = asset(1);
        c.asset_type = "certificate".into();
        let mut b = asset(99);
        b.asset_type = "code_pattern".into();
        let mut v = [c, b];
        attach(&mut v, "one line");
        assert!(v[0].snippet.is_empty() && v[1].snippet.is_empty());
    }
}
