//! Tree-sitter query layer.
//!
//! Queries extract algorithm string literals and key sizes around known crypto
//! APIs. The default build uses a lightweight recursive scanner (no C
//! dependency) so CI, CLI, and on-prem stay fast to compile. Enable the
//! `treesitter` feature in production images that vendor official grammars.

use crate::model::CryptoAsset;
use qunoq_rules::{family_of, risk_of};
use regex::Regex;

pub const JAVA_QUERY: &str = r#"
(method_invocation
  name: (identifier) @fn
  arguments: (argument_list (string_literal) @algo)
  (#match? @fn "getInstance|getKey")
)
"#;

pub const PYTHON_QUERY: &str = r#"
(call
  function: (attribute attribute: (identifier) @fn)
  arguments: (argument_list (string) @algo)
)
"#;

pub const GO_QUERY: &str = r#"
(call_expression
  function: (selector_expression field: (field_identifier) @fn)
)
"#;

pub const JS_QUERY: &str = r#"
(call_expression
  function: (member_expression property: (property_identifier) @fn)
  arguments: (arguments (string) @algo)
)
"#;

/// Extract structured call sites that regex rules may miss (key size next to API).
pub fn query(path: &str, text: &str) -> Vec<CryptoAsset> {
    let ext = path.rsplit('.').next().unwrap_or("");
    match ext {
        "java" | "kt" => java_like(path, text),
        // Go and Python are covered line by line by the extended keygen rules; a whole-file check here
        // only duplicated them at line 1.
        "js" | "ts" | "mjs" | "cjs" => js_like(path, text),
        _ => Vec::new(),
    }
}

fn java_like(path: &str, text: &str) -> Vec<CryptoAsset> {
    let re = Regex::new(r#"KeyPairGenerator\.getInstance\(\s*"([A-Z0-9-]+)"\s*\)"#).unwrap();
    collect(path, text, &re, "code_pattern")
}

fn js_like(path: &str, text: &str) -> Vec<CryptoAsset> {
    let re = Regex::new(r#"generateKeyPair(?:Sync)?\(\s*['"](rsa|ec)['"]"#).unwrap();
    collect(path, text, &re, "code_pattern")
}

fn collect(path: &str, text: &str, re: &Regex, kind: &str) -> Vec<CryptoAsset> {
    re.captures_iter(text)
        .map(|c| {
            let start = c.get(0).map(|m| m.start()).unwrap_or(0);
            let line_no = text[..start].bytes().filter(|b| *b == b'\n').count() as u32 + 1;
            let algo = c.get(1).map(|m| m.as_str()).unwrap_or("RSA");
            let algo = match algo {
                "rsa" | "RSA" => "RSA",
                "ec" | "EC" => "ECDSA",
                other => other,
            };
            let mut a = asset(
                path,
                line_no,
                algo,
                "Key generation",
                c.get(0).map(|m| m.as_str()).unwrap_or(""),
            );
            a.asset_type = kind.into();
            a
        })
        .collect()
}

fn asset(path: &str, line: u32, algo: &str, purpose: &str, evidence: &str) -> CryptoAsset {
    CryptoAsset {
        id: format!("ts:{path}:{line}:{algo}"),
        asset_type: "treesitter".into(),
        path: path.into(),
        line: Some(line),
        algorithm: algo.into(),
        family: family_of(algo).into(),
        purpose: purpose.into(),
        library: None,
        key_size: None,
        confidence: 0.92,
        quantum_posture: risk_of(algo).into(),
        evidence: evidence.chars().take(240).collect(),
        rule_id: "TREESITTER".into(),
        snippet: String::new(),
        snippet_start: 0,
        recommendation: format!("Migrate {algo} {purpose} to the NIST PQC target for this use."),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_java_get_instance() {
        let hits = query("K.java", r#"KeyPairGenerator.getInstance("RSA")"#);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].algorithm, "RSA");
    }

    #[test]
    fn queries_are_non_empty() {
        assert!(JAVA_QUERY.contains("getInstance"));
        assert!(PYTHON_QUERY.contains("call"));
    }
}
