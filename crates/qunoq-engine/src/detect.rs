use aho_corasick::AhoCorasick;
use once_cell::sync::Lazy;
use qunoq_rules::{
    family_of, is_classically_broken, key_bits_from, normalize_algorithm, risk_of, CompiledRule,
    RULES,
};
use regex::Regex;

use crate::model::CryptoAsset;

static PREFILTER: Lazy<AhoCorasick> = Lazy::new(|| {
    let mut lits: Vec<String> = RULES.iter().flat_map(|r| r.literals.clone()).collect();
    lits.extend(
        [
            "BEGIN CERTIFICATE",
            "BEGIN RSA PRIVATE KEY",
            "BEGIN EC PRIVATE KEY",
            "BEGIN PRIVATE KEY",
            "ssh-rsa",
            "ecdsa-sha2",
            "KeyPairGenerator",
            "generate_private_key",
            "crypto/rsa",
            "crypto/ecdsa",
            "ML-KEM",
            "ML-DSA",
            "Kyber",
            "Dilithium",
        ]
        .into_iter()
        .map(str::to_string),
    );
    AhoCorasick::builder()
        .ascii_case_insensitive(false)
        .build(lits)
        .expect("prefilter")
});

static KEY_SIZE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"(?:initialize|keySize|key_size|bits|modulus)\s*[\(=: ]\s*(\d{3,5})").unwrap()
});

/// Whole-line comments in the languages we scan. A mention in a comment is not a use of cryptography.
pub fn is_comment_line(line: &str) -> bool {
    let t = line.trim_start();
    t.starts_with("//")
        || t.starts_with("/*")
        || t.starts_with("* ")
        || t == "*"
        || t.starts_with("*/")
        || t.starts_with("<!--")
        || t.starts_with("-- ")
        || t.starts_with(";;")
        || (t.starts_with('#')
            && !t.starts_with("#include")
            && !t.starts_with("#define")
            && !t.starts_with("#[")
            && !t.starts_with("#!"))
}

/// Which lines sit inside a block comment (`/* ... */`), a Python docstring or a Ruby `=begin` block.
/// Those name algorithms ("ECDSA keys", "uses RSA by default") without using them. Single-line comments are
/// handled by `is_comment_line`. A block only opens if it also closes later in the file, so a stray `/*` in a
/// string can never hide the rest of the file.
pub fn block_comment_lines(path: &str, text: &str) -> Vec<bool> {
    let ext = path.rsplit('.').next().unwrap_or("").to_ascii_lowercase();
    let c_like = matches!(
        ext.as_str(),
        "c" | "h"
            | "cc"
            | "cpp"
            | "cxx"
            | "hpp"
            | "hh"
            | "hxx"
            | "java"
            | "kt"
            | "kts"
            | "scala"
            | "groovy"
            | "js"
            | "jsx"
            | "mjs"
            | "cjs"
            | "ts"
            | "tsx"
            | "mts"
            | "cts"
            | "go"
            | "rs"
            | "cs"
            | "swift"
            | "php"
            | "m"
            | "mm"
            | "dart"
    );
    let python = matches!(ext.as_str(), "py" | "pyi");
    let ruby = ext == "rb";
    if !c_like && !python && !ruby {
        return Vec::new();
    }
    const TRIPLE_DQ: &str = "\"\"\"";
    const TRIPLE_SQ: &str = "'''";
    let mut mask = Vec::new();
    let mut offset = 0usize;
    // What closes the block we are in, if any.
    let mut closer: Option<&'static str> = None;
    for line in text.lines() {
        let line_end = (offset + line.len()).min(text.len());
        let after = &text[line_end..];
        let t = line.trim_start();
        let mut masked = false;
        if let Some(end) = closer {
            masked = true;
            let closed = if end == "=end" {
                t.starts_with("=end")
            } else {
                line.contains(end)
            };
            if closed {
                closer = None;
            }
        } else if c_like {
            if let Some(start) = find_outside_quotes(line, "/*") {
                if !line[start + 2..].contains("*/") && after.contains("*/") {
                    closer = Some("*/");
                }
                masked = t.starts_with("/*");
            }
        } else if python {
            let body = t.trim_start_matches(['r', 'R', 'b', 'B', 'u', 'U', 'f', 'F']);
            for delim in [TRIPLE_DQ, TRIPLE_SQ] {
                if let Some(start) = find_outside_quotes(line, delim) {
                    let n = line[start..].matches(delim).count();
                    if n % 2 == 1 && after.contains(delim) {
                        closer = Some(delim);
                    }
                    masked = body.starts_with(delim);
                    break;
                }
            }
        } else if ruby && t.starts_with("=begin") {
            masked = true;
            closer = Some("=end");
        }
        mask.push(masked);
        // `lines()` strips "\n" or "\r\n".
        offset = line_end
            + if text[line_end..].starts_with("\r\n") {
                2
            } else {
                1
            };
    }
    mask
}

/// First position of `needle` that is not inside a "..." / '...' / `...` string on this line.
/// A triple quote is never "inside" a string for this purpose: it opens one.
fn find_outside_quotes(line: &str, needle: &str) -> Option<usize> {
    let mut quote: Option<char> = None;
    let mut escaped = false;
    for (i, ch) in line.char_indices() {
        match quote {
            Some(_) if escaped => escaped = false,
            Some(_) if ch == '\\' => escaped = true,
            Some(q) if ch == q => quote = None,
            Some(_) => {}
            None if line[i..].starts_with(needle) => return Some(i),
            None if matches!(ch, '"' | '\'' | '`') => quote = Some(ch),
            None => {}
        }
    }
    None
}

/// `ECDSA_WITH_SHA1 = ObjectIdentifier(...)`, `ECDSA = 3`: constant tables and enums name algorithms without using them.
static CONST_DECL: Lazy<Regex> = Lazy::new(|| {
    Regex::new(
        r#"^\s*(?:(?:pub\s+)?(?:static\s+)?(?:const|final)\s+\w+\s+)?[A-Z][A-Z0-9_]{2,}\s*[:=]\s*"#,
    )
    .unwrap()
});

/// Manifest lines that describe the project itself (its module path, name, homepage ...), not a dependency.
static OWN_PROJECT_NAME: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r#"(?i)^\s*(?:module\s|"?(?:name|homepage|repository|documentation|source|bugs|url)"?\s*[=:])"#).unwrap()
});

static SIZE_TOKEN: Lazy<Regex> = Lazy::new(|| Regex::new(r"\b(1024|2048|3072|4096)\b").unwrap());

/// One automaton over every rule's gate literals, so a file is searched once instead of once per rule.
/// `owner[pattern]` is the rule that literal belongs to.
static RULE_GATES: Lazy<(AhoCorasick, Vec<usize>)> = Lazy::new(|| {
    let mut lits: Vec<Vec<u8>> = Vec::new();
    let mut owner = Vec::new();
    for (i, r) in RULES.iter().enumerate() {
        for l in r.gate_literals.iter().flatten() {
            lits.push(l.clone());
            owner.push(i);
        }
    }
    (AhoCorasick::new(lits).expect("rule gate literals"), owner)
});

/// For each rule (by index in `RULES`): does the text contain one of its gate literals?
/// Same answer as `rule.gate.is_match(text)` for every rule, in a single pass.
fn gate_hits(text: &str) -> Vec<bool> {
    let (ac, owner) = &*RULE_GATES;
    let mut hit = vec![false; RULES.len()];
    for m in ac.find_overlapping_iter(text) {
        hit[owner[m.pattern().as_usize()]] = true;
    }
    hit
}

pub fn prefilter_hit(bytes: &[u8]) -> bool {
    PREFILTER.is_match(bytes)
}

pub fn detect_in_file(path: &str, text: &str) -> Vec<CryptoAsset> {
    // Legacy rules share the global prefilter; extended rules are gated individually
    // (see `CompiledRule::may_match`), so a file can skip the former and still hit the latter.
    let legacy_ok = prefilter_hit(text.as_bytes()) || path_looks_crypto(path);
    let hits = gate_hits(text);
    // Computed on first use: most files never get as far as a matching line.
    let blocks_cell = std::cell::OnceCell::new();
    let blocks = || blocks_cell.get_or_init(|| block_comment_lines(path, text));
    let in_block = |i: usize| blocks().get(i).copied().unwrap_or(false);
    let mut out = Vec::new();
    for (idx, rule) in RULES.iter().enumerate() {
        let gate_ok = rule.gate.is_none() || hits[idx];
        if rule.is_extended() {
            if !gate_ok || !rule.matches_path(path) || !rule.context_ok(text) {
                continue;
            }
            detect_extended(rule, path, text, &in_block, &mut out);
            continue;
        }
        // The rule's own gate is sound (every match contains one of its literals). The global prefilter is a
        // heuristic, so it is only the fallback for rules whose patterns yield no gate.
        let may_run = match &rule.gate {
            Some(_) => hits[idx],
            None => legacy_ok,
        };
        if !may_run {
            continue;
        }
        if !rule.matches_path(path) {
            continue;
        }
        if !rule.context_ok(text) {
            continue;
        }
        // Manifests are read by exact package name in deps.rs; substring rules there only add noise
        // (a workspace member called `openssl-tests`, the project's own crate).
        if rule.category == "dependency" && crate::deps::is_parsed_manifest(path) {
            continue;
        }
        // PEM keys and certificates are read by the parser (parse.rs), which knows the real algorithm and line.
        if rule.category == "certificate" || rule.category == "key_file" {
            continue;
        }
        // `module github.com/acme/jwt` (go.mod), `name = "PyJWT"` / `Homepage = ".../pyjwt"` (pyproject) and
        // `"name": "jsonwebtoken"` (package.json) name the project itself, not a dependency it pulls in.
        let own_module_line = |line: &str| {
            rule.category == "dependency" && OWN_PROJECT_NAME.is_match(line) && {
                let file = path.rsplit('/').next().unwrap_or(path);
                matches!(
                    file,
                    "go.mod"
                        | "pyproject.toml"
                        | "setup.py"
                        | "setup.cfg"
                        | "package.json"
                        | "composer.json"
                )
            }
        };
        for (i, line) in text.lines().enumerate() {
            if is_comment_line(line) || CONST_DECL.is_match(line) || own_module_line(line) {
                continue;
            }
            if rule.patterns.iter().any(|p| p.is_match(line))
                && !rule.line_excluded(line)
                && !in_block(i)
            {
                let algo = infer_algorithm(rule, line);
                let key_size = KEY_SIZE
                    .captures(line)
                    .and_then(|c| c.get(1))
                    .and_then(|m| m.as_str().parse().ok());
                out.push(asset_from_rule(
                    rule,
                    path,
                    i as u32 + 1,
                    line,
                    &algo,
                    key_size,
                ));
                break;
            }
        }
    }
    out
}

fn detect_extended(
    rule: &CompiledRule,
    path: &str,
    text: &str,
    in_block: &dyn Fn(usize) -> bool,
    out: &mut Vec<CryptoAsset>,
) {
    for (i, line) in text.lines().enumerate() {
        if is_comment_line(line) {
            continue;
        }
        let Some(re) = rule.patterns.iter().find(|p| p.is_match(line)) else {
            continue;
        };
        if in_block(i) {
            continue;
        }
        if rule.line_excluded(line) {
            continue;
        }
        // One capture per line, or every one of them when the rule lists several algorithms on a line.
        let all: Vec<regex::Captures> = if rule.all_algorithms {
            rule.patterns
                .iter()
                .flat_map(|p| p.captures_iter(line))
                .collect()
        } else {
            re.captures(line).into_iter().collect()
        };
        let mut seen: Vec<String> = Vec::new();
        for caps in all {
            let group = |name: &Option<String>| {
                let name = name.as_deref()?;
                caps.name(name).map(|m| m.as_str().to_string())
            };
            let matched = caps.get(0).map_or(line, |m| m.as_str());
            let key_size = group(&rule.key_size_group).and_then(|s| key_bits_from(&s));
            let algo = extended_algorithm(
                rule,
                group(&rule.algorithm_group).as_deref(),
                key_size,
                matched,
            );
            if seen.contains(&algo) {
                continue;
            }
            let mut asset = asset_from_extended(rule, path, i as u32 + 1, line, &algo, key_size);
            // Asset ids are unique: the first keeps the usual form, the others add their algorithm.
            if !seen.is_empty() {
                asset.id = format!("{}:{algo}", asset.id);
            }
            seen.push(algo);
            out.push(asset);
        }
    }
}

/// Resolve the reported algorithm: captured token (normalised) else the rule default,
/// then decorate with key size / curve and refine generic PQC rules by what matched.
fn extended_algorithm(
    rule: &CompiledRule,
    captured: Option<&str>,
    key_size: Option<u32>,
    matched: &str,
) -> String {
    let mut algo = captured
        .and_then(normalize_algorithm)
        .map(|a| match &rule.algorithm_suffix {
            Some(sfx) => format!("{a}{sfx}"),
            None => a,
        })
        .unwrap_or_else(|| rule.algorithm.clone());
    // `mldsa.MLDSA65` already named its parameter set; only a generic match needs refining.
    if rule.posture.as_deref() == Some("PQC") && !algo.starts_with("ML-DSA-") {
        let m = matched.to_ascii_lowercase();
        if m.contains("dilithium") || m.contains("dsa") || m.contains("_sig") {
            algo = if m.contains("slh") || m.contains("sphincs") {
                "SLH-DSA"
            } else {
                "ML-DSA"
            }
            .into();
        } else if m.contains("sphincs") {
            algo = "SLH-DSA".into();
        }
    }
    if let Some(bits) = key_size {
        match algo.as_str() {
            "RSA" | "DH" | "DSA" if bits >= 512 => algo = format!("{algo}-{bits}"),
            "ECDSA" if matches!(bits, 224 | 256 | 384 | 521) => algo = format!("ECDSA-P{bits}"),
            _ => {}
        }
    }
    algo
}

fn extended_purpose(rule: &CompiledRule, algo: &str) -> &'static str {
    let id = rule.id.as_str();
    let keygen = id.contains("keygen")
        || id.contains("genrsa")
        || id.contains("newkey")
        || id.contains("generate");
    if keygen
        && matches!(
            rule.usage.as_deref(),
            None | Some("other") | Some("encryption")
        )
    {
        return "Key generation";
    }
    match rule.usage.as_deref().unwrap_or("other") {
        "signing" => "Digital signature",
        "encryption" => "Data encryption",
        "hashing" => "Hashing",
        "key-exchange" | "tls" => "Key exchange",
        "ssh" => "SSH",
        "certificate" => "Certificate",
        "keygen" | "key-generation" => "Key generation",
        _ => match rule.primitive.as_deref().unwrap_or("other") {
            "pke" | "block-cipher" | "stream-cipher" => "Data encryption",
            "signature" => "Digital signature",
            "hash" => "Hashing",
            "mac" => "Authentication",
            "kdf" => "Key derivation",
            "rng" => "Random generation",
            "kex" | "kem" => "Key exchange",
            // A bare algorithm name (`KeyFactory.getInstance("RSA")`) says nothing about the use: go by what the
            // algorithm can do. Calling every RSA key "Key exchange" mislabelled signing code.
            _ => purpose_of_family(algo),
        },
    }
}

fn asset_from_extended(
    rule: &CompiledRule,
    path: &str,
    line: u32,
    evidence: &str,
    algo: &str,
    key_size: Option<u32>,
) -> CryptoAsset {
    // A broken primitive is never "merely quantum vulnerable", whatever the rule says.
    let posture = match rule.posture.as_deref() {
        Some(_) if is_classically_broken(algo) => "Investigate",
        Some(p) => p,
        None => risk_of(algo),
    };
    CryptoAsset {
        id: format!("{}:{}:{}", rule.id, path, line),
        asset_type: rule.category.clone(),
        path: path.to_string(),
        line: Some(line),
        algorithm: algo.to_string(),
        family: family_of(algo).to_string(),
        purpose: extended_purpose(rule, algo).to_string(),
        library: None,
        key_size,
        confidence: rule.confidence,
        quantum_posture: posture.to_string(),
        evidence: evidence.trim().chars().take(240).collect(),
        rule_id: rule.id.clone(),
        snippet: String::new(),
        snippet_start: 0,
        recommendation: rule.recommendation.clone(),
    }
}

fn path_looks_crypto(path: &str) -> bool {
    let p = path.to_ascii_lowercase();
    p.ends_with(".pem")
        || p.ends_with(".crt")
        || p.ends_with(".cer")
        || p.ends_with(".key")
        || p.ends_with(".p12")
        || p.ends_with(".pfx")
        || p.ends_with(".jks")
        || p.ends_with("authorized_keys")
        || p.ends_with("id_rsa")
        || p.ends_with("openssl.cnf")
}

fn infer_algorithm(rule: &CompiledRule, line: &str) -> String {
    if rule.algorithm != "unknown" && rule.algorithm != "TLS" {
        // Only RSA/DH/DSA have a modulus size worth naming, and only from a standalone number,
        // never from a timestamp or id that happens to contain "1024".
        if matches!(rule.algorithm.as_str(), "RSA" | "DH" | "DSA") {
            if let Some(m) = SIZE_TOKEN.captures(line).and_then(|c| c.get(1)) {
                return format!("{}-{}", rule.algorithm, m.as_str());
            }
        }
        return rule.algorithm.clone();
    }
    if line.contains("ML-KEM") || line.contains("Kyber") {
        return "ML-KEM-768".into();
    }
    if line.contains("ML-DSA") || line.contains("Dilithium") {
        return "ML-DSA-65".into();
    }
    if line.contains("RSA") {
        return "RSA".into();
    }
    if line.contains("ECDSA") || line.contains("ECDH") {
        return "ECDSA".into();
    }
    rule.algorithm.clone()
}

fn asset_from_rule(
    rule: &CompiledRule,
    path: &str,
    line: u32,
    evidence: &str,
    algo: &str,
    key_size: Option<u32>,
) -> CryptoAsset {
    let purpose = match rule.category.as_str() {
        "certificate" => "Certificate",
        "key_file" => "Key material",
        "tls_config" => "Key exchange",
        "dependency" => "Library",
        _ if rule.id.starts_with("JWT_") => "Digital signature",
        _ => infer_purpose(evidence, algo),
    };
    CryptoAsset {
        id: format!("{}:{}:{}", rule.id, path, line),
        asset_type: rule.category.clone(),
        path: path.to_string(),
        line: Some(line),
        algorithm: algo.to_string(),
        family: family_of(algo).to_string(),
        purpose: purpose.to_string(),
        library: None,
        key_size,
        confidence: rule.confidence,
        quantum_posture: risk_of(algo).to_string(),
        evidence: evidence.trim().chars().take(240).collect(),
        rule_id: rule.id.clone(),
        snippet: String::new(),
        snippet_start: 0,
        recommendation: rule.recommendation.clone(),
    }
}

fn infer_purpose(line: &str, algo: &str) -> &'static str {
    let l = line.to_ascii_lowercase();
    if l.contains("sign")
        || l.contains("verify")
        || l.contains("jwt")
        || l.contains("dsa")
        || l.contains("pss")
    {
        "Digital signature"
    } else if l.contains("keyagreement")
        || l.contains("ecdh")
        || l.contains("exchange")
        || l.contains("kex")
    {
        "Key exchange"
    } else if l.contains("cipher") || l.contains("encrypt") || l.contains("oaep") {
        "Data encryption"
    } else if l.contains("generate")
        || l.contains("keygen")
        || l.contains("genrsa")
        || l.contains("keypair")
    {
        "Key generation"
    } else {
        purpose_of_family(algo)
    }
}

/// The line doesn't say: go by what the algorithm can do. RSA can do both; the scoring treats
/// "Encryption or signing" like key exchange, the riskier of the two, and `keyuse` narrows it from the file.
fn purpose_of_family(algo: &str) -> &'static str {
    match family_of(algo) {
        "ECDSA" | "EdDSA" | "DSA" | "ML-DSA" | "SLH-DSA" => "Digital signature",
        "RSA" => "Encryption or signing",
        _ => "Key exchange",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn combined_gate_agrees_with_each_rule_gate() {
        let samples = [
            "KeyPairGenerator.getInstance(\"RSA\")",
            "import hashlib\nhashlib.md5(b)\n",
            "ssh-ed25519 AAAA\nssh-rsa AAAA",
            "crypto_sign_keypair(pk, sk); EVP_aes_128_ecb();",
            "nothing to see here",
            "MLKEM768 X25519MLKEM768 ml_kem ML-DSA-65",
        ];
        for text in samples {
            let hits = gate_hits(text);
            for (i, r) in RULES.iter().enumerate() {
                if let Some(g) = &r.gate {
                    assert_eq!(hits[i], g.is_match(text), "{} on {text:?}", r.id);
                }
            }
        }
    }

    #[test]
    fn block_comments_and_docstrings_are_masked() {
        let py = "def f():\n    \"\"\"\n    Uses ECDSA keys.\n    \"\"\"\n    return ec.generate_private_key(c)\n";
        assert_eq!(
            block_comment_lines("a.py", py),
            vec![false, true, true, true, false]
        );
        let one = "\"\"\"ECDH key exchange.\"\"\"\nx = 1\n";
        assert_eq!(block_comment_lines("a.py", one), vec![true, false]);
        let c = "int a; /* RSA\n still RSA\n */ int b;\nRSA_new();\n";
        assert_eq!(
            block_comment_lines("a.c", c),
            vec![false, true, true, false]
        );
        let crlf = "/* RSA\r\n */\r\nRSA_new();\r\n";
        assert_eq!(block_comment_lines("a.c", crlf), vec![true, true, false]);
        // A glob in a string is not a comment, and an unclosed /* never hides the rest of the file.
        let js = "const g = \"src/**/*.js\";\ncrypto.generateKeyPairSync('rsa');\n";
        assert_eq!(block_comment_lines("a.js", js), vec![false, false]);
        let open = "x(); /* never closed\nRSA_new();\n";
        assert_eq!(block_comment_lines("a.c", open), vec![false, false]);
        let rb = "=begin\nOpenSSL::PKey::RSA.new(2048)\n=end\nOpenSSL::PKey::RSA.new(2048)\n";
        assert_eq!(
            block_comment_lines("a.rb", rb),
            vec![true, true, true, false]
        );
        assert!(block_comment_lines("a.yaml", "/* x */").is_empty());
        // Non-ASCII text before, inside and after quotes and comment markers.
        let uni = "// © 2024 — “quoted” ’s\nlet s = \"é\\\"/*\"; /* ü\n ← */\nx();\n";
        assert_eq!(
            block_comment_lines("a.rs", uni),
            vec![false, false, true, false]
        );
    }

    #[test]
    fn docstring_mentions_are_not_findings() {
        let py = "\"\"\"\nEphemeral Elliptic Curve Diffie-Hellman (ECDH) key exchange\n\"\"\"\nimport os\n";
        assert!(detect_in_file("paramiko/kex_ecdh_nist.py", py).is_empty());
        let consts = "_MSG_KEXECDH_INIT, _MSG_KEXECDH_REPLY = range(30, 32)\n";
        assert!(detect_in_file("paramiko/kex_curve25519.py", consts).is_empty());
        let real = "from cryptography.hazmat.primitives.asymmetric import ec\nk = ec.generate_private_key(ec.SECP256R1())\n";
        assert!(!detect_in_file("app/keys.py", real).is_empty());
    }

    #[test]
    fn php_openssl_phpseclib_and_jwt_are_detected_and_hmac_is_not() {
        let src = "<?php\n// RSA in a comment is not usage\n$k = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_EC]);\nopenssl_sign($d, $sig, $key, OPENSSL_ALGO_SHA256);\nopenssl_public_encrypt($p, $e, $pub);\n$x = hash('sha1', $b);\n$c = openssl_encrypt($d, 'des-ede3-cbc', $k);\n$t = JWT::encode($payload, $priv, 'RS256');\n$r = \\phpseclib3\\Crypt\\RSA::createKey(2048);\n$m = hash_hmac('sha256', $b, $s);\n";
        let hits = detect_in_file("src/Crypto.php", src);
        let got: Vec<(u32, &str)> = hits
            .iter()
            .map(|a| (a.line.unwrap_or(0), a.algorithm.as_str()))
            .collect();
        for want in [
            (3, "ECDSA"),
            (4, "RSA/ECDSA"),
            (5, "RSA"),
            (6, "SHA-1"),
            (7, "3DES"),
            (8, "RSA"),
            (9, "RSA"),
        ] {
            assert!(got.contains(&want), "missing {want:?} in {got:?}");
        }
        assert!(
            !got.iter().any(|(l, _)| *l == 2 || *l == 10),
            "comment or HMAC flagged: {got:?}"
        );
        let keygen = hits.iter().find(|a| a.line == Some(3)).unwrap();
        assert_eq!(keygen.purpose, "Key generation");
    }

    #[test]
    fn detects_python_rsa() {
        let hits = detect_in_file(
            "app.py",
            "from cryptography.hazmat.primitives.asymmetric import rsa\nrsa.generate_private_key(65537, 2048)\n",
        );
        assert!(!hits.is_empty());
        assert!(hits.iter().any(|h| h.algorithm.contains("RSA")));
    }

    #[test]
    fn ignores_comments_and_constant_tables() {
        let go = "package acme\n//\tkey, err := rsa.GenerateKey(rand.Reader, 2048)\n";
        assert!(
            detect_in_file("acme.go", go).is_empty(),
            "commented-out code is not a use"
        );
        let py = "ECDSA_WITH_SHA1 = ObjectIdentifier(\"1.2.840.10045.4.1\")\nECDSA = 3\n";
        assert!(detect_in_file("_oid.py", py)
            .iter()
            .all(|a| a.rule_id != "EC_CRYPTO_PYTHON"));
    }

    #[test]
    fn never_infers_an_ecdsa_key_size_from_unrelated_numbers() {
        let js = "const t = { alg: 'ES512', exp: 4102444800 };\n";
        assert!(detect_in_file("mocks.js", js)
            .iter()
            .all(|a| !a.algorithm.contains("1024")));
    }

    #[test]
    fn jwt_algorithms_are_signatures() {
        let hits = detect_in_file("index.js", "const alg = 'RS256';\n");
        assert!(hits
            .iter()
            .filter(|a| a.rule_id.starts_with("JWT_"))
            .all(|a| a.purpose == "Digital signature"));
    }

    #[test]
    fn rsa_ecb_in_jca_is_not_ecb_mode() {
        let java = "Cipher c = Cipher.getInstance(\"RSA/ECB/OAEPwithSHA1andMGF1Padding\");\n";
        assert!(detect_in_file("A.java", java)
            .iter()
            .all(|a| !a.algorithm.contains("ECB")));
        let aes = "Cipher c = Cipher.getInstance(\"AES/ECB/PKCS5Padding\");\n";
        assert!(detect_in_file("A.java", aes)
            .iter()
            .any(|a| a.algorithm == "AES-ECB"));
    }

    #[test]
    fn ecdsa_keygen_is_labelled_ecdsa() {
        let go =
            "package k\nfunc f() { k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader) }\n";
        let hits = detect_in_file("k.go", go);
        assert!(hits.iter().any(|a| a.algorithm.starts_with("ECDSA")));
        assert!(hits.iter().all(|a| a.algorithm != "DSA"));
    }

    #[test]
    fn go_mod_module_directive_is_not_a_dependency() {
        let gomod = "module github.com/golang-jwt/jwt/v5\n\ngo 1.21\n";
        assert!(detect_in_file("go.mod", gomod).is_empty());
        // Manifests are read by exact package name (deps.rs), not by the substring rules here.
        let dep = "module example.com/app\n\nrequire golang.org/x/crypto v0.30.0\n";
        assert!(detect_in_file("go.mod", dep).is_empty());
        assert!(crate::deps::parse_manifest("go.mod", dep)
            .iter()
            .any(|a| a.line == Some(3)));
        let py = "[project]\nname = \"PyJWT\"\ndependencies = [\"python-jose\"]\n";
        assert!(detect_in_file("pyproject.toml", py)
            .iter()
            .all(|a| a.line != Some(2)));
        let py = "[project]\nname = \"PyJWT\"\n[project.urls]\nHomepage = \"https://github.com/jpadilla/pyjwt\"\n";
        assert!(detect_in_file("pyproject.toml", py).is_empty());
        let npm =
            "{\n  \"name\": \"jsonwebtoken\",\n  \"dependencies\": { \"jws\": \"^4.0.1\" }\n}\n";
        assert!(detect_in_file("package.json", npm)
            .iter()
            .all(|a| a.line != Some(2)));
        let req = "pyjwt==2.8.0\n";
        assert!(
            !crate::deps::parse_manifest("requirements.txt", req).is_empty(),
            "a real dependency still counts"
        );
    }

    #[test]
    fn eddsa_is_detected_in_go_and_python_but_not_in_comments() {
        let go = "package jwt\n\nimport (\n\t\"crypto/ed25519\"\n\t\"errors\"\n)\n\n// ed25519.Verify(key, msg, sig) in a comment\nfunc v() bool { return ed25519.Verify(k, m, s) }\n";
        let hits: Vec<_> = detect_in_file("ed25519.go", go)
            .into_iter()
            .filter(|a| a.family == "EdDSA")
            .collect();
        assert_eq!(
            hits.iter().map(|a| a.line.unwrap()).collect::<Vec<_>>(),
            vec![4, 9]
        );
        assert!(hits.iter().all(|a| a.algorithm == "Ed25519"
            && a.purpose == "Digital signature"
            && a.quantum_posture == "Vulnerable"));

        let py = "try:\n    from cryptography.hazmat.primitives.asymmetric.ed448 import (\n        Ed448PrivateKey,\n    )\n    from cryptography.hazmat.primitives.asymmetric.ed25519 import (\n        Ed25519PrivateKey,\n    )\nexcept ModuleNotFoundError:\n    pass\n# from cryptography.hazmat.primitives.asymmetric import ed25519\nk = Ed25519PrivateKey.from_private_bytes(d)\n";
        let hits: Vec<_> = detect_in_file("jwt/algorithms.py", py)
            .into_iter()
            .filter(|a| a.family == "EdDSA")
            .collect();
        let got: Vec<_> = hits
            .iter()
            .map(|a| (a.line.unwrap(), a.algorithm.as_str()))
            .collect();
        assert_eq!(got, vec![(2, "Ed448"), (5, "Ed25519"), (11, "Ed25519")]);
    }

    #[test]
    fn prefilter_skips_prose() {
        assert!(!prefilter_hit(
            b"the quick brown fox jumps over the lazy dog"
        ));
        assert!(prefilter_hit(b"KeyPairGenerator.getInstance"));
    }
}
