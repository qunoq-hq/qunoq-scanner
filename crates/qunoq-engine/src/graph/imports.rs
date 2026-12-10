//! What a source file imports, read statically from its text: Python, JavaScript and TypeScript, Go and Rust.
//! Used to tell which crypto libraries the repository's own code calls (see `attribute.rs`).
use once_cell::sync::Lazy;
use regex::Regex;

/// One imported package, as the file names it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Import {
    /// `pypi`, `npm`, `go` or `cargo`.
    pub ecosystem: &'static str,
    /// The module (Python), package specifier (JS), import path (Go) or crate (Rust), as written.
    pub module: String,
    /// 1-based line of its first import in the file.
    pub line: u32,
}

/// The ecosystem whose imports a file can hold, by extension. Type declarations import nothing at run time.
pub fn language(path: &str) -> Option<&'static str> {
    let name = path.rsplit('/').next().unwrap_or(path);
    if name.ends_with(".d.ts") || name.ends_with(".d.mts") || name.ends_with(".d.cts") {
        return None;
    }
    let ext = name.rsplit_once('.')?.1;
    Some(match ext {
        "py" | "pyi" => "pypi",
        "js" | "mjs" | "cjs" | "jsx" | "ts" | "mts" | "cts" | "tsx" => "npm",
        "go" => "go",
        "rs" => "cargo",
        _ => return None,
    })
}

static PY_IMPORT: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"^\s*import\s+([A-Za-z_][\w.]*(?:\s+as\s+\w+)?(?:\s*,\s*[A-Za-z_][\w.]*(?:\s+as\s+\w+)?)*)").unwrap()
});
static PY_FROM: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"^\s*from\s+([A-Za-z_][\w.]*)\s+import\b").unwrap());
static JS_SPEC: Lazy<Regex> = Lazy::new(|| {
    Regex::new(
        r#"(?:^\s*\}\s*from\s*|\bimport\s*(?:[\w*{}\s,$]+?\s*from\s*)?|\bexport\s+[\w*{}\s,$]+?\s*from\s*|\brequire\s*\(\s*|\bimport\s*\(\s*)["']([^"'\s]+)["']"#,
    )
    .unwrap()
});
static GO_SINGLE: Lazy<Regex> =
    Lazy::new(|| Regex::new(r#"^\s*import\s+(?:[\w.]+\s+)?"([^"]+)""#).unwrap());
static GO_BLOCK_LINE: Lazy<Regex> =
    Lazy::new(|| Regex::new(r#"^\s*(?:[\w.]+\s+)?"([^"]+)""#).unwrap());
static RS_USE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"^\s*(?:pub(?:\([^)]*\))?\s+)?use\s+(?:::)?([A-Za-z_]\w*)\s*(?:::|;|\s+as\b)")
        .unwrap()
});
static RS_EXTERN: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"^\s*extern\s+crate\s+([A-Za-z_]\w*)").unwrap());
static RS_PATH: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"(?:^|[^\w:])([a-z_][a-z0-9_]*)::[A-Za-z_]").unwrap());

/// The packages a file imports, each once, at its first line. Relative imports are left out.
pub fn extract(path: &str, text: &str) -> Vec<Import> {
    let Some(eco) = language(path) else {
        return Vec::new();
    };
    let mut out: Vec<Import> = Vec::new();
    let mut add = |module: &str, line: usize| {
        if module.is_empty() || out.iter().any(|i| i.module == module) {
            return;
        }
        out.push(Import {
            ecosystem: eco,
            module: module.to_string(),
            line: line as u32 + 1,
        });
    };
    match eco {
        "pypi" => {
            for (i, l) in text.lines().enumerate() {
                if let Some(c) = PY_FROM.captures(l) {
                    add(c[1].split('.').next().unwrap_or(""), i);
                } else if let Some(c) = PY_IMPORT.captures(l) {
                    for part in c[1].split(',') {
                        let m = part.split_whitespace().next().unwrap_or("");
                        add(m.split('.').next().unwrap_or(""), i);
                    }
                }
            }
        }
        "npm" => {
            for (i, l) in text.lines().enumerate() {
                for c in JS_SPEC.captures_iter(l) {
                    let spec = &c[1];
                    if spec.starts_with('.') || spec.starts_with('/') || spec.contains("://") {
                        continue;
                    }
                    add(&js_package(spec), i);
                }
            }
        }
        "go" => {
            let mut block = false;
            for (i, l) in text.lines().enumerate() {
                let t = l.trim();
                if block {
                    if t.starts_with(')') {
                        block = false;
                    } else if let Some(c) = GO_BLOCK_LINE.captures(l) {
                        add(&c[1], i);
                    }
                } else if t.starts_with("import (") || t == "import(" {
                    block = true;
                } else if let Some(c) = GO_SINGLE.captures(l) {
                    add(&c[1], i);
                }
            }
        }
        "cargo" => {
            for (i, l) in text.lines().enumerate() {
                let t = l.trim_start();
                if t.starts_with("//") {
                    continue;
                }
                if let Some(c) = RS_USE.captures(l).or_else(|| RS_EXTERN.captures(l)) {
                    if !rust_builtin(&c[1]) {
                        add(&c[1], i);
                    }
                }
                // Fully qualified calls such as `ring::digest::digest(...)` need no `use`.
                for c in RS_PATH.captures_iter(l) {
                    if !rust_builtin(&c[1]) {
                        add(&c[1], i);
                    }
                }
            }
        }
        _ => {}
    }
    out
}

/// `@scope/name/sub` → `@scope/name`; `name/sub` → `name`; `node:crypto` → `node:crypto`.
fn js_package(spec: &str) -> String {
    let mut parts = spec.split('/');
    let first = parts.next().unwrap_or("");
    if first.starts_with('@') {
        match parts.next() {
            Some(second) => format!("{first}/{second}"),
            None => first.to_string(),
        }
    } else {
        first.to_string()
    }
}

fn rust_builtin(name: &str) -> bool {
    matches!(
        name,
        "crate" | "self" | "super" | "std" | "core" | "alloc" | "Self"
    )
}

/// Python import names that differ from the package that ships them, for the catalog's crypto libraries.
pub fn python_distributions(module: &str) -> &'static [&'static str] {
    match module {
        "jwt" => &["pyjwt"],
        "Crypto" => &["pycryptodome", "pycrypto"],
        "Cryptodome" => &["pycryptodomex", "pycryptodome"],
        "nacl" => &["pynacl"],
        "OpenSSL" => &["pyopenssl"],
        "argon2" => &["argon2-cffi"],
        "oqs" => &["liboqs-python"],
        "jose" => &["python-jose"],
        "M2Crypto" => &["m2crypto"],
        "pyDes" => &["pydes"],
        _ => &[],
    }
}

/// The platform's own crypto module an import names, if any: `(platform id, display name)`.
pub fn platform(eco: &str, module: &str) -> Option<(&'static str, &'static str)> {
    match eco {
        "npm" if matches!(module, "crypto" | "node:crypto") => {
            Some(("platform:npm/node-crypto", "Node.js crypto"))
        }
        "go" if module == "crypto" || module.starts_with("crypto/") => {
            Some(("platform:golang/crypto", "Go crypto (standard library)"))
        }
        "pypi" if matches!(module, "hashlib" | "hmac" | "ssl") => Some((
            "platform:pypi/stdlib-crypto",
            "Python hashlib, hmac and ssl",
        )),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn modules(path: &str, text: &str) -> Vec<String> {
        extract(path, text).into_iter().map(|i| i.module).collect()
    }

    #[test]
    fn python() {
        let t = "import os, hashlib as h\nfrom jwt import encode\nfrom .local import x\nfrom cryptography.hazmat.primitives import hashes\n  import nacl.signing\n";
        assert_eq!(
            modules("a/b.py", t),
            ["os", "hashlib", "jwt", "cryptography", "nacl"]
        );
        assert_eq!(extract("a/b.py", t)[2].line, 2);
    }

    #[test]
    fn javascript() {
        let t = r#"import jwt from "jsonwebtoken";
import { SignJWT } from 'jose/jwt/sign';
import * as forge from "node-forge"; import "./side";
const crypto = require('node:crypto');
export { x } from "@noble/curves/ed25519";
const m = await import("@peculiar/webcrypto");
import type { T } from "./types";
import {
  a,
} from "tweetnacl";
"#;
        assert_eq!(
            modules("src/a.ts", t),
            [
                "jsonwebtoken",
                "jose",
                "node-forge",
                "node:crypto",
                "@noble/curves",
                "@peculiar/webcrypto",
                "tweetnacl"
            ]
        );
        assert!(modules("src/a.d.ts", t).is_empty());
    }

    #[test]
    fn go() {
        let t = "package x\n\nimport \"fmt\"\nimport (\n\t\"crypto/rsa\"\n\tjwt \"github.com/golang-jwt/jwt/v5\"\n\t_ \"golang.org/x/crypto/bcrypt\"\n)\n";
        assert_eq!(
            modules("m.go", t),
            [
                "fmt",
                "crypto/rsa",
                "github.com/golang-jwt/jwt/v5",
                "golang.org/x/crypto/bcrypt"
            ]
        );
    }

    #[test]
    fn rust() {
        let t = "use std::io;\nuse ring::signature::{self, KeyPair};\npub use rustls as tls;\nextern crate openssl;\nfn f() { let d = sha2::Sha256::new(); }\n// use fake::x;\n";
        assert_eq!(
            modules("src/lib.rs", t),
            ["ring", "rustls", "openssl", "sha2"]
        );
    }

    #[test]
    fn platforms() {
        assert_eq!(
            platform("go", "crypto/ecdsa").unwrap().0,
            "platform:golang/crypto"
        );
        assert!(platform("go", "cryptography/x").is_none());
        assert_eq!(platform("npm", "crypto").unwrap().1, "Node.js crypto");
        assert!(platform("pypi", "cryptography").is_none());
    }
}
