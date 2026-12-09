//! Dependency manifest detectors. Libraries are resolved against the data-driven catalog
//! (`qunoq_rules::LIBRARY_CATALOG`, from libs.yaml) by exact name within an ecosystem. A small
//! legacy table remains as a fallback so previously detected libraries keep being reported.

use once_cell::sync::Lazy;
use qunoq_rules::{family_of, remediation, risk_of, LibEntry, LIBRARY_CATALOG};
use regex::Regex;
use serde_json::Value;

use crate::model::CryptoAsset;

/// Manifests `parse_manifest` reads by exact package name. The older substring rules skip these files.
pub fn is_parsed_manifest(path: &str) -> bool {
    let name = path.rsplit('/').next().unwrap_or(path);
    matches!(
        name,
        "package.json"
            | "composer.json"
            | "go.mod"
            | "Cargo.toml"
            | "requirements.txt"
            | "Pipfile"
            | "pyproject.toml"
            | "pom.xml"
            | "build.gradle"
            | "build.gradle.kts"
            | "Gemfile"
            | "Package.swift"
            | "Podfile"
            | "packages.config"
            | "Directory.Packages.props"
    ) || name.ends_with(".gemspec")
        || name.ends_with(".csproj")
        || name.ends_with(".fsproj")
        || name.ends_with(".vbproj")
}

pub fn parse_manifest(path: &str, text: &str) -> Vec<CryptoAsset> {
    let name = path.rsplit('/').next().unwrap_or(path);
    match name {
        "package.json" => npm_deps(path, text),
        "composer.json" => composer_deps(path, text),
        "go.mod" => gomod_deps(path, text),
        "Cargo.toml" => cargo_deps(path, text),
        "requirements.txt" | "Pipfile" | "pyproject.toml" => python_deps(path, text),
        "pom.xml" | "build.gradle" | "build.gradle.kts" => java_deps(path, text),
        "Gemfile" => ruby_deps(path, text),
        "Package.swift" | "Podfile" => swift_deps(path, text),
        "packages.config" | "Directory.Packages.props" => nuget_deps(path, text),
        n if n.ends_with(".gemspec") => ruby_deps(path, text),
        n if n.ends_with(".csproj") || n.ends_with(".fsproj") || n.ends_with(".vbproj") => {
            nuget_deps(path, text)
        }
        _ => Vec::new(),
    }
}

/// Legacy fallback (name fragment, algorithm). Short names match exactly, longer ones by
/// substring, so `ring` no longer fires on `string-width`.
const LEGACY_LIBS: &[(&str, &str)] = &[
    ("jsonwebtoken", "RSA"),
    ("jose", "RSA"),
    ("node-forge", "RSA"),
    ("crypto-js", "AES"),
    ("cryptography", "RSA"),
    ("pycryptodome", "RSA"),
    ("PyJWT", "RSA"),
    ("bcprov", "RSA"),
    ("org.bouncycastle", "RSA"),
    ("golang.org/x/crypto", "ECDH"),
    ("github.com/cloudflare/circl", "ML-KEM"),
    ("rsa", "RSA"),
    ("p256", "ECDSA"),
    ("ring", "ECDSA"),
    ("openssl", "RSA"),
    ("libsodium", "EdDSA"),
];

fn legacy_algo(candidate: &str) -> Option<&'static str> {
    let c = candidate.to_ascii_lowercase();
    LEGACY_LIBS.iter().find_map(|(frag, algo)| {
        let f = frag.to_ascii_lowercase();
        // Exact names only: substring matching flagged the project's own crates, emails and licence lines.
        (c == f).then_some(*algo)
    })
}

fn catalog_hit(path: &str, line: u32, pkg: &str, e: &LibEntry, evidence: &str) -> CryptoAsset {
    let algo = e.asset_algorithm();
    let recommendation = match e.remediation_id.as_deref().and_then(remediation) {
        Some(r) => format!("{}: {}", e.name, r.text()),
        None if e.pqc_support => format!("{} already ships post-quantum algorithms.", e.name),
        None => format!("Review {} for PQC support and algorithm selection.", e.name),
    };
    CryptoAsset {
        id: format!("dep:{path}:{line}:{pkg}"),
        asset_type: "dependency".into(),
        path: path.into(),
        line: Some(line),
        family: family_of(&algo).into(),
        quantum_posture: risk_of(&algo).into(),
        algorithm: algo,
        purpose: "Library".into(),
        library: Some(pkg.into()),
        key_size: None,
        confidence: 0.9,
        evidence: evidence.trim().chars().take(240).collect(),
        // Flagged entries (deprecated, or a single broken primitive) are findings; the rest is inventory.
        rule_id: if e.status == "ok" {
            "DEP_CATALOG"
        } else {
            "DEP_FLAGGED"
        }
        .into(),
        snippet: String::new(),
        snippet_start: 0,
        recommendation,
    }
}

fn legacy_hit(path: &str, line: u32, pkg: &str, algo: &str, evidence: &str) -> CryptoAsset {
    CryptoAsset {
        id: format!("dep:{path}:{line}:{pkg}"),
        asset_type: "dependency".into(),
        path: path.into(),
        line: Some(line),
        algorithm: algo.into(),
        family: family_of(algo).into(),
        purpose: "Library".into(),
        library: Some(pkg.into()),
        key_size: None,
        confidence: 0.86,
        quantum_posture: risk_of(algo).into(),
        evidence: evidence.trim().chars().take(240).collect(),
        rule_id: "DEP_MANIFEST".into(),
        snippet: String::new(),
        snippet_start: 0,
        recommendation: format!("Review {pkg} for PQC support and algorithm selection."),
    }
}

/// Catalog first, legacy table second.
pub(crate) fn resolve(
    path: &str,
    line: u32,
    ecosystem: &str,
    pkg: &str,
    evidence: &str,
) -> Option<CryptoAsset> {
    if let Some(e) = LIBRARY_CATALOG.lookup(ecosystem, pkg) {
        return Some(catalog_hit(path, line, pkg, e, evidence));
    }
    legacy_algo(pkg).map(|algo| legacy_hit(path, line, pkg, algo, evidence))
}

/// 1-based line where `"name":` appears as a key, so a dependency points at its own line in the manifest.
fn json_key_line(text: &str, name: &str) -> u32 {
    let needle = format!("\"{name}\"");
    text.lines()
        .position(|l| {
            l.find(&needle)
                .is_some_and(|i| l[i + needle.len()..].trim_start().starts_with(':'))
        })
        .map_or(1, |i| i as u32 + 1)
}

fn json_dep_tables(path: &str, text: &str, ecosystem: &str, keys: &[&str]) -> Vec<CryptoAsset> {
    let Ok(v) = serde_json::from_str::<Value>(text) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for key in keys {
        if let Some(obj) = v.get(*key).and_then(|x| x.as_object()) {
            for (name, ver) in obj {
                let ev = format!("{name} {ver}");
                out.extend(resolve(
                    path,
                    json_key_line(text, name),
                    ecosystem,
                    name,
                    &ev,
                ));
            }
        }
    }
    out
}

fn npm_deps(path: &str, text: &str) -> Vec<CryptoAsset> {
    json_dep_tables(
        path,
        text,
        "npm",
        &[
            "dependencies",
            "devDependencies",
            "optionalDependencies",
            "peerDependencies",
        ],
    )
}

fn composer_deps(path: &str, text: &str) -> Vec<CryptoAsset> {
    json_dep_tables(path, text, "composer", &["require", "require-dev"])
}

static GO_MAJOR: Lazy<Regex> = Lazy::new(|| Regex::new(r"/v\d+$").unwrap());

fn gomod_deps(path: &str, text: &str) -> Vec<CryptoAsset> {
    let mut out = Vec::new();
    for (i, raw) in text.lines().enumerate() {
        let line = raw.trim();
        let line = line.strip_prefix("require").map_or(line, str::trim);
        let Some(module) = line.split_whitespace().next() else {
            continue;
        };
        if module.starts_with("//") || module == "(" || module == ")" || module == "module" {
            continue;
        }
        let module = GO_MAJOR.replace(module, "");
        out.extend(resolve(path, i as u32 + 1, "go", &module, line));
    }
    out
}

fn cargo_deps(path: &str, text: &str) -> Vec<CryptoAsset> {
    let mut in_deps = false;
    let mut out = Vec::new();
    for (i, line) in text.lines().enumerate() {
        if line.starts_with('[') {
            in_deps = line.contains("dependencies");
            continue;
        }
        if !in_deps {
            continue;
        }
        if let Some((pkg, rest)) = line.split_once('=') {
            let pkg = pkg.trim();
            // `foo = { path = "foo" }` is a crate inside this workspace, not a third-party library.
            if rest.contains("path =") || rest.contains("workspace = true") {
                continue;
            }
            out.extend(resolve(
                path,
                i as u32 + 1,
                "cargo",
                pkg,
                &format!("{pkg} = {rest}"),
            ));
        }
    }
    out
}

static QUOTED_NAME: Lazy<Regex> =
    Lazy::new(|| Regex::new(r#"["']([A-Za-z0-9][A-Za-z0-9_.\-]*)"#).unwrap());
static LEADING_NAME: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"^([A-Za-z0-9][A-Za-z0-9_.\-]*)").unwrap());

/// Project metadata in pyproject/setup files (`name = "cryptography"`, authors, emails) is not a dependency.
static PY_META: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r#"^(?:name|version|description|readme|license|authors|maintainers|requires-python|homepage|repository|documentation|keywords|classifiers|email|url)\s*[=:]"#).unwrap()
});

fn python_deps(path: &str, text: &str) -> Vec<CryptoAsset> {
    let mut out = Vec::new();
    for (i, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') || PY_META.is_match(line) || line.contains('@')
        {
            continue;
        }
        let mut names: Vec<String> = QUOTED_NAME
            .captures_iter(line)
            .map(|c| c[1].to_string())
            .collect();
        if let Some(c) = LEADING_NAME.captures(line) {
            names.push(c[1].to_string());
        }
        for n in names {
            let norm = n.replace('_', "-");
            let hit = resolve(path, i as u32 + 1, "pypi", &norm, line)
                .or_else(|| resolve(path, i as u32 + 1, "pypi", &n, line));
            if let Some(h) = hit {
                if !out.iter().any(|o: &CryptoAsset| o.id == h.id) {
                    out.push(h);
                }
                break;
            }
        }
    }
    out
}

static GRADLE_COORD: Lazy<Regex> =
    Lazy::new(|| Regex::new(r#"["']([A-Za-z0-9_.\-]+:[A-Za-z0-9_.\-]+)(?::[^"']*)?["']"#).unwrap());
static POM_GROUP: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"<groupId>\s*([^<\s]+)\s*</groupId>").unwrap());
static POM_ARTIFACT: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"<artifactId>\s*([^<\s]+)\s*</artifactId>").unwrap());

fn java_deps(path: &str, text: &str) -> Vec<CryptoAsset> {
    let mut out = Vec::new();
    let mut last_group = String::new();
    // In a pom, only <dependency> blocks name third-party libraries; the project's own coordinates,
    // parents, plugins and licence text are not dependencies.
    let pom = path.ends_with(".xml");
    let mut in_dep = false;
    // The project's own (or parent's) groupId: modules of the same project depending on each other
    // are not third-party crypto libraries.
    let own_group = if pom {
        text.split("<dependency>")
            .next()
            .filter(|head| head.len() < text.len())
            .and_then(|head| POM_GROUP.captures(head))
            .map(|c| c[1].to_string())
    } else {
        None
    };
    for (i, line) in text.lines().enumerate() {
        let ln = i as u32 + 1;
        if pom {
            if line.contains("<dependency>") {
                in_dep = true;
                last_group.clear();
            }
            if line.contains("</dependency>") {
                in_dep = false;
            }
            if !in_dep && !line.contains("<dependency>") {
                continue;
            }
        }
        if let Some(c) = POM_GROUP.captures(line) {
            last_group = c[1].to_string();
        }
        let mut hit = None;
        if let Some(c) = POM_ARTIFACT.captures(line) {
            if own_group.as_deref() == Some(last_group.as_str()) {
                continue;
            }
            let coord = format!("{last_group}:{}", &c[1]);
            hit = resolve(path, ln, "maven", &coord, line.trim());
        } else if POM_GROUP.is_match(line) {
            continue;
        }
        if hit.is_none() && !pom {
            for c in GRADLE_COORD.captures_iter(line) {
                hit = resolve(path, ln, "maven", &c[1], line.trim());
                if hit.is_some() {
                    break;
                }
            }
        }
        out.extend(hit);
    }
    out
}

static GEM: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r#"^\s*(?:gem|\w+\.add_(?:runtime_)?dependency)\s*\(?\s*['"]([^'"]+)['"]"#).unwrap()
});

fn ruby_deps(path: &str, text: &str) -> Vec<CryptoAsset> {
    text.lines()
        .enumerate()
        .filter_map(|(i, line)| {
            let c = GEM.captures(line)?;
            resolve(path, i as u32 + 1, "rubygems", &c[1], line)
        })
        .collect()
}

static SWIFT_PKG: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r#"(?:\.package\(\s*url:\s*"[^"]*/([^/"]+?)(?:\.git)?"|^\s*pod\s+['"]([^'"/]+))"#)
        .unwrap()
});

fn swift_deps(path: &str, text: &str) -> Vec<CryptoAsset> {
    text.lines()
        .enumerate()
        .filter_map(|(i, line)| {
            let c = SWIFT_PKG.captures(line)?;
            let name = c.get(1).or_else(|| c.get(2))?.as_str();
            resolve(path, i as u32 + 1, "swift", name, line)
        })
        .collect()
}

static NUGET: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r#"<(?:PackageReference|PackageVersion|package)\b[^>]*?\b(?:Include|id)="([^"]+)""#)
        .unwrap()
});

fn nuget_deps(path: &str, text: &str) -> Vec<CryptoAsset> {
    text.lines()
        .enumerate()
        .filter_map(|(i, line)| {
            let c = NUGET.captures(line)?;
            resolve(path, i as u32 + 1, "nuget", &c[1], line)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn libs(path: &str, text: &str) -> Vec<String> {
        parse_manifest(path, text)
            .into_iter()
            .filter_map(|a| a.library)
            .collect()
    }

    #[test]
    fn npm_jsonwebtoken() {
        let assets = parse_manifest(
            "package.json",
            r#"{"dependencies":{"jsonwebtoken":"9.0.2","leftpad":"1.0.0"}}"#,
        );
        assert_eq!(assets.len(), 1);
        assert_eq!(assets[0].library.as_deref(), Some("jsonwebtoken"));
        assert_eq!(assets[0].rule_id, "DEP_CATALOG");
    }

    #[test]
    fn npm_flagged_library_is_weak_not_quantum() {
        let a = &parse_manifest("package.json", r#"{"dependencies":{"md5":"2.3.0"}}"#)[0];
        assert_eq!(a.algorithm, "MD5");
        assert_eq!(a.quantum_posture, "Investigate");
        assert!(a.recommendation.contains("md5"));
    }

    #[test]
    fn npm_pqc_library_is_pqc() {
        let a = &parse_manifest(
            "package.json",
            r#"{"dependencies":{"@noble/post-quantum":"0.2.0"}}"#,
        )[0];
        assert_eq!(a.quantum_posture, "PQC");
    }

    #[test]
    fn ring_does_not_match_string_width() {
        assert!(libs(
            "package.json",
            r#"{"dependencies":{"string-width":"5.0.0"}}"#
        )
        .is_empty());
        assert_eq!(
            libs(
                "Cargo.toml",
                "[dependencies]\nring = \"0.17\"\nstring-cache = \"1\"\n"
            ),
            vec!["ring"]
        );
    }

    #[test]
    fn go_mod_require_block_and_major_suffix() {
        let t = "module x\n\nrequire (\n\tgithub.com/dgrijalva/jwt-go v3.2.0\n\tgithub.com/golang-jwt/jwt/v5 v5.2.0\n\tgolang.org/x/crypto v0.17.0\n)\nrequire github.com/cloudflare/circl v1.3.7\n";
        let l = libs("go.mod", t);
        assert_eq!(
            l,
            vec![
                "github.com/dgrijalva/jwt-go",
                "github.com/golang-jwt/jwt",
                "golang.org/x/crypto",
                "github.com/cloudflare/circl"
            ]
        );
    }

    #[test]
    fn python_requirements_and_pyproject() {
        assert_eq!(
            libs(
                "requirements.txt",
                "pycrypto==2.6.1\n# rsa is great\ncryptography>=42\nflask\n"
            ),
            vec!["pycrypto", "cryptography"]
        );
        let l = libs(
            "pyproject.toml",
            "[project]\ndependencies = [\"PyJWT>=2\", \"requests\"]\n",
        );
        assert_eq!(l, vec!["PyJWT"]);
    }

    #[test]
    fn pom_skips_the_projects_own_modules() {
        let pom = "<project>\n<groupId>io.jsonwebtoken</groupId>\n<artifactId>jjwt-impl</artifactId>\n<dependencies>\n<dependency>\n<groupId>io.jsonwebtoken</groupId>\n<artifactId>jjwt-api</artifactId>\n</dependency>\n<dependency>\n<groupId>org.bouncycastle</groupId>\n<artifactId>bcprov-jdk18on</artifactId>\n</dependency>\n</dependencies>\n<!-- Copyright jsonwebtoken.io -->\n</project>\n";
        assert_eq!(
            libs("pom.xml", pom),
            vec!["org.bouncycastle:bcprov-jdk18on"]
        );
    }

    #[test]
    fn maven_pom_and_gradle() {
        let pom = "<dependency>\n<groupId>net.i2p.crypto</groupId>\n<artifactId>eddsa</artifactId>\n</dependency>\n<dependency>\n<groupId>org.bouncycastle</groupId>\n<artifactId>bcprov-jdk18on</artifactId>\n</dependency>\n";
        assert_eq!(
            libs("pom.xml", pom),
            vec!["net.i2p.crypto:eddsa", "org.bouncycastle:bcprov-jdk18on"]
        );
        let g = "implementation(\"com.auth0:java-jwt:4.4.0\")\nimplementation 'org.jasypt:jasypt:1.9.3'\n";
        assert_eq!(
            libs("build.gradle.kts", g),
            vec!["com.auth0:java-jwt", "org.jasypt:jasypt"]
        );
    }

    #[test]
    fn json_manifests_report_the_dependency_line() {
        let text = "{\n  \"name\": \"acme/app\",\n  \"require\": {\n    \"php\": \">=8.1\",\n    \"phpseclib/phpseclib\": \"~3.0\"\n  }\n}\n";
        let a = composer_deps("composer.json", text);
        assert_eq!(a.len(), 1);
        assert_eq!(a[0].line, Some(5));
    }

    #[test]
    fn ruby_swift_nuget_composer() {
        assert_eq!(
            libs("Gemfile", "gem 'jwt', '~> 2.7'\ngem 'rails'\n"),
            vec!["jwt"]
        );
        assert_eq!(
            libs(
                "Package.swift",
                "  .package(url: \"https://github.com/krzyzanowskim/CryptoSwift.git\", from: \"1.8.0\"),\n"
            ),
            vec!["CryptoSwift"]
        );
        assert_eq!(
            libs(
                "App.csproj",
                "<PackageReference Include=\"BouncyCastle.Cryptography\" Version=\"2.4.0\" />\n"
            ),
            vec!["BouncyCastle.Cryptography"]
        );
        assert_eq!(
            libs("composer.json", r#"{"require":{"firebase/php-jwt":"^6"}}"#),
            vec!["firebase/php-jwt"]
        );
    }

    #[test]
    fn every_catalog_entry_is_reachable_through_its_manifest() {
        // Guards the ecosystem -> manifest wiring: each catalog entry must be detectable.
        for e in LIBRARY_CATALOG.entries() {
            let (path, text) = match e.ecosystem.as_str() {
                "npm" => (
                    "package.json",
                    format!(r#"{{"dependencies":{{"{}":"1"}}}}"#, e.name),
                ),
                "composer" => (
                    "composer.json",
                    format!(r#"{{"require":{{"{}":"1"}}}}"#, e.name),
                ),
                "go" => ("go.mod", format!("require {} v1.0.0\n", e.name)),
                "cargo" => (
                    "Cargo.toml",
                    format!("[dependencies]\n{} = \"1\"\n", e.name),
                ),
                "pypi" => ("requirements.txt", format!("{}==1\n", e.name)),
                "maven" => ("build.gradle", format!("implementation '{}:1.0'\n", e.name)),
                "rubygems" => ("Gemfile", format!("gem '{}'\n", e.name)),
                "swift" => (
                    "Package.swift",
                    format!(
                        ".package(url: \"https://github.com/x/{}.git\", from: \"1\")\n",
                        e.name
                    ),
                ),
                "nuget" => (
                    "a.csproj",
                    format!("<PackageReference Include=\"{}\" />\n", e.name),
                ),
                other => panic!("unknown ecosystem {other}"),
            };
            let got = libs(path, &text);
            assert!(
                got.iter().any(|g| g.eq_ignore_ascii_case(&e.name)),
                "{} ({}) not detected via {path}: {got:?}",
                e.name,
                e.ecosystem
            );
        }
    }
}
