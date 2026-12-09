//! Every dependency a manifest declares, not only cryptography libraries, for a full dependency list.
//!
//! These are direct dependencies as written in the manifest (the version is the requirement, such as `^1.2`).
//! Lockfiles are not read, so dependencies of dependencies are not listed. Crypto detection stays in `deps.rs`;
//! this module only marks which listed packages are known cryptography libraries, using the same catalog.
use once_cell::sync::Lazy;
use regex::Regex;
use serde_json::Value;

use crate::deps::{is_parsed_manifest, resolve};
use crate::model::Dependency;

/// One declared dependency before it is matched against the crypto catalog.
struct Raw {
    name: String,
    version: Option<String>,
    scope: &'static str,
    line: u32,
}

fn raw(name: &str, version: Option<&str>, scope: &'static str, line: u32) -> Raw {
    let version = version
        .map(|v| v.trim().trim_matches(|c| c == '"' || c == '\'').trim())
        .filter(|v| !v.is_empty() && *v != "*")
        .map(str::to_string);
    Raw {
        name: name
            .trim()
            .trim_matches(|c| c == '"' || c == '\'')
            .to_string(),
        version,
        scope,
        line,
    }
}

fn ecosystem(file: &str) -> &'static str {
    match file {
        "package.json" => "npm",
        "composer.json" => "composer",
        "go.mod" => "go",
        "Cargo.toml" => "cargo",
        "requirements.txt" | "Pipfile" | "pyproject.toml" => "pypi",
        "pom.xml" | "build.gradle" | "build.gradle.kts" => "maven",
        "Gemfile" => "rubygems",
        "Package.swift" => "swift",
        "Podfile" => "cocoapods",
        "packages.config" | "Directory.Packages.props" => "nuget",
        n if n.ends_with(".gemspec") => "rubygems",
        _ => "nuget",
    }
}

static GO_MAJOR: Lazy<Regex> = Lazy::new(|| Regex::new(r"/v\d+$").unwrap());

/// Every dependency `path` declares, in file order. Empty for files that aren't dependency manifests.
pub fn list_dependencies(path: &str, text: &str) -> Vec<Dependency> {
    if !is_parsed_manifest(path) {
        return Vec::new();
    }
    let file = path.rsplit('/').next().unwrap_or(path);
    let found = match file {
        "package.json" => json_tables(
            text,
            &[
                ("dependencies", "runtime"),
                ("devDependencies", "dev"),
                ("optionalDependencies", "optional"),
                ("peerDependencies", "peer"),
            ],
        ),
        "composer.json" => json_tables(text, &[("require", "runtime"), ("require-dev", "dev")])
            .into_iter()
            // The PHP version itself is a platform requirement, not a package.
            .filter(|d| d.name != "php")
            .collect(),
        "go.mod" => gomod(text),
        "Cargo.toml" => cargo(text),
        "requirements.txt" => requirements(text),
        "pyproject.toml" => pyproject(text),
        "Pipfile" => pipfile(text),
        "pom.xml" => pom(text),
        "build.gradle" | "build.gradle.kts" => gradle(text),
        "Gemfile" => gemfile(text),
        "Package.swift" => swiftpm(text),
        "Podfile" => podfile(text),
        n if n.ends_with(".gemspec") => gemspec(text),
        _ => nuget(text),
    };
    let eco = ecosystem(file);
    let mut out: Vec<Dependency> = Vec::new();
    for r in found {
        if r.name.is_empty() || out.iter().any(|d| d.name == r.name && d.scope == r.scope) {
            continue;
        }
        let hit = crypto_lookup(eco, &r.name);
        out.push(Dependency {
            ecosystem: eco.into(),
            name: r.name,
            version: r.version,
            scope: r.scope.into(),
            path: path.into(),
            line: r.line,
            crypto: hit.as_ref().map(|h| h.0.clone()),
            quantum_posture: hit.map(|h| h.1),
        });
    }
    out
}

/// The algorithm and quantum posture of a package when it is a known cryptography library.
pub(crate) fn crypto_lookup(eco: &str, name: &str) -> Option<(String, String)> {
    // The crypto catalog keys some ecosystems differently: Go without the /vN suffix, Python with dashes,
    // CocoaPods under swift and without the subspec.
    let catalog_eco = if eco == "cocoapods" { "swift" } else { eco };
    let key = match eco {
        "go" => GO_MAJOR.replace(name, "").into_owned(),
        "cocoapods" => name.split('/').next().unwrap_or(name).to_string(),
        _ => name.to_string(),
    };
    let hit = resolve("", 0, catalog_eco, &key, "").or_else(|| {
        (eco == "pypi")
            .then(|| resolve("", 0, catalog_eco, &key.replace('_', "-"), ""))
            .flatten()
    });
    hit.map(|a| (a.algorithm, a.quantum_posture))
}

/// 1-based line where `"name":` first appears as a key.
fn json_key_line(text: &str, name: &str) -> u32 {
    let needle = format!("\"{name}\"");
    text.lines()
        .position(|l| {
            l.find(&needle)
                .is_some_and(|i| l[i + needle.len()..].trim_start().starts_with(':'))
        })
        .map_or(1, |i| i as u32 + 1)
}

fn json_tables(text: &str, tables: &[(&str, &'static str)]) -> Vec<Raw> {
    let Ok(v) = serde_json::from_str::<Value>(text) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for (key, scope) in tables {
        if let Some(obj) = v.get(*key).and_then(Value::as_object) {
            for (name, ver) in obj {
                out.push(raw(name, ver.as_str(), scope, json_key_line(text, name)));
            }
        }
    }
    out
}

fn gomod(text: &str) -> Vec<Raw> {
    let mut out = Vec::new();
    let mut in_block = false;
    for (i, l) in text.lines().enumerate() {
        let line = l.trim();
        if line.starts_with("require") && line.trim_start_matches("require").trim() == "(" {
            in_block = true;
            continue;
        }
        if in_block && line.starts_with(')') {
            in_block = false;
            continue;
        }
        let body = if in_block {
            line
        } else if let Some(rest) = line.strip_prefix("require ") {
            rest.trim()
        } else {
            continue;
        };
        let (spec, comment) = body.split_once("//").unwrap_or((body, ""));
        let mut parts = spec.split_whitespace();
        let Some(name) = parts.next() else { continue };
        let scope = if comment.contains("indirect") {
            "indirect"
        } else {
            "runtime"
        };
        out.push(raw(name, parts.next(), scope, i as u32 + 1));
    }
    out
}

static TOML_VERSION: Lazy<Regex> = Lazy::new(|| Regex::new(r#"version\s*=\s*"([^"]+)""#).unwrap());

/// Cargo.toml: `[dependencies]`, `[dev-dependencies]`, `[build-dependencies]`, their `[target.….*]` forms,
/// `[workspace.dependencies]` and `[dependencies.name]` tables. Crates inside the workspace are skipped.
fn cargo(text: &str) -> Vec<Raw> {
    const KINDS: [(&str, &str); 3] = [
        ("dev-dependencies", "dev"),
        ("build-dependencies", "build"),
        ("dependencies", "runtime"),
    ];
    let mut out = Vec::new();
    let mut scope: Option<&'static str> = None;
    // A `[dependencies.name]` table: name, scope, line, version, local.
    let mut table: Option<(String, &'static str, u32, Option<String>, bool)> = None;
    let flush = |t: Option<(String, &'static str, u32, Option<String>, bool)>,
                 out: &mut Vec<Raw>| {
        if let Some((name, s, line, version, local)) = t {
            if !local {
                out.push(raw(&name, version.as_deref(), s, line));
            }
        }
    };
    for (i, l) in text.lines().enumerate() {
        let t = l.trim();
        if t.starts_with('[') {
            flush(table.take(), &mut out);
            scope = None;
            let h = t.trim_start_matches('[').trim_end_matches(']').trim();
            for (k, s) in KINDS {
                if h == k || h.ends_with(&format!(".{k}")) {
                    scope = Some(s);
                    break;
                }
                let sub = h
                    .strip_prefix(&format!("{k}."))
                    .or_else(|| h.split_once(&format!(".{k}.")).map(|x| x.1));
                if let Some(name) = sub {
                    table = Some((
                        name.trim_matches('"').to_string(),
                        s,
                        i as u32 + 1,
                        None,
                        false,
                    ));
                    break;
                }
            }
            continue;
        }
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        if let Some(tb) = table.as_mut() {
            if let Some(c) = TOML_VERSION.captures(t) {
                tb.3 = Some(c[1].to_string());
            }
            if t.starts_with("path") || t.starts_with("workspace") {
                tb.4 = true;
            }
            continue;
        }
        let Some(s) = scope else { continue };
        let Some((name, rest)) = t.split_once('=') else {
            continue;
        };
        let rest = rest.trim();
        if name.contains(".workspace")
            || rest.contains("path =")
            || rest.contains("workspace = true")
        {
            continue;
        }
        let version = if rest.starts_with('"') {
            Some(rest.trim_matches('"').to_string())
        } else {
            TOML_VERSION.captures(rest).map(|c| c[1].to_string())
        };
        out.push(raw(name, version.as_deref(), s, i as u32 + 1));
    }
    flush(table, &mut out);
    out
}

/// A PEP 508 requirement: `name[extras] >=1.0; markers`.
static PEP508: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*([^;#]*)").unwrap()
});

fn requirement(spec: &str, scope: &'static str, line: u32) -> Option<Raw> {
    let c = PEP508.captures(spec)?;
    let version = c
        .get(2)
        .map(|m| m.as_str().trim())
        .filter(|v| !v.is_empty() && !v.starts_with('@'));
    Some(raw(&c[1], version, scope, line))
}

fn requirements(text: &str) -> Vec<Raw> {
    text.lines()
        .enumerate()
        .filter_map(|(i, l)| {
            let t = l.trim();
            if t.is_empty() || t.starts_with('#') || t.starts_with('-') || t.contains("://") {
                return None;
            }
            requirement(t, "runtime", i as u32 + 1)
        })
        .collect()
}

static QUOTED: Lazy<Regex> = Lazy::new(|| Regex::new(r#""([^"]*)"|'([^']*)'"#).unwrap());
/// `{include-group = "test"}` in `[dependency-groups]` names another group, not a package.
static INCLUDE_GROUP: Lazy<Regex> =
    Lazy::new(|| Regex::new(r#"\{\s*include-group\s*=\s*("[^"]*"|'[^']*')\s*\}"#).unwrap());

/// Each requirement string in a TOML array fragment.
fn array_requirements(fragment: &str, scope: &'static str, line: u32, out: &mut Vec<Raw>) {
    let fragment = INCLUDE_GROUP.replace_all(fragment, "");
    for c in QUOTED.captures_iter(&fragment) {
        let spec = c.get(1).or_else(|| c.get(2)).map_or("", |m| m.as_str());
        out.extend(requirement(spec, scope, line));
    }
}

/// pyproject.toml: PEP 621 `dependencies` and `optional-dependencies`, PEP 735 `[dependency-groups]`,
/// `[build-system] requires`, and Poetry's dependency tables.
fn pyproject(text: &str) -> Vec<Raw> {
    let mut out = Vec::new();
    let mut section = String::new();
    let mut array: Option<&'static str> = None;
    for (i, l) in text.lines().enumerate() {
        let ln = i as u32 + 1;
        let t = l.trim();
        if let Some(s) = array {
            array_requirements(t, s, ln, &mut out);
            if QUOTED.replace_all(t, "").contains(']') {
                array = None;
            }
            continue;
        }
        if t.starts_with('[') {
            section = t.trim_matches(|c| c == '[' || c == ']').trim().to_string();
            continue;
        }
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        let Some((key, rest)) = t.split_once('=') else {
            continue;
        };
        let key = key.trim();
        let rest = rest.trim();
        let arr_scope = match section.as_str() {
            "project" if key == "dependencies" => Some("runtime"),
            "project.optional-dependencies" => Some("optional"),
            "dependency-groups" => Some("dev"),
            "build-system" if key == "requires" => Some("build"),
            _ => None,
        };
        if let Some(s) = arr_scope {
            if rest.starts_with('[') {
                array_requirements(rest, s, ln, &mut out);
                if !QUOTED.replace_all(rest, "").contains(']') {
                    array = Some(s);
                }
            }
            continue;
        }
        let poetry = if section == "tool.poetry.dependencies" {
            Some("runtime")
        } else if section == "tool.poetry.dev-dependencies"
            || (section.starts_with("tool.poetry.group.") && section.ends_with(".dependencies"))
        {
            Some("dev")
        } else {
            None
        };
        if let Some(s) = poetry {
            if key == "python" {
                continue;
            }
            let version = if rest.starts_with('"') || rest.starts_with('\'') {
                Some(rest.to_string())
            } else {
                TOML_VERSION.captures(rest).map(|c| c[1].to_string())
            };
            out.push(raw(key, version.as_deref(), s, ln));
        }
    }
    out
}

fn pipfile(text: &str) -> Vec<Raw> {
    let mut out = Vec::new();
    let mut scope = None;
    for (i, l) in text.lines().enumerate() {
        let t = l.trim();
        if t.starts_with('[') {
            scope = match t {
                "[packages]" => Some("runtime"),
                "[dev-packages]" => Some("dev"),
                _ => None,
            };
            continue;
        }
        let (Some(s), Some((name, rest))) = (scope, t.split_once('=')) else {
            continue;
        };
        if t.starts_with('#') {
            continue;
        }
        let rest = rest.trim();
        let version = if rest.starts_with('"') {
            Some(rest.to_string())
        } else {
            TOML_VERSION.captures(rest).map(|c| c[1].to_string())
        };
        out.push(raw(name, version.as_deref(), s, i as u32 + 1));
    }
    out
}

static POM_DEP: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"(?s)<dependency>(.*?)</dependency>").unwrap());
static POM_FIELD: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"<(groupId|artifactId|version|scope)>\s*([^<\s]+)\s*</(?:groupId|artifactId|version|scope)>").unwrap()
});

fn pom(text: &str) -> Vec<Raw> {
    POM_DEP
        .captures_iter(text)
        .filter_map(|c| {
            let block = c.get(1)?;
            let (mut g, mut a, mut v, mut s) = (None, None, None, None);
            for f in POM_FIELD.captures_iter(block.as_str()) {
                let val = f.get(2).map(|m| m.as_str());
                match &f[1] {
                    "groupId" => g = val,
                    "artifactId" => a = val,
                    "version" => v = val,
                    _ => s = val,
                }
            }
            let scope = match s {
                Some("test") => "test",
                Some("provided") | Some("system") => "build",
                Some("runtime") | Some("compile") | None => "runtime",
                Some(_) => "runtime",
            };
            let line = text[..block.start()].matches('\n').count() as u32 + 1;
            Some(raw(&format!("{}:{}", g?, a?), v, scope, line))
        })
        .collect()
}

static GRADLE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r#"^\s*(\w+)\s*\(?\s*["']([^"':\s]+):([^"':\s]+)(?::([^"'@\s]+))?[^"']*["']"#)
        .unwrap()
});
static GRADLE_CONF: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"(?i)(implementation|api|compile|runtime|compileonly|runtimeonly|kapt|ksp|annotationprocessor|classpath)$").unwrap()
});

fn gradle(text: &str) -> Vec<Raw> {
    text.lines()
        .enumerate()
        .filter_map(|(i, l)| {
            let c = GRADLE.captures(l)?;
            let conf = &c[1];
            if !GRADLE_CONF.is_match(conf) {
                return None;
            }
            let lc = conf.to_ascii_lowercase();
            let scope = if lc.starts_with("test") || lc.starts_with("androidtest") {
                "test"
            } else if lc.contains("kapt")
                || lc.contains("ksp")
                || lc.contains("annotationprocessor")
                || lc == "classpath"
                || lc.contains("compileonly")
            {
                "build"
            } else {
                "runtime"
            };
            Some(raw(
                &format!("{}:{}", &c[2], &c[3]),
                c.get(4).map(|m| m.as_str()),
                scope,
                i as u32 + 1,
            ))
        })
        .collect()
}

static GEM: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r#"^\s*gem\s*\(?\s*['"]([^'"]+)['"]\s*(?:,\s*['"]([^'"]+)['"])?"#).unwrap()
});
static BLOCK_OPEN: Lazy<Regex> = Lazy::new(|| Regex::new(r"\bdo\s*(\|[^|]*\|)?\s*$").unwrap());
static BLOCK_END: Lazy<Regex> = Lazy::new(|| Regex::new(r"^\s*end\b").unwrap());

fn gemfile(text: &str) -> Vec<Raw> {
    let mut out = Vec::new();
    // One entry per open `do` block: whether it is a development or test group.
    let mut blocks: Vec<bool> = Vec::new();
    for (i, l) in text.lines().enumerate() {
        let t = l.split('#').next().unwrap_or("");
        if BLOCK_OPEN.is_match(t) {
            let group = t.trim_start().starts_with("group");
            blocks.push(group && (t.contains(":test") || t.contains(":development")));
            continue;
        }
        if BLOCK_END.is_match(t) {
            blocks.pop();
            continue;
        }
        if let Some(c) = GEM.captures(t) {
            let dev = blocks.iter().any(|d| *d)
                || t.contains("group: :test")
                || t.contains("group: :development");
            out.push(raw(
                &c[1],
                c.get(2).map(|m| m.as_str()),
                if dev { "dev" } else { "runtime" },
                i as u32 + 1,
            ));
        }
    }
    out
}

static GEMSPEC: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r#"\.add_(development_|runtime_)?dependency\s*\(?\s*['"]([^'"]+)['"]\s*(?:,\s*['"]([^'"]+)['"])?"#).unwrap()
});

fn gemspec(text: &str) -> Vec<Raw> {
    text.lines()
        .enumerate()
        .filter_map(|(i, l)| {
            let c = GEMSPEC.captures(l)?;
            let scope = if c.get(1).is_some_and(|m| m.as_str() == "development_") {
                "dev"
            } else {
                "runtime"
            };
            Some(raw(
                &c[2],
                c.get(3).map(|m| m.as_str()),
                scope,
                i as u32 + 1,
            ))
        })
        .collect()
}

static SPM: Lazy<Regex> =
    Lazy::new(|| Regex::new(r#"\.package\([^)]*?url:\s*"[^"]*/([^/"]+?)(?:\.git)?""#).unwrap());
static SPM_VERSION: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r#"(?:from|exact|branch|revision):\s*"([^"]+)"|"([^"]+)"\s*\.\.[<.]"#).unwrap()
});

fn swiftpm(text: &str) -> Vec<Raw> {
    text.lines()
        .enumerate()
        .filter_map(|(i, l)| {
            let c = SPM.captures(l)?;
            let v = SPM_VERSION
                .captures(l)
                .and_then(|v| v.get(1).or_else(|| v.get(2)))
                .map(|m| m.as_str());
            Some(raw(&c[1], v, "runtime", i as u32 + 1))
        })
        .collect()
}

static POD: Lazy<Regex> =
    Lazy::new(|| Regex::new(r#"^\s*pod\s+['"]([^'"]+)['"]\s*(?:,\s*['"]([^'"]+)['"])?"#).unwrap());

fn podfile(text: &str) -> Vec<Raw> {
    text.lines()
        .enumerate()
        .filter_map(|(i, l)| {
            let c = POD.captures(l)?;
            Some(raw(
                &c[1],
                c.get(2).map(|m| m.as_str()),
                "runtime",
                i as u32 + 1,
            ))
        })
        .collect()
}

static NUGET_NAME: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r#"<(?:PackageReference|PackageVersion|package)\b[^>]*?\b(?:Include|id)="([^"]+)""#)
        .unwrap()
});
static NUGET_VERSION: Lazy<Regex> = Lazy::new(|| Regex::new(r#"\b[Vv]ersion="([^"]+)""#).unwrap());
static NUGET_CHILD_VERSION: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"<Version>\s*([^<\s]+)\s*</Version>").unwrap());

fn nuget(text: &str) -> Vec<Raw> {
    let lines: Vec<&str> = text.lines().collect();
    lines
        .iter()
        .enumerate()
        .filter_map(|(i, l)| {
            let c = NUGET_NAME.captures(l)?;
            // `<PackageReference Include="X">` may give its version on the next line as `<Version>…</Version>`.
            let v = NUGET_VERSION
                .captures(l)
                .map(|v| v[1].to_string())
                .or_else(|| {
                    lines
                        .get(i + 1)
                        .and_then(|n| NUGET_CHILD_VERSION.captures(n))
                        .map(|v| v[1].to_string())
                });
            let dev = l.contains("PrivateAssets=\"all\"") || l.contains("PrivateAssets=\"All\"");
            Some(raw(
                &c[1],
                v.as_deref(),
                if dev { "dev" } else { "runtime" },
                i as u32 + 1,
            ))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn list(path: &str, text: &str) -> Vec<(String, Option<String>, String, u32)> {
        list_dependencies(path, text)
            .into_iter()
            .map(|d| (d.name, d.version, d.scope, d.line))
            .collect()
    }
    fn d(n: &str, v: Option<&str>, s: &str, l: u32) -> (String, Option<String>, String, u32) {
        (n.into(), v.map(Into::into), s.into(), l)
    }

    #[test]
    fn npm_lists_every_table_and_marks_crypto() {
        let text = "{\n  \"dependencies\": {\n    \"jsonwebtoken\": \"^9.0.2\",\n    \"left-pad\": \"1.0.0\"\n  },\n  \"devDependencies\": {\n    \"vitest\": \"^2\"\n  }\n}";
        let deps = list_dependencies("web/package.json", text);
        assert_eq!(
            deps.iter()
                .map(|d| (d.name.as_str(), d.scope.as_str(), d.line))
                .collect::<Vec<_>>(),
            vec![
                ("jsonwebtoken", "runtime", 3),
                ("left-pad", "runtime", 4),
                ("vitest", "dev", 7)
            ]
        );
        assert_eq!(deps[0].crypto.as_deref(), Some("RSA"));
        assert_eq!(deps[1].crypto, None);
        assert_eq!(deps[0].ecosystem, "npm");
    }

    #[test]
    fn composer_skips_the_php_version() {
        let text = r#"{"require":{"php":">=8.1","firebase/php-jwt":"^6.0"},"require-dev":{"phpunit/phpunit":"^10"}}"#;
        assert_eq!(
            list("composer.json", text),
            vec![
                d("firebase/php-jwt", Some("^6.0"), "runtime", 1),
                d("phpunit/phpunit", Some("^10"), "dev", 1)
            ]
        );
    }

    #[test]
    fn go_mod_reads_blocks_single_lines_and_indirect() {
        let text = "module example.com/app\n\ngo 1.22\n\nrequire github.com/spf13/cobra v1.8.0\n\nrequire (\n\tgolang.org/x/crypto v0.21.0\n\tgithub.com/pkg/errors v0.9.1 // indirect\n)\n\nreplace foo => ../foo\n";
        let deps = list_dependencies("go.mod", text);
        assert_eq!(
            list("go.mod", text),
            vec![
                d("github.com/spf13/cobra", Some("v1.8.0"), "runtime", 5),
                d("golang.org/x/crypto", Some("v0.21.0"), "runtime", 8),
                d("github.com/pkg/errors", Some("v0.9.1"), "indirect", 9),
            ]
        );
        assert!(deps[1].crypto.is_some());
    }

    #[test]
    fn cargo_reads_sections_tables_and_skips_workspace_crates() {
        let text = "[package]\nname = \"app\"\nversion = \"0.1.0\"\n\n[dependencies]\nserde = { version = \"1\", features = [\"derive\"] }\nrsa = \"0.9\"\nlocal = { path = \"../local\" }\nshared.workspace = true\n\n[dev-dependencies]\ntempfile = \"3\"\n\n[target.'cfg(unix)'.dependencies]\nlibc = \"0.2\"\n\n[dependencies.ring]\nversion = \"0.17\"\n";
        assert_eq!(
            list("Cargo.toml", text),
            vec![
                d("serde", Some("1"), "runtime", 6),
                d("rsa", Some("0.9"), "runtime", 7),
                d("tempfile", Some("3"), "dev", 12),
                d("libc", Some("0.2"), "runtime", 15),
                d("ring", Some("0.17"), "runtime", 17),
            ]
        );
    }

    #[test]
    fn requirements_skip_options_and_urls() {
        let text = "# pinned\ncryptography==42.0.5\nrequests[socks]>=2.31 ; python_version > '3.8'\n-r base.txt\ngit+https://example.com/x.git\nflask\n";
        assert_eq!(
            list("requirements.txt", text),
            vec![
                d("cryptography", Some("==42.0.5"), "runtime", 2),
                d("requests", Some(">=2.31"), "runtime", 3),
                d("flask", None, "runtime", 6),
            ]
        );
    }

    #[test]
    fn pyproject_reads_pep621_groups_build_and_poetry() {
        let text = "[build-system]\nrequires = [\"setuptools>=61\"]\n\n[project]\nname = \"app\"\ndependencies = [\n  \"cryptography>=42\",\n  \"attrs[tests]\",\n]\n\n[project.optional-dependencies]\nssh = [\"bcrypt>=3.1.5\"]\n\n[dependency-groups]\ndev = [{include-group = \"test\"}, \"pytest\"]\ntest = [\"nox[uv] >=2024\"]\n\n[tool.poetry.dependencies]\npython = \"^3.10\"\nPyJWT = { version = \"^2.8\", extras = [\"crypto\"] }\n";
        assert_eq!(
            list("pyproject.toml", text),
            vec![
                d("setuptools", Some(">=61"), "build", 2),
                d("cryptography", Some(">=42"), "runtime", 7),
                d("attrs", None, "runtime", 8),
                d("bcrypt", Some(">=3.1.5"), "optional", 12),
                d("pytest", None, "dev", 15),
                d("nox", Some(">=2024"), "dev", 16),
                d("PyJWT", Some("^2.8"), "runtime", 20),
            ]
        );
    }

    #[test]
    fn pipfile_reads_both_tables() {
        let text = "[packages]\nrequests = \"*\"\npyjwt = {version = \"==2.8.0\"}\n\n[dev-packages]\npytest = \">=8\"\n";
        assert_eq!(
            list("Pipfile", text),
            vec![
                d("requests", None, "runtime", 2),
                d("pyjwt", Some("==2.8.0"), "runtime", 3),
                d("pytest", Some(">=8"), "dev", 6)
            ]
        );
    }

    #[test]
    fn pom_reads_dependency_blocks_with_scope() {
        let text = "<project>\n<groupId>com.acme</groupId>\n<dependencies>\n<dependency>\n<groupId>org.bouncycastle</groupId>\n<artifactId>bcprov-jdk18on</artifactId>\n<version>1.78</version>\n</dependency>\n<dependency>\n<groupId>junit</groupId>\n<artifactId>junit</artifactId>\n<scope>test</scope>\n</dependency>\n</dependencies>\n</project>";
        assert_eq!(
            list("pom.xml", text),
            vec![
                d(
                    "org.bouncycastle:bcprov-jdk18on",
                    Some("1.78"),
                    "runtime",
                    4
                ),
                d("junit:junit", None, "test", 9)
            ]
        );
    }

    #[test]
    fn gradle_reads_configurations() {
        let text = "dependencies {\n    implementation 'io.jsonwebtoken:jjwt-api:0.12.5'\n    testImplementation(\"org.junit.jupiter:junit-jupiter:5.10.2\")\n    kapt \"com.google.dagger:dagger-compiler:2.51\"\n    id 'not.a:dependency'\n}\n";
        assert_eq!(
            list("app/build.gradle", text),
            vec![
                d("io.jsonwebtoken:jjwt-api", Some("0.12.5"), "runtime", 2),
                d("org.junit.jupiter:junit-jupiter", Some("5.10.2"), "test", 3),
                d(
                    "com.google.dagger:dagger-compiler",
                    Some("2.51"),
                    "build",
                    4
                ),
            ]
        );
    }

    #[test]
    fn gemfile_and_gemspec_mark_development_groups() {
        let gemfile = "source 'https://rubygems.org'\ngem 'jwt', '~> 2.8'\ngroup :development, :test do\n  gem 'rspec'\nend\ngem 'rack'\n";
        assert_eq!(
            list("Gemfile", gemfile),
            vec![
                d("jwt", Some("~> 2.8"), "runtime", 2),
                d("rspec", None, "dev", 4),
                d("rack", None, "runtime", 6)
            ]
        );
        let spec = "Gem::Specification.new do |s|\n  s.add_dependency 'openssl', '>= 3'\n  s.add_development_dependency 'rake'\nend\n";
        assert_eq!(
            list("x.gemspec", spec),
            vec![
                d("openssl", Some(">= 3"), "runtime", 2),
                d("rake", None, "dev", 3)
            ]
        );
    }

    #[test]
    fn swift_cocoapods_and_nuget() {
        let spm = "dependencies: [\n  .package(url: \"https://github.com/apple/swift-crypto.git\", from: \"3.0.0\"),\n]";
        assert_eq!(
            list("Package.swift", spm),
            vec![d("swift-crypto", Some("3.0.0"), "runtime", 2)]
        );
        let pods = "target 'App' do\n  pod 'Firebase/Auth', '~> 10.0'\nend\n";
        assert_eq!(
            list("Podfile", pods),
            vec![d("Firebase/Auth", Some("~> 10.0"), "runtime", 2)]
        );
        let csproj = "<ItemGroup>\n  <PackageReference Include=\"BouncyCastle.Cryptography\" Version=\"2.3.0\" />\n  <PackageReference Include=\"StyleCop.Analyzers\" Version=\"1.1\" PrivateAssets=\"all\" />\n  <PackageReference Include=\"Serilog\">\n    <Version>3.1.1</Version>\n  </PackageReference>\n</ItemGroup>";
        assert_eq!(
            list("src/App.csproj", csproj),
            vec![
                d("BouncyCastle.Cryptography", Some("2.3.0"), "runtime", 2),
                d("StyleCop.Analyzers", Some("1.1"), "dev", 3),
                d("Serilog", Some("3.1.1"), "runtime", 4),
            ]
        );
    }

    #[test]
    fn other_files_list_nothing() {
        assert!(list_dependencies("src/main.rs", "fn main() {}").is_empty());
    }
}
