//! Lockfile readers. Each turns one committed file into a [`Source`]: packages, the edges between them, and the
//! project's direct dependencies. All of this is plain file parsing; nothing is installed or resolved.
use std::collections::HashMap;

use once_cell::sync::Lazy;
use regex::Regex;
use serde_json::Value as Json;

use super::Source;
use crate::model::Dependency;

fn file_name(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

fn dir_of(path: &str) -> &str {
    path.rsplit_once('/').map_or("", |(d, _)| d)
}

fn join(dir: &str, rest: &str) -> String {
    let rest = rest.trim_start_matches("./");
    match (dir.is_empty(), rest.is_empty() || rest == ".") {
        (true, true) => String::new(),
        (true, false) => rest.to_string(),
        (false, true) => dir.to_string(),
        (false, false) => format!("{dir}/{rest}"),
    }
}

fn manifest(dir: &str, name: &str) -> String {
    join(dir, name)
}

/// Installed copies of packages, not this repository's own projects.
fn installed(path: &str) -> bool {
    path.starts_with("node_modules/")
        || path.contains("/node_modules/")
        || path.starts_with("vendor/")
        || path.contains("/vendor/")
}

/// Files that describe a dependency graph (or, for bun.lockb, one that can't be read).
pub fn is_lockfile(path: &str) -> bool {
    if installed(path) {
        return false;
    }
    let f = file_name(path);
    matches!(
        f,
        "package-lock.json"
            | "npm-shrinkwrap.json"
            | "pnpm-lock.yaml"
            | "yarn.lock"
            | "bun.lock"
            | "bun.lockb"
            | "Cargo.lock"
            | "go.mod"
            | "poetry.lock"
            | "uv.lock"
            | "pdm.lock"
            | "Pipfile.lock"
            | "composer.lock"
            | "Gemfile.lock"
            | "Podfile.lock"
            | "mix.lock"
            | "packages.lock.json"
    ) || (f.ends_with(".txt") && (f.contains("requirements") || f.contains("constraints")))
}

/// Files the graph reads: lockfiles, plus the manifests that name a lockfile's projects or direct dependencies
/// (Cargo.toml, .NET project files, mix.exs, and pyproject.toml for PDM's own dev-dependency table).
pub fn is_graph_input(path: &str) -> bool {
    is_lockfile(path)
        || (!installed(path)
            && (matches!(file_name(path), "Cargo.toml" | "mix.exs" | "pyproject.toml")
                || [".csproj", ".fsproj", ".vbproj"]
                    .iter()
                    .any(|e| path.ends_with(e))))
}

/// Manifests that stand for a project of this repository (go.mod is read as a lockfile instead).
pub fn project_manifest(path: &str) -> bool {
    !installed(path) && file_name(path) != "go.mod" && crate::deps::is_parsed_manifest(path)
}

/// How a declared dependency's scope reads in the graph.
fn graph_scope(scope: &str) -> &'static str {
    match scope {
        "dev" | "test" => "dev",
        "build" => "build",
        "optional" => "optional",
        _ => "prod",
    }
}

fn declared_in<'a>(declared: &'a [Dependency], path: &str) -> Vec<&'a Dependency> {
    declared.iter().filter(|d| d.path == path).collect()
}

/// The scope a manifest gives a direct dependency, or prod when it doesn't name it.
fn scope_in(declared: &[&Dependency], name: &str) -> &'static str {
    let norm = |s: &str| s.to_ascii_lowercase().replace(['_', '.'], "-");
    let n = norm(name);
    // Prod wins when a name is declared twice (dependencies and devDependencies).
    let mut best: Option<&'static str> = None;
    for d in declared.iter().filter(|d| norm(&d.name) == n) {
        let s = graph_scope(&d.scope);
        if best.is_none() || s == "prod" {
            best = Some(s);
        }
    }
    best.unwrap_or("prod")
}

fn label(dir: &str) -> String {
    if dir.is_empty() {
        ".".into()
    } else {
        dir.into()
    }
}

/// A manifest with no lockfile: the project and its own dependencies.
pub fn manifest_source(path: &str, deps: &[&Dependency]) -> Source {
    let eco = deps.first().map_or("npm", |d| leak_eco(&d.ecosystem));
    let mut s = Source::new(path, eco, "manifest", "direct_only");
    s.note = Some("No lockfile covers it, so only its own dependencies are known".into());
    s.covers.push(path.into());
    let p = s.project(path, &label(dir_of(path)));
    for d in deps {
        let n = s.package(&d.name, None);
        s.nodes[n].req = d.version.clone();
        s.depends(p, n, graph_scope(&d.scope));
    }
    s
}

fn leak_eco(e: &str) -> &'static str {
    match e {
        "npm" => "npm",
        "pypi" => "pypi",
        "cargo" => "cargo",
        "go" => "go",
        "maven" => "maven",
        "rubygems" => "rubygems",
        "composer" => "composer",
        "nuget" => "nuget",
        "swift" => "swift",
        "cocoapods" => "cocoapods",
        _ => "generic",
    }
}

/// Reads one lockfile. `None` when the file turns out not to be one (a plain requirements.txt).
pub fn lockfile(
    path: &str,
    text: &str,
    files: &[(String, String)],
    declared: &[Dependency],
) -> Option<Source> {
    let f = file_name(path);
    let dir = dir_of(path);
    // One JavaScript lockfile per folder, in the order npm, pnpm and Yarn would each use their own.
    const JS: [&str; 6] = [
        "npm-shrinkwrap.json",
        "package-lock.json",
        "pnpm-lock.yaml",
        "yarn.lock",
        "bun.lock",
        "bun.lockb",
    ];
    if let Some(rank) = JS.iter().position(|x| *x == f) {
        if let Some(winner) = JS[..rank]
            .iter()
            .find(|x| files.iter().any(|(p, _)| *p == join(dir, x)))
        {
            let mut s = Source::new(path, "npm", "lockfile", "not_read");
            s.note = Some(format!("{winner} in the same folder was read instead"));
            return Some(s);
        }
    }
    let s = match f {
        "package-lock.json" | "npm-shrinkwrap.json" => npm(path, text, declared),
        "pnpm-lock.yaml" => pnpm(path, text, declared),
        "yarn.lock" => yarn(path, text, declared),
        "bun.lock" => bun(path, text, declared),
        "bun.lockb" => {
            let mut s = Source::new(path, "npm", "lockfile", "not_read");
            s.note = Some("Binary format; reading it would mean running Bun".into());
            s
        }
        "Cargo.lock" => cargo(path, text, files, declared),
        "go.mod" => gomod(path, text, declared),
        "poetry.lock" => poetry(path, text, declared),
        "uv.lock" => uv(path, text),
        "pdm.lock" => pdm(path, text, files, declared),
        "Pipfile.lock" => pipfile_lock(path, text, declared),
        "composer.lock" => composer(path, text, declared),
        "Gemfile.lock" => gemfile_lock(path, text, declared),
        "Podfile.lock" => podfile_lock(path, text, declared),
        "mix.lock" => mix_lock(path, text, files),
        "packages.lock.json" => nuget(path, text, files, declared),
        _ => return pip_compile(path, text),
    };
    Some(s)
}

fn unreadable(path: &str, eco: &'static str, why: &str) -> Source {
    let mut s = Source::new(path, eco, "lockfile", "not_read");
    s.note = Some(why.into());
    s
}

// ---------- npm ----------

fn npm(path: &str, text: &str, declared: &[Dependency]) -> Source {
    let dir = dir_of(path);
    let Ok(v) = serde_json::from_str::<Json>(text) else {
        return unreadable(path, "npm", "Not valid JSON");
    };
    let Some(pk) = v.get("packages").and_then(Json::as_object) else {
        return npm_v1(path, &v, declared);
    };
    let mut s = Source::new(path, "npm", "lockfile", "complete");
    let mut node_of: HashMap<&str, usize> = HashMap::new();
    let mut projects: Vec<&str> = Vec::new();
    for (key, e) in pk {
        if e.get("link").and_then(Json::as_bool) == Some(true) {
            continue;
        }
        if key.is_empty() || !key.contains("node_modules/") {
            let m = manifest(&join(dir, key), "package.json");
            s.covers.push(m);
            let name = e.get("name").and_then(Json::as_str).unwrap_or(key);
            node_of.insert(key, s.project(name, &label(&join(dir, key))));
            projects.push(key);
        } else {
            let name = key
                .rsplit_once("node_modules/")
                .map_or(key.as_str(), |x| x.1);
            let version = e.get("version").and_then(Json::as_str);
            node_of.insert(key, s.package(name, version));
        }
    }
    let resolve = |from: &str, name: &str| -> Option<&str> {
        let mut base = from.to_string();
        loop {
            let cand = if base.is_empty() {
                format!("node_modules/{name}")
            } else {
                format!("{base}/node_modules/{name}")
            };
            if let Some((k, _)) = pk.get_key_value(&cand) {
                return Some(k.as_str());
            }
            if base.is_empty() {
                return None;
            }
            match base.rfind("/node_modules/") {
                Some(i) => base.truncate(i),
                None => base.clear(),
            }
        }
    };
    for (key, e) in pk {
        let Some(&from) = node_of.get(key.as_str()) else {
            continue;
        };
        let project = projects.contains(&key.as_str());
        let m = declared_in(declared, &manifest(&join(dir, key), "package.json"));
        for (table, scope) in [
            ("dependencies", "prod"),
            ("devDependencies", "dev"),
            ("optionalDependencies", "optional"),
            ("peerDependencies", "prod"),
        ] {
            let Some(deps) = e.get(table).and_then(Json::as_object) else {
                continue;
            };
            for name in deps.keys() {
                let Some(target) = resolve(key, name) else {
                    continue;
                };
                let Some(&to) = node_of.get(target) else {
                    continue;
                };
                if s.nodes[to].root {
                    continue;
                }
                if project {
                    let sc = if scope == "prod" {
                        scope_in(&m, name)
                    } else {
                        scope
                    };
                    s.depends(from, to, sc);
                } else if table != "devDependencies" {
                    s.edge(from, to);
                }
            }
        }
    }
    s
}

/// The packages nothing in the source brings in (no edge and no project points at them), for a source that can't
/// tell how they got there.
fn mark_unreached_pathless(s: &mut Source) {
    let mut reached = vec![false; s.nodes.len()];
    for (_, b) in &s.edges {
        reached[*b] = true;
    }
    for (_, b, _) in &s.direct {
        reached[*b] = true;
    }
    s.pathless = (0..s.nodes.len())
        .filter(|i| !s.nodes[*i].root && !reached[*i])
        .collect();
}

/// npm lockfile version 1 (npm 6 and older): a tree of nested `dependencies` objects, each listing the packages it
/// `requires`. Nested copies resolve like node_modules folders. The project's own dependencies come from
/// package.json; without it they are the top-level packages nothing else requires.
fn npm_v1(path: &str, v: &Json, declared: &[Dependency]) -> Source {
    let dir = dir_of(path);
    let mut s = Source::new(path, "npm", "lockfile", "complete");
    let m = manifest(dir, "package.json");
    let decl = declared_in(declared, &m);
    s.covers.push(m);
    let p = s.project(
        v.get("name").and_then(Json::as_str).unwrap_or("."),
        &label(dir),
    );
    // Flatten the tree into node_modules-style keys: `node_modules/a/node_modules/b`.
    let mut entries: Vec<(String, &Json)> = Vec::new();
    let mut node_of: HashMap<String, usize> = HashMap::new();
    let mut stack: Vec<(String, &Json)> = vec![(String::new(), v)];
    while let Some((base, e)) = stack.pop() {
        let Some(deps) = e.get("dependencies").and_then(Json::as_object) else {
            continue;
        };
        for (name, d) in deps {
            if !d.is_object() {
                continue;
            }
            let key = if base.is_empty() {
                format!("node_modules/{name}")
            } else {
                format!("{base}/node_modules/{name}")
            };
            let n = s.package(name, d.get("version").and_then(Json::as_str));
            node_of.insert(key.clone(), n);
            entries.push((key.clone(), d));
            stack.push((key, d));
        }
    }
    let resolve = |from: &str, name: &str| -> Option<usize> {
        let mut base = from.to_string();
        loop {
            let cand = if base.is_empty() {
                format!("node_modules/{name}")
            } else {
                format!("{base}/node_modules/{name}")
            };
            if let Some(i) = node_of.get(&cand) {
                return Some(*i);
            }
            if base.is_empty() {
                return None;
            }
            match base.rfind("/node_modules/") {
                Some(i) => base.truncate(i),
                None => base.clear(),
            }
        }
    };
    for (key, e) in &entries {
        let Some(reqs) = e.get("requires").and_then(Json::as_object) else {
            continue;
        };
        let from = node_of[key];
        for name in reqs.keys() {
            if let Some(to) = resolve(key, name) {
                s.edge(from, to);
            }
        }
    }
    if !decl.is_empty() {
        for d in &decl {
            if let Some(to) = resolve("", &d.name) {
                s.depends(p, to, scope_in(&decl, &d.name));
            }
        }
        return s;
    }
    // No package.json: the top-level packages no other package requires are the project's own.
    let required: std::collections::HashSet<usize> = s.edges.iter().map(|(_, b)| *b).collect();
    for (key, e) in &entries {
        if key.matches("node_modules/").count() != 1 || required.contains(&node_of[key]) {
            continue;
        }
        let flag = |k: &str| e.get(k).and_then(Json::as_bool) == Some(true);
        let scope = if flag("dev") {
            "dev"
        } else if flag("optional") {
            "optional"
        } else {
            "prod"
        };
        s.depends(p, node_of[key], scope);
    }
    if !entries.is_empty() {
        s.completeness = "partial";
        s.note = Some(
            "No package.json dependencies were read, so the project's own are inferred from the lockfile"
                .into(),
        );
    }
    s
}

// ---------- pnpm ----------

fn yaml_map(v: &serde_yaml::Value) -> Vec<(String, &serde_yaml::Value)> {
    v.as_mapping()
        .map(|m| {
            m.iter()
                .filter_map(|(k, v)| k.as_str().map(|k| (k.to_string(), v)))
                .collect()
        })
        .unwrap_or_default()
}

/// `@babel/cli@7.27.2(@babel/core@7.26.10)` → (`@babel/cli`, `7.27.2`); v6 keys start with `/`.
fn split_pkg_key(key: &str) -> Option<(&str, &str)> {
    let key = key.trim_start_matches('/');
    let key = key.split('(').next()?;
    let at = key[1..].rfind('@')? + 1;
    Some((&key[..at], &key[at + 1..]))
}

fn pnpm(path: &str, text: &str, declared: &[Dependency]) -> Source {
    let dir = dir_of(path);
    let Ok(v) = serde_yaml::from_str::<serde_yaml::Value>(text) else {
        return unreadable(path, "npm", "Not valid YAML");
    };
    let version = match &v["lockfileVersion"] {
        serde_yaml::Value::String(s) => s.clone(),
        serde_yaml::Value::Number(n) => n.to_string(),
        _ => String::new(),
    };
    let major: u32 = version
        .split('.')
        .next()
        .and_then(|m| m.parse().ok())
        .unwrap_or(0);
    if major < 6 {
        return unreadable(
            path,
            "npm",
            &format!("pnpm lockfile version {version} isn't read yet"),
        );
    }
    let v6 = major < 9;
    let key_for = |name: &str, val: &str| -> String {
        let alias = !val.starts_with(|c: char| c.is_ascii_digit()) && val.contains('@');
        match (v6, alias) {
            (_, true) => val.to_string(),
            (true, false) => format!("/{name}@{val}"),
            (false, false) => format!("{name}@{val}"),
        }
    };
    let mut s = Source::new(path, "npm", "lockfile", "complete");
    let mut node_of: HashMap<String, usize> = HashMap::new();
    let mut get = |s: &mut Source, key: &str| -> Option<usize> {
        if let Some(i) = node_of.get(key) {
            return Some(*i);
        }
        let (name, ver) = split_pkg_key(key)?;
        let i = s.package(name, Some(ver));
        node_of.insert(key.to_string(), i);
        Some(i)
    };
    let importers = if v["importers"].is_mapping() {
        yaml_map(&v["importers"])
    } else {
        vec![(".".to_string(), &v)]
    };
    for (imp, body) in importers {
        let m = manifest(&join(dir, &imp), "package.json");
        let decl = declared_in(declared, &m);
        s.covers.push(m);
        let p = s.project(&imp, &label(&join(dir, &imp)));
        for (table, scope) in [
            ("dependencies", "prod"),
            ("devDependencies", "dev"),
            ("optionalDependencies", "optional"),
        ] {
            for (name, e) in yaml_map(&body[table]) {
                let val = e
                    .get("version")
                    .and_then(|x| x.as_str())
                    .or_else(|| e.as_str());
                let Some(val) = val else { continue };
                if val.starts_with("link:") || val.starts_with("file:") {
                    continue;
                }
                if let Some(n) = get(&mut s, &key_for(&name, val)) {
                    let sc = if scope == "prod" {
                        scope_in(&decl, &name)
                    } else {
                        scope
                    };
                    s.depends(p, n, sc);
                }
            }
        }
    }
    let graph = if v6 { &v["packages"] } else { &v["snapshots"] };
    for (key, e) in yaml_map(graph) {
        let Some(from) = get(&mut s, &key) else {
            continue;
        };
        for table in ["dependencies", "optionalDependencies"] {
            for (name, val) in yaml_map(&e[table]) {
                let Some(val) = val.as_str() else { continue };
                if val.starts_with("link:") {
                    continue;
                }
                if let Some(to) = get(&mut s, &key_for(&name, val)) {
                    s.edge(from, to);
                }
            }
        }
    }
    s
}

// ---------- Yarn ----------

fn spec_name(spec: &str) -> &str {
    let spec = spec.trim().trim_matches('"');
    match spec[1.min(spec.len())..].find('@') {
        Some(i) => &spec[..i + 1],
        None => spec,
    }
}

fn yarn(path: &str, text: &str, declared: &[Dependency]) -> Source {
    let dir = dir_of(path);
    let mut s = Source::new(path, "npm", "lockfile", "complete");
    let mut by_spec: HashMap<String, usize> = HashMap::new();
    let mut pending: Vec<(usize, String, String)> = Vec::new();
    let mut projects: Vec<(usize, String)> = Vec::new();
    if text.contains("__metadata:") {
        // Yarn Berry: the lockfile is YAML.
        let Ok(v) = serde_yaml::from_str::<serde_yaml::Value>(text) else {
            return unreadable(path, "npm", "Not valid YAML");
        };
        for (key, e) in yaml_map(&v) {
            if key == "__metadata" {
                continue;
            }
            let specs: Vec<&str> = key.split(", ").map(|x| x.trim()).collect();
            let first = specs[0];
            let name = spec_name(first);
            let node = if let Some(ws) = first.split("@workspace:").nth(1) {
                let m = manifest(&join(dir, ws), "package.json");
                s.covers.push(m.clone());
                let p = s.project(name, &label(&join(dir, ws)));
                projects.push((p, m));
                p
            } else {
                s.package(name, e["version"].as_str())
            };
            for sp in specs {
                by_spec.insert(sp.to_string(), node);
            }
            for table in ["dependencies", "optionalDependencies"] {
                for (dep, range) in yaml_map(&e[table]) {
                    if let Some(r) = range.as_str() {
                        pending.push((node, dep, r.to_string()));
                    }
                }
            }
        }
    } else {
        // Yarn 1: indented blocks under comma-separated specifiers.
        let m = manifest(dir, "package.json");
        s.covers.push(m.clone());
        let p = s.project(".", &label(dir));
        projects.push((p, m.clone()));
        let mut cur: Option<usize> = None;
        let mut specs: Vec<String> = Vec::new();
        let mut in_deps = false;
        for line in text.lines() {
            if line.starts_with('#') || line.trim().is_empty() {
                continue;
            }
            if !line.starts_with(' ') && line.ends_with(':') {
                specs = line[..line.len() - 1]
                    .split(", ")
                    .map(|x| x.trim().trim_matches('"').to_string())
                    .collect();
                cur = None;
                in_deps = false;
                continue;
            }
            let t = line.trim();
            if line.starts_with("  ") && !line.starts_with("    ") {
                in_deps = t == "dependencies:" || t == "optionalDependencies:";
                if let Some(ver) = t.strip_prefix("version ") {
                    let name = specs.first().map_or("", |x| spec_name(x)).to_string();
                    let n = s.package(&name, Some(ver.trim_matches('"')));
                    for sp in &specs {
                        by_spec.insert(sp.clone(), n);
                    }
                    cur = Some(n);
                }
                continue;
            }
            if in_deps {
                if let (Some(n), Some((dep, range))) = (cur, t.split_once(' ')) {
                    pending.push((
                        n,
                        dep.trim_matches('"').to_string(),
                        range.trim().trim_matches('"').to_string(),
                    ));
                }
            }
        }
        // The project's own dependencies come from package.json.
        for d in declared_in(declared, &m) {
            if let Some(range) = &d.version {
                pending.push((p, d.name.clone(), range.clone()));
            }
        }
    }
    for (from, dep, range) in pending {
        let to = by_spec
            .get(&format!("{dep}@{range}"))
            .or_else(|| by_spec.get(&format!("{dep}@npm:{range}")))
            .copied();
        let Some(to) = to else { continue };
        if s.nodes[to].root {
            continue;
        }
        match projects.iter().find(|(p, _)| *p == from) {
            Some((_, m)) => {
                let decl = declared_in(declared, m);
                s.depends(from, to, scope_in(&decl, &dep));
            }
            None => s.edge(from, to),
        }
    }
    s
}

// ---------- Bun ----------

/// Bun's text lockfile is JSON with trailing commas (and, as JSONC, possibly comments): both are dropped outside
/// strings so serde_json can read it.
fn strip_jsonc(text: &str) -> String {
    let b = text.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(b.len());
    let (mut i, mut in_str) = (0, false);
    while i < b.len() {
        let c = b[i];
        if in_str {
            out.push(c);
            if c == b'\\' && i + 1 < b.len() {
                out.push(b[i + 1]);
                i += 1;
            } else if c == b'"' {
                in_str = false;
            }
            i += 1;
            continue;
        }
        match (c, b.get(i + 1).copied()) {
            (b'"', _) => {
                in_str = true;
                out.push(c);
            }
            (b'/', Some(b'/')) => {
                while i < b.len() && b[i] != b'\n' {
                    i += 1;
                }
                continue;
            }
            (b'/', Some(b'*')) => {
                i += 2;
                while i < b.len() && !(b[i] == b'*' && b.get(i + 1) == Some(&b'/')) {
                    i += 1;
                }
                i += 2;
                continue;
            }
            (b'}' | b']', _) => {
                // Drop a comma that only whitespace separates from this bracket.
                let mut k = out.len();
                while k > 0 && out[k - 1].is_ascii_whitespace() {
                    k -= 1;
                }
                if k > 0 && out[k - 1] == b',' {
                    out.remove(k - 1);
                }
                out.push(c);
            }
            _ => out.push(c),
        }
        i += 1;
    }
    // Only ASCII bytes were dropped, so the text is still UTF-8.
    String::from_utf8(out).unwrap_or_default()
}

/// The package names in a Bun package key: `express/debug` → [`express`, `debug`], `@a/b/@c/d` → [`@a/b`, `@c/d`].
fn bun_segments(key: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut rest = key;
    while !rest.is_empty() {
        let first = rest.find('/').unwrap_or(rest.len());
        let end = if rest.starts_with('@') && first < rest.len() {
            first
                + 1
                + rest[first + 1..]
                    .find('/')
                    .unwrap_or(rest.len() - first - 1)
        } else {
            first
        };
        out.push(&rest[..end]);
        rest = rest.get(end + 1..).unwrap_or("");
    }
    out
}

/// `name@version` (the first element of a Bun package entry) → (`name`, `version`).
fn split_ident(ident: &str) -> Option<(&str, &str)> {
    let at = ident.get(1..)?.find('@')? + 1;
    Some((&ident[..at], &ident[at + 1..]))
}

/// Bun 1.2+ `bun.lock`: `workspaces` (key "" is the root) with their own dependency tables, and `packages`, keyed by
/// install path without node_modules (`express/debug` is the copy nested under express). Each package is an array:
/// `["name@version", registry, { dependencies, optionalDependencies, … }, integrity]`.
fn bun(path: &str, text: &str, declared: &[Dependency]) -> Source {
    let dir = dir_of(path);
    let Ok(v) = serde_json::from_str::<Json>(&strip_jsonc(text)) else {
        return unreadable(
            path,
            "npm",
            "Not valid JSON, even with trailing commas allowed",
        );
    };
    let empty = serde_json::Map::new();
    let pk = v
        .get("packages")
        .and_then(Json::as_object)
        .unwrap_or(&empty);
    let mut s = Source::new(path, "npm", "lockfile", "complete");
    let mut node_of: HashMap<&str, usize> = HashMap::new();
    // Workspace folder → its key in `packages` (`api` for `["api@workspace:packages/api"]`).
    let mut ws_key: HashMap<&str, &str> = HashMap::new();
    for (key, e) in pk {
        let Some(ident) = e.get(0).and_then(Json::as_str) else {
            continue;
        };
        let Some((name, version)) = split_ident(ident) else {
            continue;
        };
        if let Some(folder) = version.strip_prefix("workspace:") {
            ws_key.insert(folder, key);
            continue;
        }
        node_of.insert(key, s.package(name, Some(version)));
    }
    let resolve = |from: &str, name: &str| -> Option<usize> {
        let segs = bun_segments(from);
        (0..=segs.len()).rev().find_map(|k| {
            let cand = if k == 0 {
                name.to_string()
            } else {
                format!("{}/{name}", segs[..k].join("/"))
            };
            node_of.get(cand.as_str()).copied()
        })
    };
    for (key, e) in pk {
        let Some(&from) = node_of.get(key.as_str()) else {
            continue;
        };
        // Registry packages keep their metadata third; git and tarball entries elsewhere, so take the first object.
        let Some(meta) = e.as_array().and_then(|a| a.iter().find(|x| x.is_object())) else {
            continue;
        };
        for table in ["dependencies", "optionalDependencies", "peerDependencies"] {
            for name in meta
                .get(table)
                .and_then(Json::as_object)
                .into_iter()
                .flatten()
                .map(|x| x.0)
            {
                if let Some(to) = resolve(key, name) {
                    s.edge(from, to);
                }
            }
        }
    }
    let workspaces = v
        .get("workspaces")
        .and_then(Json::as_object)
        .unwrap_or(&empty);
    for (ws, e) in workspaces {
        let m = manifest(&join(dir, ws), "package.json");
        let decl = declared_in(declared, &m);
        s.covers.push(m);
        let name = e
            .get("name")
            .and_then(Json::as_str)
            .unwrap_or(if ws.is_empty() { "." } else { ws });
        let p = s.project(name, &label(&join(dir, ws)));
        // The root's packages are hoisted to the top; a workspace's own copies nest under its package key.
        let base = if ws.is_empty() {
            ""
        } else {
            ws_key.get(ws.as_str()).copied().unwrap_or(name)
        };
        for (table, scope) in [
            ("dependencies", "prod"),
            ("devDependencies", "dev"),
            ("optionalDependencies", "optional"),
            ("peerDependencies", "prod"),
        ] {
            for dep in e
                .get(table)
                .and_then(Json::as_object)
                .into_iter()
                .flatten()
                .map(|x| x.0)
            {
                let Some(to) = resolve(base, dep) else {
                    continue;
                };
                let sc = if scope == "prod" {
                    scope_in(&decl, dep)
                } else {
                    scope
                };
                s.depends(p, to, sc);
            }
        }
    }
    s
}

// ---------- Cargo ----------

fn cargo(path: &str, text: &str, files: &[(String, String)], declared: &[Dependency]) -> Source {
    let dir = dir_of(path);
    let Ok(v) = text.parse::<toml::Table>() else {
        return unreadable(path, "cargo", "Not valid TOML");
    };
    let mut s = Source::new(path, "cargo", "lockfile", "complete");
    let pkgs = v
        .get("package")
        .and_then(|p| p.as_array())
        .cloned()
        .unwrap_or_default();
    // Workspace members: the Cargo.toml files under this folder, by package name.
    let mut member_manifest: HashMap<String, String> = HashMap::new();
    for (p, t) in files {
        if file_name(p) != "Cargo.toml"
            || !(dir.is_empty() || p.starts_with(&format!("{dir}/")))
            || installed(p)
        {
            continue;
        }
        if let Ok(m) = t.parse::<toml::Table>() {
            if let Some(name) = m
                .get("package")
                .and_then(|x| x.get("name"))
                .and_then(|x| x.as_str())
            {
                member_manifest
                    .entry(name.to_string())
                    .or_insert_with(|| p.clone());
            }
            if m.contains_key("workspace") {
                s.covers.push(p.clone());
            }
        }
    }
    let mut idx: Vec<usize> = Vec::new();
    let mut by_name: HashMap<String, Vec<usize>> = HashMap::new();
    for p in &pkgs {
        let name = p.get("name").and_then(|x| x.as_str()).unwrap_or("");
        let version = p.get("version").and_then(|x| x.as_str());
        let n = if p.get("source").is_none() {
            if let Some(m) = member_manifest.get(name) {
                s.covers.push(m.clone());
            }
            s.project(name, name)
        } else {
            s.package(name, version)
        };
        idx.push(n);
        by_name.entry(name.to_string()).or_default().push(n);
    }
    for (i, p) in pkgs.iter().enumerate() {
        let from = idx[i];
        let member = s.nodes[from].root;
        let decl = member
            .then(|| member_manifest.get(&s.nodes[from].name))
            .flatten()
            .map(|m| declared_in(declared, m))
            .unwrap_or_default();
        let deps = p
            .get("dependencies")
            .and_then(|x| x.as_array())
            .cloned()
            .unwrap_or_default();
        for d in deps {
            let Some(d) = d.as_str() else { continue };
            let mut parts = d.split_whitespace();
            let name = parts.next().unwrap_or("");
            let version = parts.next();
            let Some(cands) = by_name.get(name) else {
                continue;
            };
            let to = cands
                .iter()
                .copied()
                .find(|c| version.is_none() || s.nodes[*c].version.as_deref() == version)
                .unwrap_or(cands[0]);
            if s.nodes[to].root {
                continue;
            }
            if member {
                s.depends(from, to, scope_in(&decl, name));
            } else {
                s.edge(from, to);
            }
        }
    }
    s
}

// ---------- Go ----------

fn gomod(path: &str, text: &str, declared: &[Dependency]) -> Source {
    let module = text
        .lines()
        .find_map(|l| l.trim().strip_prefix("module "))
        .map(|m| m.trim().trim_matches('"').to_string())
        .unwrap_or_else(|| label(dir_of(path)));
    let mut s = Source::new(path, "go", "manifest", "complete");
    s.covers.push(path.into());
    let p = s.project(&module, &module);
    let mut indirect = 0;
    for d in declared_in(declared, path) {
        let n = s.package(&d.name, d.version.as_deref());
        if d.scope == "indirect" {
            s.pathless.push(n);
            indirect += 1;
        } else {
            s.depends(p, n, "prod");
        }
    }
    if indirect > 0 {
        s.completeness = "partial";
        s.note = Some(format!(
            "go.mod lists {indirect} indirect modules but not which module brings each one in"
        ));
    }
    s
}

// ---------- Python ----------

fn py_norm(name: &str) -> String {
    name.to_ascii_lowercase().replace(['_', '.'], "-")
}

fn poetry(path: &str, text: &str, declared: &[Dependency]) -> Source {
    let dir = dir_of(path);
    let Ok(v) = text.parse::<toml::Table>() else {
        return unreadable(path, "pypi", "Not valid TOML");
    };
    let mut s = Source::new(path, "pypi", "lockfile", "complete");
    let m = manifest(dir, "pyproject.toml");
    let decl = declared_in(declared, &m);
    s.covers.push(m);
    let p = s.project(".", &label(dir));
    let pkgs = v
        .get("package")
        .and_then(|x| x.as_array())
        .cloned()
        .unwrap_or_default();
    let mut by_name: HashMap<String, usize> = HashMap::new();
    for e in &pkgs {
        let name = e.get("name").and_then(|x| x.as_str()).unwrap_or("");
        let n = s.package(name, e.get("version").and_then(|x| x.as_str()));
        by_name.insert(py_norm(name), n);
    }
    for e in &pkgs {
        let name = e.get("name").and_then(|x| x.as_str()).unwrap_or("");
        let Some(&from) = by_name.get(&py_norm(name)) else {
            continue;
        };
        if let Some(deps) = e.get("dependencies").and_then(|x| x.as_table()) {
            for dep in deps.keys() {
                if let Some(&to) = by_name.get(&py_norm(dep)) {
                    s.edge(from, to);
                }
            }
        }
    }
    for d in &decl {
        if let Some(&n) = by_name.get(&py_norm(&d.name)) {
            s.depends(p, n, graph_scope(&d.scope));
        }
    }
    s
}

fn uv(path: &str, text: &str) -> Source {
    let dir = dir_of(path);
    let Ok(v) = text.parse::<toml::Table>() else {
        return unreadable(path, "pypi", "Not valid TOML");
    };
    let mut s = Source::new(path, "pypi", "lockfile", "complete");
    let pkgs = v
        .get("package")
        .and_then(|x| x.as_array())
        .cloned()
        .unwrap_or_default();
    let mut by_name: HashMap<String, Vec<usize>> = HashMap::new();
    let mut idx = Vec::new();
    for e in &pkgs {
        let name = e.get("name").and_then(|x| x.as_str()).unwrap_or("");
        let src = e.get("source");
        let local = src
            .and_then(|x| x.get("editable").or_else(|| x.get("virtual")))
            .and_then(|x| x.as_str());
        let n = match local {
            Some(rel) => {
                s.covers.push(manifest(&join(dir, rel), "pyproject.toml"));
                s.project(name, name)
            }
            None => s.package(name, e.get("version").and_then(|x| x.as_str())),
        };
        idx.push(n);
        by_name.entry(py_norm(name)).or_default().push(n);
    }
    let find = |s: &Source, dep: &toml::Value| -> Option<usize> {
        let name = dep.get("name")?.as_str()?;
        let version = dep.get("version").and_then(|x| x.as_str());
        let c = by_name.get(&py_norm(name))?;
        c.iter()
            .copied()
            .find(|i| version.is_none() || s.nodes[*i].version.as_deref() == version)
            .or(c.first().copied())
    };
    for (i, e) in pkgs.iter().enumerate() {
        let from = idx[i];
        let member = s.nodes[from].root;
        let mut tables: Vec<(&'static str, Vec<toml::Value>)> = Vec::new();
        if let Some(d) = e.get("dependencies").and_then(|x| x.as_array()) {
            tables.push(("prod", d.clone()));
        }
        for (key, scope) in [
            ("optional-dependencies", "optional"),
            ("dev-dependencies", "dev"),
        ] {
            if let Some(groups) = e.get(key).and_then(|x| x.as_table()) {
                for g in groups.values() {
                    if let Some(a) = g.as_array() {
                        tables.push((scope, a.clone()));
                    }
                }
            }
        }
        for (scope, deps) in tables {
            for d in &deps {
                let Some(to) = find(&s, d) else { continue };
                if s.nodes[to].root {
                    continue;
                }
                if member {
                    s.depends(from, to, scope);
                } else {
                    s.edge(from, to);
                }
            }
        }
    }
    s
}

/// The distribution name a PEP 508 requirement starts with (`y[extra]>=1; python_version<'3.11'` → `y`).
fn req_name(req: &str) -> &str {
    let req = req.trim();
    let end = req
        .find(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-')))
        .unwrap_or(req.len());
    &req[..end]
}

/// PDM's own dev-dependency table in pyproject.toml (`[tool.pdm.dev-dependencies]`), which the manifest reader
/// doesn't list.
fn pdm_dev_deps(pyproject: &str) -> Vec<String> {
    let Ok(v) = pyproject.parse::<toml::Table>() else {
        return Vec::new();
    };
    let groups = v
        .get("tool")
        .and_then(|x| x.get("pdm"))
        .and_then(|x| x.get("dev-dependencies"))
        .and_then(|x| x.as_table());
    groups
        .into_iter()
        .flat_map(|g| g.values())
        .filter_map(|a| a.as_array())
        .flatten()
        .filter_map(|r| r.as_str())
        .map(req_name)
        .filter(|n| !n.is_empty())
        .map(str::to_string)
        .collect()
}

/// `pdm.lock`: `[[package]]` entries whose `dependencies` are PEP 508 requirement strings. An entry for a package
/// with extras (`requests[socks]`) shares the package's node. Direct dependencies come from pyproject.toml.
fn pdm(path: &str, text: &str, files: &[(String, String)], declared: &[Dependency]) -> Source {
    let dir = dir_of(path);
    let Ok(v) = text.parse::<toml::Table>() else {
        return unreadable(path, "pypi", "Not valid TOML");
    };
    let mut s = Source::new(path, "pypi", "lockfile", "complete");
    let m = manifest(dir, "pyproject.toml");
    let decl = declared_in(declared, &m);
    let pyproject = files.iter().find(|(p, _)| *p == m).map(|(_, t)| t.as_str());
    s.covers.push(m);
    let p = s.project(".", &label(dir));
    let pkgs = v
        .get("package")
        .and_then(|x| x.as_array())
        .cloned()
        .unwrap_or_default();
    let mut by_name: HashMap<String, Vec<usize>> = HashMap::new();
    let mut idx = Vec::new();
    for e in &pkgs {
        let name = e.get("name").and_then(|x| x.as_str()).unwrap_or("");
        let n = s.package(name, e.get("version").and_then(|x| x.as_str()));
        let c = by_name.entry(py_norm(name)).or_default();
        if !c.contains(&n) {
            c.push(n);
        }
        idx.push(n);
    }
    for (i, e) in pkgs.iter().enumerate() {
        let deps = e.get("dependencies").and_then(|x| x.as_array());
        for d in deps.into_iter().flatten().filter_map(|d| d.as_str()) {
            for &to in by_name.get(&py_norm(req_name(d))).into_iter().flatten() {
                s.edge(idx[i], to);
            }
        }
    }
    let mut direct: Vec<(String, &'static str)> = decl
        .iter()
        .map(|d| (d.name.clone(), graph_scope(&d.scope)))
        .collect();
    if let Some(t) = pyproject {
        direct.extend(pdm_dev_deps(t).into_iter().map(|n| (n, "dev")));
    }
    for (name, scope) in &direct {
        for &n in by_name.get(&py_norm(name)).into_iter().flatten() {
            s.depends(p, n, scope);
        }
    }
    if pyproject.is_none() && decl.is_empty() && !pkgs.is_empty() {
        s.completeness = "partial";
        s.note = Some(
            "No pyproject.toml next to it, so which packages the project uses directly is unknown"
                .into(),
        );
        mark_unreached_pathless(&mut s);
    }
    s
}

fn pipfile_lock(path: &str, text: &str, declared: &[Dependency]) -> Source {
    let dir = dir_of(path);
    let Ok(v) = serde_json::from_str::<Json>(text) else {
        return unreadable(path, "pypi", "Not valid JSON");
    };
    let mut s = Source::new(path, "pypi", "lockfile", "partial");
    s.note = Some("Pipfile.lock lists every package but not which package brings in which".into());
    let m = manifest(dir, "Pipfile");
    let decl = declared_in(declared, &m);
    s.covers.push(m);
    let p = s.project(".", &label(dir));
    for table in ["default", "develop"] {
        let Some(t) = v.get(table).and_then(Json::as_object) else {
            continue;
        };
        for (name, e) in t {
            let version = e
                .get("version")
                .and_then(Json::as_str)
                .map(|x| x.trim_start_matches("=="));
            let n = s.package(name, version);
            if decl.iter().any(|d| py_norm(&d.name) == py_norm(name)) {
                s.depends(p, n, scope_in(&decl, name));
            } else {
                s.pathless.push(n);
            }
        }
    }
    s
}

static PIN: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?==([^\s;\\]+)").unwrap());
static VIA_ROOT: Lazy<Regex> = Lazy::new(|| Regex::new(r"\(([^):]+)(?::([^)]+))?\)$").unwrap());

/// `pip-compile` / `uv pip compile` output: pinned packages, each followed by `# via` lines naming its parents.
fn pip_compile(path: &str, text: &str) -> Option<Source> {
    if !text.contains("# via") {
        return None;
    }
    let dir = dir_of(path);
    let mut s = Source::new(path, "pypi", "lockfile", "complete");
    let p = s.project(file_name(path), path);
    let mut entries: Vec<(usize, Vec<String>)> = Vec::new();
    let mut by_name: HashMap<String, Vec<usize>> = HashMap::new();
    let mut in_via = false;
    for line in text.lines() {
        if let Some(c) = PIN.captures(line) {
            let n = s.package(&c[1], Some(&c[2]));
            by_name.entry(py_norm(&c[1])).or_default().push(n);
            entries.push((n, Vec::new()));
            in_via = false;
            continue;
        }
        let t = line.trim();
        let Some(comment) = t.strip_prefix('#') else {
            in_via = false;
            continue;
        };
        let comment = comment.trim();
        let Some(cur) = entries.last_mut() else {
            continue;
        };
        if let Some(rest) = comment.strip_prefix("via") {
            let rest = rest.trim();
            in_via = true;
            if !rest.is_empty() {
                cur.1.push(rest.to_string());
            }
        } else if in_via && line.starts_with("    #   ") && !comment.is_empty() {
            cur.1.push(comment.to_string());
        } else {
            in_via = false;
        }
    }
    let mut covers = false;
    for (n, vias) in entries {
        for via in vias {
            if via.starts_with("-r ") || via.starts_with("-c ") {
                s.depends(p, n, "prod");
            } else if let Some(c) = VIA_ROOT.captures(&via) {
                covers |= c[1].ends_with("pyproject.toml");
                let scope = match c.get(2).map(|g| g.as_str()) {
                    None => "prod",
                    Some(g)
                        if [
                            "dev", "test", "tests", "docs", "lint", "typing", "pep8test", "nox",
                            "sdist", "docstest",
                        ]
                        .contains(&g) =>
                    {
                        "dev"
                    }
                    Some(_) => "optional",
                };
                s.depends(p, n, scope);
            } else if let Some(parents) =
                by_name.get(&py_norm(via.split_whitespace().next().unwrap_or("")))
            {
                for &par in parents.clone().iter() {
                    s.edge(par, n);
                }
            }
        }
    }
    if covers {
        s.covers.push(manifest(dir, "pyproject.toml"));
    }
    Some(s)
}

// ---------- PHP ----------

fn composer_platform(name: &str) -> bool {
    name == "php"
        || name.starts_with("ext-")
        || name.starts_with("lib-")
        || name.ends_with("-api")
        || !name.contains('/')
}

fn composer(path: &str, text: &str, declared: &[Dependency]) -> Source {
    let dir = dir_of(path);
    let Ok(v) = serde_json::from_str::<Json>(text) else {
        return unreadable(path, "composer", "Not valid JSON");
    };
    let mut s = Source::new(path, "composer", "lockfile", "complete");
    let m = manifest(dir, "composer.json");
    let decl = declared_in(declared, &m);
    s.covers.push(m);
    let p = s.project(".", &label(dir));
    let mut by_name: HashMap<String, usize> = HashMap::new();
    let mut all = Vec::new();
    for table in ["packages", "packages-dev"] {
        for e in v
            .get(table)
            .and_then(Json::as_array)
            .cloned()
            .unwrap_or_default()
        {
            let name = e
                .get("name")
                .and_then(Json::as_str)
                .unwrap_or("")
                .to_string();
            let n = s.package(&name, e.get("version").and_then(Json::as_str));
            by_name.insert(name.to_ascii_lowercase(), n);
            all.push((n, e));
        }
    }
    for (from, e) in &all {
        if let Some(req) = e.get("require").and_then(Json::as_object) {
            for dep in req.keys().filter(|d| !composer_platform(d)) {
                if let Some(&to) = by_name.get(&dep.to_ascii_lowercase()) {
                    s.edge(*from, to);
                }
            }
        }
    }
    for d in &decl {
        if let Some(&n) = by_name.get(&d.name.to_ascii_lowercase()) {
            s.depends(p, n, graph_scope(&d.scope));
        }
    }
    s
}

// ---------- Ruby ----------

fn gemfile_lock(path: &str, text: &str, declared: &[Dependency]) -> Source {
    let dir = dir_of(path);
    let mut s = Source::new(path, "rubygems", "lockfile", "complete");
    let m = manifest(dir, "Gemfile");
    let decl = declared_in(declared, &m);
    s.covers.push(m);
    let p = s.project(".", &label(dir));
    let mut by_name: HashMap<String, Vec<usize>> = HashMap::new();
    let mut pending: Vec<(usize, String)> = Vec::new();
    let mut direct: Vec<String> = Vec::new();
    let (mut section, mut cur) = (String::new(), None);
    let name_of = |t: &str| {
        t.split(" (")
            .next()
            .unwrap_or(t)
            .trim_end_matches('!')
            .trim()
            .to_string()
    };
    for line in text.lines() {
        if !line.starts_with(' ') {
            section = line.trim().to_string();
            continue;
        }
        let indent = line.len() - line.trim_start().len();
        let t = line.trim();
        if section == "DEPENDENCIES" && indent == 2 {
            direct.push(name_of(t));
        } else if matches!(section.as_str(), "GEM" | "GIT" | "PATH") {
            if indent == 4 {
                let name = name_of(t);
                let version = t.split_once(" (").map(|x| x.1.trim_end_matches(')'));
                let n = s.package(&name, version);
                by_name.entry(name).or_default().push(n);
                cur = Some(n);
            } else if indent == 6 {
                if let Some(c) = cur {
                    pending.push((c, name_of(t)));
                }
            }
        }
    }
    for (from, dep) in pending {
        for &to in by_name.get(&dep).map(Vec::as_slice).unwrap_or(&[]) {
            s.edge(from, to);
        }
    }
    for d in direct {
        for &n in by_name.get(&d).map(Vec::as_slice).unwrap_or(&[]) {
            s.depends(p, n, scope_in(&decl, &d));
        }
    }
    s
}

// ---------- CocoaPods ----------

/// `Firebase/Core (10.18.0)` → (`Firebase`, `10.18.0`); `FirebaseCore (= 10.18.0)` → (`FirebaseCore`, `= 10.18.0`).
/// A subspec (`Firebase/Core`) is part of its pod: one podspec, one version, so one package
/// (`pkg:cocoapods/Firebase@10.18.0`). Edges between a pod's own subspecs fall away.
fn pod_entry(t: &str) -> (&str, Option<&str>) {
    let t = t.trim().trim_matches('"');
    let (name, version) = match t.split_once(" (") {
        Some((n, v)) => (n, Some(v.trim_end_matches(')').trim())),
        None => (t, None),
    };
    let name = name.trim();
    (name.split('/').next().unwrap_or(name), version)
}

/// `Podfile.lock`: `PODS` lists every pod as `Name (version)`, or as a one-key map from that to the pods it
/// depends on; `DEPENDENCIES` lists the Podfile's own.
fn podfile_lock(path: &str, text: &str, declared: &[Dependency]) -> Source {
    let dir = dir_of(path);
    let Ok(v) = serde_yaml::from_str::<serde_yaml::Value>(text) else {
        return unreadable(path, "cocoapods", "Not valid YAML");
    };
    let mut s = Source::new(path, "cocoapods", "lockfile", "complete");
    let m = manifest(dir, "Podfile");
    let decl = declared_in(declared, &m);
    s.covers.push(m);
    let p = s.project(".", &label(dir));
    let seq = |key: &str| v[key].as_sequence().map(Vec::as_slice).unwrap_or(&[]);
    let mut node_of: HashMap<&str, usize> = HashMap::new();
    let mut pending: Vec<(usize, &str)> = Vec::new();
    for item in seq("PODS") {
        let (head, deps) = match item {
            serde_yaml::Value::String(t) => (t.as_str(), &[][..]),
            serde_yaml::Value::Mapping(m) => {
                let Some((k, d)) = m.iter().next() else {
                    continue;
                };
                let Some(k) = k.as_str() else { continue };
                (k, d.as_sequence().map(Vec::as_slice).unwrap_or(&[]))
            }
            _ => continue,
        };
        let (name, version) = pod_entry(head);
        let n = s.package(name, version);
        node_of.entry(name).or_insert(n);
        for d in deps.iter().filter_map(|d| d.as_str()) {
            pending.push((n, pod_entry(d).0));
        }
    }
    for (from, dep) in pending {
        if let Some(&to) = node_of.get(dep) {
            s.edge(from, to);
        }
    }
    for d in seq("DEPENDENCIES").iter().filter_map(|d| d.as_str()) {
        let full = d.trim().trim_matches('"').split(" (").next().unwrap_or(d);
        if let Some(&to) = node_of.get(pod_entry(d).0) {
            s.depends(p, to, scope_in(&decl, full));
        }
    }
    s
}

// ---------- .NET ----------

fn nuget(path: &str, text: &str, files: &[(String, String)], declared: &[Dependency]) -> Source {
    let dir = dir_of(path);
    let Ok(v) = serde_json::from_str::<Json>(text) else {
        return unreadable(path, "nuget", "Not valid JSON");
    };
    let mut s = Source::new(path, "nuget", "lockfile", "complete");
    let projects: Vec<&String> = files
        .iter()
        .map(|(p, _)| p)
        .filter(|p| {
            dir_of(p) == dir
                && [".csproj", ".fsproj", ".vbproj"]
                    .iter()
                    .any(|e| p.ends_with(e))
        })
        .collect();
    let decl: Vec<&Dependency> = projects
        .iter()
        .flat_map(|m| declared_in(declared, m))
        .collect();
    s.covers.extend(projects.iter().map(|p| p.to_string()));
    let p = s.project(".", &label(dir));
    let Some(frameworks) = v.get("dependencies").and_then(Json::as_object) else {
        return s;
    };
    for pkgs in frameworks.values().filter_map(Json::as_object) {
        let mut node_of: HashMap<String, usize> = HashMap::new();
        for (name, e) in pkgs {
            if e.get("type").and_then(Json::as_str) == Some("Project") {
                continue;
            }
            let n = s.package(name, e.get("resolved").and_then(Json::as_str));
            node_of.insert(name.to_ascii_lowercase(), n);
        }
        for (name, e) in pkgs {
            let Some(&from) = node_of.get(&name.to_ascii_lowercase()) else {
                continue;
            };
            if e.get("type").and_then(Json::as_str) == Some("Direct") {
                s.depends(p, from, scope_in(&decl, name));
            }
            if let Some(deps) = e.get("dependencies").and_then(Json::as_object) {
                for dep in deps.keys() {
                    if let Some(&to) = node_of.get(&dep.to_ascii_lowercase()) {
                        s.edge(from, to);
                    }
                }
            }
        }
    }
    s
}

// ---------- Elixir (Mix) ----------

/// A token of the Elixir subset mix.lock and a mix.exs `deps` list use.
#[derive(Debug, Clone, PartialEq)]
enum Tok {
    /// `{`, `[`, `(`, or `%` for `%{`.
    Open(char),
    Close(char),
    Comma,
    /// `=>`
    Arrow,
    /// `:name` or `:"name"`
    Atom(String),
    /// A keyword key: `name:` or `"name":`
    Key(String),
    Str(String),
    /// Anything else word-like: `true`, `nil`, numbers, `Mix.env`.
    Word(String),
}

fn ex_word_char(c: char) -> bool {
    c.is_alphanumeric() || matches!(c, '_' | '.' | '!' | '?' | '@')
}

/// Reads a double-quoted string starting after its opening quote; returns the text and the index after the
/// closing quote.
fn ex_string(c: &[char], mut i: usize) -> (String, usize) {
    let mut s = String::new();
    while i < c.len() && c[i] != '"' {
        if c[i] == '\\' && i + 1 < c.len() {
            i += 1;
        }
        s.push(c[i]);
        i += 1;
    }
    (s, i + 1)
}

fn ex_tokens(text: &str) -> Vec<Tok> {
    let c: Vec<char> = text.chars().collect();
    let next_is_key_colon =
        |j: usize| c.get(j) == Some(&':') && c.get(j + 1).is_none_or(|x| x.is_whitespace());
    let mut out = Vec::new();
    let mut i = 0;
    while i < c.len() {
        let ch = c[i];
        match ch {
            '#' => {
                while i < c.len() && c[i] != '\n' {
                    i += 1;
                }
                continue;
            }
            '"' if c.get(i + 1) == Some(&'"') && c.get(i + 2) == Some(&'"') => {
                // A heredoc: skip to its closing quotes.
                i += 3;
                while i < c.len()
                    && !(c[i] == '"' && c.get(i + 1) == Some(&'"') && c.get(i + 2) == Some(&'"'))
                {
                    i += 1;
                }
                i += 3;
                continue;
            }
            '"' => {
                let (s, j) = ex_string(&c, i + 1);
                if next_is_key_colon(j) {
                    out.push(Tok::Key(s));
                    i = j + 1;
                } else {
                    out.push(Tok::Str(s));
                    i = j;
                }
                continue;
            }
            '%' if c.get(i + 1) == Some(&'{') => {
                out.push(Tok::Open('%'));
                i += 2;
                continue;
            }
            '{' | '[' | '(' => out.push(Tok::Open(ch)),
            '}' | ']' | ')' => out.push(Tok::Close(ch)),
            ',' => out.push(Tok::Comma),
            '=' if c.get(i + 1) == Some(&'>') => {
                out.push(Tok::Arrow);
                i += 2;
                continue;
            }
            ':' if c.get(i + 1) == Some(&'"') => {
                let (s, j) = ex_string(&c, i + 2);
                out.push(Tok::Atom(s));
                i = j;
                continue;
            }
            ':' if c
                .get(i + 1)
                .is_some_and(|x| x.is_alphanumeric() || *x == '_') =>
            {
                let start = i + 1;
                i = start;
                while i < c.len() && ex_word_char(c[i]) {
                    i += 1;
                }
                out.push(Tok::Atom(c[start..i].iter().collect()));
                continue;
            }
            x if x.is_alphanumeric() || x == '_' => {
                let start = i;
                while i < c.len() && ex_word_char(c[i]) {
                    i += 1;
                }
                let w: String = c[start..i].iter().collect();
                if next_is_key_colon(i) {
                    out.push(Tok::Key(w));
                    i += 1;
                } else {
                    out.push(Tok::Word(w));
                }
                continue;
            }
            _ => {}
        }
        i += 1;
    }
    out
}

/// An Elixir value. Keyword pairs (`hex: :jason`) become two-element tuples, as in Elixir itself.
#[derive(Debug, Clone)]
enum Term {
    Atom(String),
    Str(String),
    Word(String),
    Tuple(Vec<Term>),
    List(Vec<Term>),
    Map(Vec<(Term, Term)>),
    /// A parenthesized call or group, not looked into.
    Other,
}

impl Term {
    fn name(&self) -> Option<&str> {
        match self {
            Term::Atom(s) | Term::Str(s) => Some(s),
            _ => None,
        }
    }

    /// The value of keyword `key` in a tuple or list.
    fn opt(&self, key: &str) -> Option<&Term> {
        let (Term::Tuple(items) | Term::List(items)) = self else {
            return None;
        };
        items.iter().find_map(|e| match e {
            Term::Tuple(kv) if kv.len() == 2 && kv[0].name() == Some(key) => Some(&kv[1]),
            _ => None,
        })
    }

    fn mentions(&self, atom: &str) -> bool {
        match self {
            Term::Atom(a) => a == atom,
            Term::List(l) => l.iter().any(|x| x.mentions(atom)),
            _ => false,
        }
    }
}

/// A recursive-descent reader over [`Tok`]s; `None` on anything unexpected. Nesting is capped so a hostile file
/// can't exhaust the stack.
struct ExParser<'a> {
    t: &'a [Tok],
    i: usize,
}

impl ExParser<'_> {
    const MAX_DEPTH: usize = 64;

    fn term(&mut self, depth: usize) -> Option<Term> {
        if depth > Self::MAX_DEPTH {
            return None;
        }
        let tok = self.t.get(self.i)?.clone();
        self.i += 1;
        Some(match tok {
            Tok::Atom(a) => Term::Atom(a),
            Tok::Str(s) => Term::Str(s),
            Tok::Word(w) => {
                if self.t.get(self.i) == Some(&Tok::Open('(')) {
                    self.i += 1;
                    self.seq(')', depth)?;
                    Term::Other
                } else {
                    Term::Word(w)
                }
            }
            Tok::Open('{') => Term::Tuple(self.seq('}', depth)?),
            Tok::Open('[') => Term::List(self.seq(']', depth)?),
            Tok::Open('(') => {
                self.seq(')', depth)?;
                Term::Other
            }
            Tok::Open('%') => Term::Map(self.map(depth)?),
            _ => return None,
        })
    }

    fn seq(&mut self, close: char, depth: usize) -> Option<Vec<Term>> {
        let mut out = Vec::new();
        loop {
            match self.t.get(self.i)? {
                Tok::Close(c) if *c == close => {
                    self.i += 1;
                    return Some(out);
                }
                Tok::Comma => self.i += 1,
                Tok::Key(k) => {
                    let k = Term::Atom(k.clone());
                    self.i += 1;
                    out.push(Term::Tuple(vec![k, self.term(depth + 1)?]));
                }
                _ => out.push(self.term(depth + 1)?),
            }
        }
    }

    fn map(&mut self, depth: usize) -> Option<Vec<(Term, Term)>> {
        let mut out = Vec::new();
        loop {
            match self.t.get(self.i)? {
                Tok::Close('}') => {
                    self.i += 1;
                    return Some(out);
                }
                Tok::Comma => self.i += 1,
                Tok::Key(k) => {
                    let k = Term::Atom(k.clone());
                    self.i += 1;
                    out.push((k, self.term(depth + 1)?));
                }
                _ => {
                    let k = self.term(depth + 1)?;
                    if self.t.get(self.i) != Some(&Tok::Arrow) {
                        return None;
                    }
                    self.i += 1;
                    out.push((k, self.term(depth + 1)?));
                }
            }
        }
    }
}

/// Where a function's definition starts (`defp deps`, not `defp deps_path`).
fn ex_def(text: &str, name: &str) -> Option<usize> {
    ["defp ", "def "]
        .iter()
        .flat_map(|kw| {
            let needle = format!("{kw}{name}");
            text.match_indices(&needle)
                .filter(|(i, _)| {
                    !text[i + needle.len()..].starts_with(|c: char| c.is_alphanumeric() || c == '_')
                })
                .map(|(i, _)| i)
                .collect::<Vec<_>>()
        })
        .min()
}

/// The dependencies a mix.exs `deps` function lists (`{:name, ...}` tuples) with their scope: `only:` without
/// `:prod` is dev, `optional: true` optional, `runtime: false` build, anything else prod.
fn mix_deps(text: &str) -> Vec<(String, &'static str)> {
    let Some(at) = ex_def(text, "deps") else {
        return Vec::new();
    };
    let toks = ex_tokens(&text[at..]);
    let Some(start) = toks.iter().position(|t| *t == Tok::Open('[')) else {
        return Vec::new();
    };
    let Some(Term::List(items)) = (ExParser { t: &toks, i: start }).term(0) else {
        return Vec::new();
    };
    items
        .iter()
        .filter_map(|it| {
            let Term::Tuple(x) = it else { return None };
            let Some(Term::Atom(name)) = x.first() else {
                return None;
            };
            let word = |k: &str, w: &str| matches!(it.opt(k), Some(Term::Word(v)) if v == w);
            let scope = match it.opt("only") {
                Some(o) if !o.mentions("prod") => "dev",
                _ if word("optional", "true") => "optional",
                _ if word("runtime", "false") => "build",
                _ => "prod",
            };
            Some((name.clone(), scope))
        })
        .collect()
}

/// An umbrella project's `apps_path` (its apps share the umbrella's mix.lock).
fn mix_apps_path(text: &str) -> Option<String> {
    let toks = ex_tokens(text);
    toks.windows(2).find_map(|w| match w {
        [Tok::Key(k), Tok::Str(p)] if k == "apps_path" => Some(p.clone()),
        _ => None,
    })
}

/// `mix.lock`: a map from app name to `{:hex, :package, "version", hash, managers, deps, repo, hash}` or
/// `{:git, url, sha, opts}`. A Hex entry lists its own dependencies; a git entry doesn't. The lock doesn't say which
/// packages the project uses directly, so those come from mix.exs in the same folder (and, for an umbrella, its
/// apps' mix.exs files).
fn mix_lock(path: &str, text: &str, files: &[(String, String)]) -> Source {
    let dir = dir_of(path);
    let toks = ex_tokens(text);
    let Some(Term::Map(entries)) = (ExParser { t: &toks, i: 0 }).term(0) else {
        return unreadable(path, "hex", "Not a mix.lock map the scanner can read");
    };
    let mut s = Source::new(path, "hex", "lockfile", "complete");
    // Lock keys are app names; a Hex entry also names its Hex package, which can differ.
    let mut node_of: HashMap<&str, usize> = HashMap::new();
    let mut deps_of: Vec<(usize, &[Term])> = Vec::new();
    let mut git = 0;
    for (k, e) in &entries {
        let (Some(app), Term::Tuple(t)) = (k.name(), e) else {
            continue;
        };
        let version = match t.get(2) {
            Some(Term::Str(v)) => Some(v.as_str()),
            _ => None,
        };
        let n = match t.first().and_then(Term::name) {
            Some("hex") => {
                let n = s.package(t.get(1).and_then(Term::name).unwrap_or(app), version);
                if let Some(Term::List(d)) = t.get(5) {
                    deps_of.push((n, d));
                }
                n
            }
            Some("git") => {
                git += 1;
                s.package(app, version)
            }
            _ => continue,
        };
        node_of.insert(app, n);
    }
    for (from, deps) in deps_of {
        for d in deps {
            let Term::Tuple(x) = d else { continue };
            if let Some(&to) = x.first().and_then(Term::name).and_then(|n| node_of.get(n)) {
                s.edge(from, to);
            }
        }
    }
    let mx = manifest(dir, "mix.exs");
    let mut projects: Vec<(&str, &str)> = Vec::new();
    if let Some((root, text)) = files.iter().find(|(p, _)| *p == mx) {
        projects.push((root, text));
        if let Some(apps) = mix_apps_path(text) {
            let apps_dir = join(dir, &apps);
            projects.extend(
                files
                    .iter()
                    .filter(|(p, _)| file_name(p) == "mix.exs" && dir_of(dir_of(p)) == apps_dir)
                    .map(|(p, t)| (p.as_str(), t.as_str())),
            );
        }
    }
    let mut notes = Vec::new();
    if projects.is_empty() {
        s.project(".", &label(dir));
        notes.push(
            "No mix.exs next to it, so which packages the project uses directly is unknown"
                .to_string(),
        );
    }
    for (m, text) in projects {
        s.covers.push(m.to_string());
        let pdir = label(dir_of(m));
        let p = s.project(&pdir, &pdir);
        for (name, scope) in mix_deps(text) {
            if let Some(&to) = node_of.get(name.as_str()) {
                s.depends(p, to, scope);
            }
        }
    }
    if git > 0 {
        notes.push(format!(
            "mix.lock doesn't record what git dependencies depend on ({git} in this lockfile)"
        ));
    }
    if !notes.is_empty() {
        s.completeness = "partial";
        s.note = Some(notes.join("; "));
        mark_unreached_pathless(&mut s);
    }
    s
}
