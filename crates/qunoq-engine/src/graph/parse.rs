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
            | "bun.lockb"
            | "Cargo.lock"
            | "go.mod"
            | "poetry.lock"
            | "uv.lock"
            | "Pipfile.lock"
            | "composer.lock"
            | "Gemfile.lock"
            | "packages.lock.json"
    ) || (f.ends_with(".txt") && (f.contains("requirements") || f.contains("constraints")))
}

/// Files the graph reads: lockfiles, plus the Cargo.toml and .NET project files that name a lockfile's projects.
pub fn is_graph_input(path: &str) -> bool {
    is_lockfile(path)
        || (!installed(path)
            && (file_name(path) == "Cargo.toml"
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
    const JS: [&str; 5] = [
        "npm-shrinkwrap.json",
        "package-lock.json",
        "pnpm-lock.yaml",
        "yarn.lock",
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
        "bun.lockb" => {
            let mut s = Source::new(path, "npm", "lockfile", "not_read");
            s.note = Some("Binary format; reading it would mean running Bun".into());
            s
        }
        "Cargo.lock" => cargo(path, text, files, declared),
        "go.mod" => gomod(path, text, declared),
        "poetry.lock" => poetry(path, text, declared),
        "uv.lock" => uv(path, text),
        "Pipfile.lock" => pipfile_lock(path, text, declared),
        "composer.lock" => composer(path, text, declared),
        "Gemfile.lock" => gemfile_lock(path, text, declared),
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
        return unreadable(path, "npm", "npm lockfile version 1 isn't read yet");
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
