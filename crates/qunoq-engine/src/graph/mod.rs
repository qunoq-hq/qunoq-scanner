//! The dependency graph: which packages a repository pulls in, read only from committed lockfiles and manifests
//! (nothing is installed, resolved or run), and how each cryptography library got there.
//!
//! Every lockfile or manifest is a *source* with an honest completeness label:
//! - `complete`: the lockfile records every package and the edges between them;
//! - `partial`: every package is known but some edges are not (go.mod's indirect modules);
//! - `direct_only`: a manifest with no lockfile, so only its own dependencies are known;
//! - `not_read`: a lockfile format the scanner can't read yet (with the reason).
//!
//! The output keeps only the *crypto subgraph*: projects, crypto libraries and every package on a path between
//! them. Paths are never enumerated (they grow exponentially); each crypto library gets its path count and up to
//! [`MAX_PATHS`] shortest paths, one per direct dependency that leads to it.
use std::collections::{HashMap, HashSet, VecDeque};

use serde::{Deserialize, Serialize};

use crate::model::Dependency;

mod attribute;
pub mod imports;
mod parse;

pub use attribute::attribute;
pub use parse::{is_graph_input, is_lockfile};

/// Shortest paths kept per crypto library.
pub const MAX_PATHS: usize = 20;
/// Packages read from one lockfile; past this the source is marked and the rest ignored (hostile inputs).
pub const MAX_PACKAGES_PER_SOURCE: usize = 100_000;
/// Packages kept in the crypto subgraph.
pub const MAX_SUBGRAPH: usize = 5_000;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DependencyGraph {
    pub sources: Vec<GraphSource>,
    /// Distinct packages across all sources (projects excluded).
    pub total_packages: usize,
    /// The crypto subgraph: projects, crypto libraries and the packages between them.
    pub packages: Vec<GraphPackage>,
    /// `[from, to]` package ids, within the subgraph.
    pub edges: Vec<[String; 2]>,
    pub crypto_paths: Vec<CryptoPaths>,
    /// Limits reached while reading, in plain words.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub limits_hit: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GraphSource {
    pub path: String,
    pub ecosystem: String,
    /// `lockfile` or `manifest`.
    pub kind: String,
    /// `complete`, `partial`, `direct_only` or `not_read`.
    pub completeness: String,
    /// Packages the source names, projects excluded.
    pub packages: usize,
    /// Ids of the projects (roots) this source describes.
    pub roots: Vec<String>,
    /// What this source does not tell, or why it wasn't read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    /// Manifests whose dependencies this lockfile resolves (they are not separate sources).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub covers: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GraphPackage {
    /// A package URL (`pkg:npm/jsonwebtoken@9.0.2`), or `root:<source>#<project>` for a project.
    pub id: String,
    pub name: String,
    /// The resolved version (lockfiles) or the version requirement (manifests without a lockfile).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    pub ecosystem: String,
    /// A project of this repository (a path starts here).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub root: bool,
    /// A project depends on it directly.
    pub direct: bool,
    /// `prod`, `dev`, `optional`, `build` or `unknown`: how the projects reach it.
    pub scope: String,
    pub sources: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub crypto: Option<GraphCrypto>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GraphCrypto {
    /// The algorithm family the library provides, or `Unknown`.
    pub algorithm: String,
    pub posture: String,
    /// The catalog says the library offers a post-quantum algorithm (in some version; not necessarily this one).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub pqc: bool,
}

/// A file of the repository's own code that imports a crypto library.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CodeUse {
    pub path: String,
    /// 1-based line of the import.
    pub line: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CryptoPaths {
    /// The crypto library's package id.
    pub target: String,
    /// Paths from any project to it (saturates at u64::MAX).
    pub path_count: u64,
    /// Direct dependencies it is reached through (itself, when it is a direct dependency).
    pub direct_parents: usize,
    /// Up to MAX_PATHS shortest paths, one per project and direct dependency, as package ids from a project to the library.
    pub shortest: Vec<Vec<String>>,
    /// False when the source names the package but not what brings it in (go.mod's indirect modules).
    pub path_known: bool,
    /// Files of the repository's own code that import it (up to `attribute::MAX_USES`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub used_in: Vec<CodeUse>,
    /// How many files import it in all.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub used_in_files: usize,
    /// Ids of crypto assets in the code that this library provides.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub assets: Vec<String>,
}

fn is_zero(n: &usize) -> bool {
    *n == 0
}

/// One package as a source describes it, before sources are merged.
#[derive(Debug, Clone)]
pub(crate) struct Node {
    pub name: String,
    pub version: Option<String>,
    pub root: bool,
    /// A label for a project node (its folder, workspace or package name).
    pub label: Option<String>,
    /// The version requirement, for a manifest with no lockfile.
    pub req: Option<String>,
}

/// What one lockfile or manifest says.
#[derive(Debug, Default)]
pub(crate) struct Source {
    pub path: String,
    pub ecosystem: &'static str,
    pub kind: &'static str,
    pub completeness: &'static str,
    pub note: Option<String>,
    pub nodes: Vec<Node>,
    /// Package node to package node.
    pub edges: Vec<(usize, usize)>,
    /// Project node to a direct dependency, with its scope (`prod`, `dev`, `optional`, `build`).
    pub direct: Vec<(usize, usize, &'static str)>,
    /// Manifests this lockfile resolves.
    pub covers: Vec<String>,
    /// Packages listed with no known path to them (go.mod indirect modules).
    pub pathless: Vec<usize>,
    index: HashMap<(String, Option<String>, bool), usize>,
}

impl Source {
    pub fn new(
        path: &str,
        ecosystem: &'static str,
        kind: &'static str,
        completeness: &'static str,
    ) -> Self {
        Source {
            path: path.into(),
            ecosystem,
            kind,
            completeness,
            ..Default::default()
        }
    }

    /// The node for a package, created once per name and version.
    pub fn package(&mut self, name: &str, version: Option<&str>) -> usize {
        self.node(name, version, false, None)
    }

    /// A project of this repository.
    pub fn project(&mut self, name: &str, label: &str) -> usize {
        self.node(name, None, true, Some(label))
    }

    fn node(
        &mut self,
        name: &str,
        version: Option<&str>,
        root: bool,
        label: Option<&str>,
    ) -> usize {
        let key = (name.to_string(), version.map(str::to_string), root);
        if let Some(i) = self.index.get(&key) {
            return *i;
        }
        self.nodes.push(Node {
            name: name.into(),
            version: version.map(str::to_string),
            root,
            label: label.map(str::to_string),
            req: None,
        });
        let i = self.nodes.len() - 1;
        self.index.insert(key, i);
        i
    }

    pub fn edge(&mut self, from: usize, to: usize) {
        if from != to {
            self.edges.push((from, to));
        }
    }

    pub fn depends(&mut self, project: usize, on: usize, scope: &'static str) {
        self.direct.push((project, on, scope));
    }

    fn package_count(&self) -> usize {
        self.nodes.iter().filter(|n| !n.root).count()
    }
}

/// The purl type for an ecosystem.
fn purl_type(eco: &str) -> &str {
    match eco {
        "go" => "golang",
        "rubygems" => "gem",
        other => other,
    }
}

fn purl(eco: &str, name: &str, version: Option<&str>) -> String {
    let name = name.replace('@', "%40");
    match version {
        Some(v) => format!("pkg:{}/{name}@{}", purl_type(eco), v.replace('@', "%40")),
        None => format!("pkg:{}/{name}", purl_type(eco)),
    }
}

fn crypto_of(eco: &str, name: &str) -> Option<GraphCrypto> {
    let d = crate::dependencies::crypto_lookup(eco, name)?;
    Some(GraphCrypto {
        algorithm: d.0,
        posture: d.1,
        pqc: attribute::catalog_entry(eco, name).is_some_and(|e| e.pqc_support),
    })
}

/// Scope precedence when a package is reached in more than one way: prod wins over everything.
fn scope_rank(s: &str) -> u8 {
    match s {
        "prod" => 0,
        "optional" => 1,
        "build" => 2,
        "dev" => 3,
        _ => 4,
    }
}

/// Builds the graph from the lockfiles and manifests a scan read. `files` holds each candidate file's text;
/// `declared` is the scan's dependency list, used for manifests without a lockfile and for direct-dependency scopes.
pub fn build(files: &[(String, String)], declared: &[Dependency]) -> Option<DependencyGraph> {
    let (sources, limits) = read_sources(files, declared)?;
    Some(merge(sources, limits, true))
}

/// Like [`build`], but keeps every package and edge, not only the crypto subgraph: the input of an SBOM.
pub fn build_full(files: &[(String, String)], declared: &[Dependency]) -> Option<DependencyGraph> {
    let (sources, limits) = read_sources(files, declared)?;
    Some(merge(sources, limits, false))
}

fn read_sources(
    files: &[(String, String)],
    declared: &[Dependency],
) -> Option<(Vec<Source>, Vec<String>)> {
    let mut sources: Vec<Source> = Vec::new();
    let mut limits = Vec::new();
    for (path, text) in files {
        if !is_lockfile(path) {
            continue;
        }
        if let Some(mut s) = parse::lockfile(path, text, files, declared) {
            if s.package_count() > MAX_PACKAGES_PER_SOURCE {
                limits.push(format!(
                    "{path}: more than {MAX_PACKAGES_PER_SOURCE} packages; not read as a graph"
                ));
                s = Source::new(path, s.ecosystem, "lockfile", "not_read");
                s.note = Some(format!("More than {MAX_PACKAGES_PER_SOURCE} packages"));
            }
            sources.push(s);
        }
    }
    // Manifests no lockfile resolves: their own dependencies only.
    let covered: HashSet<String> = sources
        .iter()
        .flat_map(|s| s.covers.iter().cloned())
        .collect();
    let mut by_manifest: Vec<(&str, Vec<&Dependency>)> = Vec::new();
    for d in declared {
        if covered.contains(&d.path) || !parse::project_manifest(&d.path) {
            continue;
        }
        match by_manifest.iter_mut().find(|(p, _)| *p == d.path) {
            Some((_, v)) => v.push(d),
            None => by_manifest.push((&d.path, vec![d])),
        }
    }
    for (path, deps) in by_manifest {
        sources.push(parse::manifest_source(path, &deps));
    }
    if sources.is_empty() {
        return None;
    }
    Some((sources, limits))
}

/// Merges the sources into one graph; `prune` keeps only the crypto subgraph.
fn merge(sources: Vec<Source>, mut limits: Vec<String>, prune: bool) -> DependencyGraph {
    // Global nodes, keyed by package id; projects are per source.
    let mut ids: Vec<String> = Vec::new();
    let mut pkgs: Vec<GraphPackage> = Vec::new();
    let mut at: HashMap<String, usize> = HashMap::new();
    let mut edges: HashSet<(usize, usize)> = HashSet::new();
    let mut direct: Vec<(usize, usize, &'static str)> = Vec::new();
    let mut pathless: HashSet<usize> = HashSet::new();
    let mut out_sources = Vec::new();

    for s in &sources {
        let mut map = Vec::with_capacity(s.nodes.len());
        let mut roots = Vec::new();
        for n in &s.nodes {
            let id = if n.root {
                format!("root:{}#{}", s.path, n.label.as_deref().unwrap_or(&n.name))
            } else {
                purl(s.ecosystem, &n.name, n.version.as_deref())
            };
            let i = *at.entry(id.clone()).or_insert_with(|| {
                ids.push(id.clone());
                pkgs.push(GraphPackage {
                    id: id.clone(),
                    name: if n.root {
                        n.label.clone().unwrap_or_else(|| n.name.clone())
                    } else {
                        n.name.clone()
                    },
                    version: n.version.clone().or_else(|| n.req.clone()),
                    ecosystem: s.ecosystem.into(),
                    root: n.root,
                    direct: false,
                    scope: if n.root {
                        "prod".into()
                    } else {
                        "unknown".into()
                    },
                    sources: Vec::new(),
                    crypto: if n.root {
                        None
                    } else {
                        crypto_of(s.ecosystem, &n.name)
                    },
                });
                ids.len() - 1
            });
            if !pkgs[i].sources.contains(&s.path) {
                pkgs[i].sources.push(s.path.clone());
            }
            if n.root {
                roots.push(id);
            }
            map.push(i);
        }
        for (a, b) in &s.edges {
            edges.insert((map[*a], map[*b]));
        }
        for (r, d, scope) in &s.direct {
            edges.insert((map[*r], map[*d]));
            direct.push((map[*r], map[*d], scope));
        }
        for p in &s.pathless {
            pathless.insert(map[*p]);
        }
        out_sources.push(GraphSource {
            path: s.path.clone(),
            ecosystem: s.ecosystem.into(),
            kind: s.kind.into(),
            completeness: s.completeness.into(),
            packages: s.package_count(),
            roots,
            note: s.note.clone(),
            covers: s.covers.clone(),
        });
    }

    let n = pkgs.len();
    let mut out: Vec<Vec<usize>> = vec![Vec::new(); n];
    let mut inn: Vec<Vec<usize>> = vec![Vec::new(); n];
    for (a, b) in &edges {
        out[*a].push(*b);
        inn[*b].push(*a);
    }
    for v in out.iter_mut().chain(inn.iter_mut()) {
        v.sort_unstable();
    }

    // Scope: a package is prod if any prod direct dependency reaches it, and so on down the ranking.
    let mut best: Vec<u8> = vec![u8::MAX; n];
    let mut seeds: Vec<(usize, u8)> = direct.iter().map(|(_, d, s)| (*d, scope_rank(s))).collect();
    seeds.sort_by_key(|x| x.1);
    for (start, rank) in seeds {
        if best[start] <= rank {
            continue;
        }
        let mut q = VecDeque::from([start]);
        best[start] = rank;
        while let Some(u) = q.pop_front() {
            for &v in &out[u] {
                if !pkgs[v].root && best[v] > rank {
                    best[v] = rank;
                    q.push_back(v);
                }
            }
        }
    }
    for (i, p) in pkgs.iter_mut().enumerate() {
        if !p.root {
            p.scope = match best[i] {
                0 => "prod",
                1 => "optional",
                2 => "build",
                3 => "dev",
                _ => "unknown",
            }
            .into();
        }
    }
    for (_, d, _) in &direct {
        pkgs[*d].direct = true;
    }

    // The crypto subgraph: everything that reaches a crypto library, found by one reverse search.
    let crypto: Vec<usize> = (0..n).filter(|i| pkgs[*i].crypto.is_some()).collect();
    let mut keep = vec![false; n];
    let mut q: VecDeque<usize> = crypto.iter().copied().collect();
    for &c in &crypto {
        keep[c] = true;
    }
    while let Some(u) = q.pop_front() {
        for &v in &inn[u] {
            if !keep[v] {
                keep[v] = true;
                q.push_back(v);
            }
        }
    }

    let counts = path_counts(&out, &pkgs);
    let mut crypto_paths = Vec::new();
    for &t in &crypto {
        let (shortest, direct_parents) = shortest_paths(t, &out, &inn, &pkgs, &ids);
        crypto_paths.push(CryptoPaths {
            target: ids[t].clone(),
            path_count: counts[t],
            direct_parents,
            path_known: !(pathless.contains(&t) && inn[t].is_empty()),
            shortest,
            used_in: Vec::new(),
            used_in_files: 0,
            assets: Vec::new(),
        });
    }
    sort_paths(&mut crypto_paths, &pkgs);

    let mut kept: Vec<usize> = (0..n).filter(|i| keep[*i] || !prune).collect();
    if prune && kept.len() > MAX_SUBGRAPH {
        limits.push(format!(
            "Crypto subgraph has {} packages; the first {MAX_SUBGRAPH} are kept",
            kept.len()
        ));
        // Crypto libraries and projects first, then the rest.
        kept.sort_by_key(|i| (pkgs[*i].crypto.is_none() && !pkgs[*i].root, *i));
        kept.truncate(MAX_SUBGRAPH);
        kept.sort_unstable();
    }
    let kept_set: HashSet<usize> = kept.iter().copied().collect();
    let mut out_edges: Vec<[String; 2]> = edges
        .iter()
        .filter(|(a, b)| kept_set.contains(a) && kept_set.contains(b))
        .map(|(a, b)| [ids[*a].clone(), ids[*b].clone()])
        .collect();
    out_edges.sort();
    let total_packages = pkgs.iter().filter(|p| !p.root).count();
    DependencyGraph {
        sources: out_sources,
        total_packages,
        packages: kept.into_iter().map(|i| pkgs[i].clone()).collect(),
        edges: out_edges,
        crypto_paths,
        limits_hit: limits,
    }
}

/// Most at risk first, then what the code calls itself, then prod before dev, then the most widespread.
fn sort_paths(paths: &mut [CryptoPaths], pkgs: &[GraphPackage]) {
    let at: HashMap<&str, &GraphPackage> = pkgs.iter().map(|p| (p.id.as_str(), p)).collect();
    let risk = |p: Option<&&GraphPackage>| match p
        .and_then(|p| p.crypto.as_ref())
        .map(|c| c.posture.as_str())
    {
        Some("Vulnerable") => 0,
        Some("Investigate") => 1,
        _ => 2,
    };
    let scope = |p: Option<&&GraphPackage>| scope_rank(p.map_or("unknown", |p| p.scope.as_str()));
    paths.sort_by(|a, b| {
        let (pa, pb) = (at.get(a.target.as_str()), at.get(b.target.as_str()));
        risk(pa)
            .cmp(&risk(pb))
            .then(a.assets.is_empty().cmp(&b.assets.is_empty()))
            .then(scope(pa).cmp(&scope(pb)))
            .then(b.path_count.cmp(&a.path_count))
            .then(a.target.cmp(&b.target))
    });
}

/// Paths from any project to each node, counted over the graph with cycles collapsed (Tarjan), saturating.
fn path_counts(out: &[Vec<usize>], pkgs: &[GraphPackage]) -> Vec<u64> {
    let n = out.len();
    let comp = sccs(out);
    let ncomp = comp.iter().copied().max().map_or(0, |m| m + 1);
    let mut cout: Vec<HashSet<usize>> = vec![HashSet::new(); ncomp];
    let mut indeg = vec![0usize; ncomp];
    for u in 0..n {
        for &v in &out[u] {
            let (a, b) = (comp[u], comp[v]);
            if a != b && cout[a].insert(b) {
                indeg[b] += 1;
            }
        }
    }
    let mut count = vec![0u64; ncomp];
    for u in 0..n {
        if pkgs[u].root {
            count[comp[u]] = count[comp[u]].saturating_add(1);
        }
    }
    let mut q: VecDeque<usize> = (0..ncomp).filter(|c| indeg[*c] == 0).collect();
    while let Some(c) = q.pop_front() {
        let mut next: Vec<usize> = cout[c].iter().copied().collect();
        next.sort_unstable();
        for d in next {
            count[d] = count[d].saturating_add(count[c]);
            indeg[d] -= 1;
            if indeg[d] == 0 {
                q.push_back(d);
            }
        }
    }
    (0..n)
        .map(|u| if pkgs[u].root { 0 } else { count[comp[u]] })
        .collect()
}

/// Strongly connected components (iterative Tarjan): the component index of each node.
fn sccs(out: &[Vec<usize>]) -> Vec<usize> {
    let n = out.len();
    let (mut index, mut low, mut on) = (vec![usize::MAX; n], vec![0; n], vec![false; n]);
    let (mut stack, mut comp, mut next, mut ncomp) = (Vec::new(), vec![usize::MAX; n], 0, 0);
    for s in 0..n {
        if index[s] != usize::MAX {
            continue;
        }
        let mut work = vec![(s, 0usize)];
        while let Some(&mut (u, ref mut i)) = work.last_mut() {
            if *i == 0 && index[u] == usize::MAX {
                index[u] = next;
                low[u] = next;
                next += 1;
                stack.push(u);
                on[u] = true;
            }
            if *i < out[u].len() {
                let v = out[u][*i];
                *i += 1;
                if index[v] == usize::MAX {
                    work.push((v, 0));
                } else if on[v] {
                    low[u] = low[u].min(index[v]);
                }
                continue;
            }
            work.pop();
            if let Some(&(p, _)) = work.last() {
                low[p] = low[p].min(low[u]);
            }
            if low[u] == index[u] {
                while let Some(w) = stack.pop() {
                    on[w] = false;
                    comp[w] = ncomp;
                    if w == u {
                        break;
                    }
                }
                ncomp += 1;
            }
        }
    }
    comp
}

/// For each direct dependency that reaches `t`, the shortest path project → direct dependency → … → `t`.
fn shortest_paths(
    t: usize,
    out: &[Vec<usize>],
    inn: &[Vec<usize>],
    pkgs: &[GraphPackage],
    ids: &[String],
) -> (Vec<Vec<String>>, usize) {
    // Backward search from the target: the next hop toward it from every node that reaches it.
    let n = out.len();
    let mut toward: Vec<Option<usize>> = vec![None; n];
    let mut dist = vec![usize::MAX; n];
    dist[t] = 0;
    let mut q = VecDeque::from([t]);
    while let Some(u) = q.pop_front() {
        for &v in &inn[u] {
            if dist[v] == usize::MAX {
                dist[v] = dist[u] + 1;
                toward[v] = Some(u);
                if !pkgs[v].root {
                    q.push_back(v);
                }
            }
        }
    }
    // One path per project and direct dependency that leads to the target.
    let mut found: Vec<(usize, usize, usize)> = Vec::new(); // (length, direct dep, project)
    for r in (0..n).filter(|r| pkgs[*r].root) {
        for &d in &out[r] {
            if dist[d] != usize::MAX {
                found.push((dist[d] + 1, d, r));
            }
        }
    }
    found.sort();
    found.dedup();
    let parents: HashSet<usize> = found.iter().map(|f| f.1).collect();
    let paths = found
        .into_iter()
        .take(MAX_PATHS)
        .map(|(_, d, r)| {
            let mut path = vec![ids[r].clone(), ids[d].clone()];
            let mut u = d;
            while u != t {
                let Some(next) = toward[u] else { break };
                path.push(ids[next].clone());
                u = next;
            }
            path
        })
        .collect();
    (paths, parents.len())
}

#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_more;
