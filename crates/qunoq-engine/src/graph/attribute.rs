//! Which crypto libraries the repository's own code calls: each source file's imports are matched to the crypto
//! libraries in the graph, and each crypto finding in that file is tied to the library that provides its algorithm.
//! The platform's own crypto (Node.js `crypto`, Go `crypto/...`, Python `hashlib`) joins the graph as a library
//! of its own when findings come from it, so standard-library RSA has a place in the paths too.
use std::collections::{BTreeSet, HashMap};

use qunoq_rules::LIBRARY_CATALOG;

use super::imports::{platform, python_distributions, Import};
use super::{sort_paths, CodeUse, CryptoPaths, DependencyGraph, GraphCrypto, GraphPackage};
use crate::model::CryptoAsset;

/// Files kept per library in `used_in`.
pub const MAX_USES: usize = 20;
/// Asset ids kept per library.
pub const MAX_ASSETS: usize = 200;

fn norm(name: &str) -> String {
    name.to_ascii_lowercase().replace('_', "-")
}

/// The catalog entry for a package, keyed the way the catalog keys its ecosystem.
pub(crate) fn catalog_entry(eco: &str, name: &str) -> Option<&'static qunoq_rules::LibEntry> {
    let (catalog_eco, key) = match eco {
        "cocoapods" => ("swift", name.split('/').next().unwrap_or(name).to_string()),
        "go" => (eco, strip_go_major(name)),
        _ => (eco, name.to_string()),
    };
    LIBRARY_CATALOG.lookup(catalog_eco, &key).or_else(|| {
        (eco == "pypi")
            .then(|| LIBRARY_CATALOG.lookup(eco, &key.replace('_', "-")))
            .flatten()
    })
}

fn strip_go_major(name: &str) -> String {
    match name.rsplit_once("/v") {
        Some((head, v)) if !v.is_empty() && v.chars().all(|c| c.is_ascii_digit()) => {
            head.to_string()
        }
        _ => name.to_string(),
    }
}

/// An algorithm's family, so a finding's `RS256` or `AES-GCM` can be matched to a library's `RSA` or `AES`.
pub(crate) fn family(algorithm: &str) -> String {
    let u = algorithm.trim().to_ascii_uppercase();
    let digits = |s: &str| !s.is_empty() && s.chars().all(|c| c.is_ascii_digit());
    if u.starts_with("JWT") {
        return "JWT".into();
    }
    if u.len() > 2 && digits(&u[2..]) {
        match &u[..2] {
            "RS" | "PS" => return "RSA".into(),
            "ES" => return "ECDSA".into(),
            "HS" => return "HMAC".into(),
            _ => {}
        }
    }
    match u.as_str() {
        "EDDSA" => return "ED25519".into(),
        "3DES" | "TRIPLE DES" | "DESEDE" | "TDEA" => return "DES".into(),
        _ => {}
    }
    u.split(['-', '/', ' ', '(', '_'])
        .next()
        .unwrap_or("")
        .to_string()
}

fn families(algorithms: &[String]) -> BTreeSet<String> {
    let mut out: BTreeSet<String> = algorithms.iter().map(|a| family(a)).collect();
    if algorithms.iter().any(|a| {
        let f = family(a);
        a.len() == 5 && (f == "RSA" || f == "ECDSA" || f == "HMAC")
    }) {
        out.insert("JWT".into());
    }
    out
}

fn posture_rank(p: &str) -> u8 {
    match p {
        "Vulnerable" => 0,
        "Investigate" => 1,
        _ => 2,
    }
}

/// The platform's own crypto as the code uses it.
#[derive(Default)]
struct Platform<'a> {
    name: &'static str,
    eco: &'static str,
    /// Findings no imported package provides.
    assets: Vec<&'a CryptoAsset>,
    /// Projects whose code uses it.
    projects: BTreeSet<usize>,
    files: Vec<CodeUse>,
}

/// Adds what the code calls to the graph: `used_in` and `assets` on each crypto library's paths, and platform
/// crypto libraries for findings that come from the standard library.
pub fn attribute(
    g: &mut DependencyGraph,
    imports: &[(String, Vec<Import>)],
    assets: &[CryptoAsset],
) {
    // Crypto libraries in the graph, by ecosystem and normalized name.
    let mut by_name: HashMap<(String, String), Vec<usize>> = HashMap::new();
    let mut go_mods: Vec<(String, usize)> = Vec::new();
    for (i, p) in g.packages.iter().enumerate() {
        if p.crypto.is_none() || p.root || p.id.starts_with("platform:") {
            continue;
        }
        by_name
            .entry((p.ecosystem.clone(), norm(&p.name)))
            .or_default()
            .push(i);
        if p.ecosystem == "go" {
            go_mods.push((p.name.clone(), i));
        }
    }
    let libs: HashMap<usize, BTreeSet<String>> = by_name
        .values()
        .flatten()
        .map(|&i| {
            let p = &g.packages[i];
            let algos = catalog_entry(&p.ecosystem, &p.name)
                .map(|e| e.algorithms.clone())
                .unwrap_or_default();
            (i, families(&algos))
        })
        .collect();
    let index: HashMap<String, usize> = g
        .packages
        .iter()
        .enumerate()
        .map(|(i, p)| (p.id.clone(), i))
        .collect();
    // Each project's folder and its direct dependencies, to pick the right copy when versions differ by project.
    let mut roots: Vec<(String, usize)> = Vec::new();
    for (i, p) in g.packages.iter().enumerate() {
        if p.root {
            let source =
                p.id.trim_start_matches("root:")
                    .split('#')
                    .next()
                    .unwrap_or("");
            let dir = source.rsplit_once('/').map_or("", |(d, _)| d).to_string();
            roots.push((dir, i));
        }
    }
    let mut direct_of: HashMap<usize, Vec<usize>> = HashMap::new();
    for [a, b] in &g.edges {
        if let (Some(&ia), Some(&ib)) = (index.get(a), index.get(b)) {
            if g.packages[ia].root {
                direct_of.entry(ia).or_default().push(ib);
            }
        }
    }
    let closest_root = |file: &str| -> Option<usize> {
        roots
            .iter()
            .filter(|(dir, _)| dir.is_empty() || file.starts_with(&format!("{dir}/")))
            .max_by_key(|(dir, _)| dir.len())
            .map(|(_, i)| *i)
    };

    let mut by_file: HashMap<&str, Vec<&CryptoAsset>> = HashMap::new();
    for a in assets {
        if a.asset_type != "dependency" {
            by_file.entry(a.path.as_str()).or_default().push(a);
        }
    }

    let mut uses: HashMap<usize, Vec<CodeUse>> = HashMap::new();
    let mut use_files: HashMap<usize, usize> = HashMap::new();
    let mut attributed: HashMap<usize, Vec<String>> = HashMap::new();
    let mut platforms: HashMap<&'static str, Platform> = HashMap::new();

    for (file, imps) in imports {
        let root = closest_root(file);
        let mut file_libs: Vec<usize> = Vec::new();
        let mut file_platform: Option<(&'static str, &'static str, &'static str)> = None;
        let mut first_line: HashMap<usize, u32> = HashMap::new();
        for imp in imps {
            if let Some((id, name)) = platform(imp.ecosystem, &imp.module) {
                let eco = imp.ecosystem;
                file_platform.get_or_insert((id, name, eco));
                platforms
                    .entry(id)
                    .or_insert_with(|| Platform {
                        name,
                        eco,
                        ..Default::default()
                    })
                    .files
                    .push(CodeUse {
                        path: file.clone(),
                        line: imp.line,
                    });
                continue;
            }
            let found: Vec<usize> = match imp.ecosystem {
                "go" => go_mods
                    .iter()
                    .filter(|(m, _)| imp.module == *m || imp.module.starts_with(&format!("{m}/")))
                    .map(|(_, i)| *i)
                    .collect(),
                "pypi" => {
                    let dists = python_distributions(&imp.module);
                    let names: Vec<String> = if dists.is_empty() {
                        vec![norm(&imp.module)]
                    } else {
                        dists.iter().map(|d| norm(d)).collect()
                    };
                    names
                        .iter()
                        .flat_map(|n| {
                            by_name
                                .get(&("pypi".to_string(), n.clone()))
                                .cloned()
                                .unwrap_or_default()
                        })
                        .collect()
                }
                eco => by_name
                    .get(&(eco.to_string(), norm(&imp.module)))
                    .cloned()
                    .unwrap_or_default(),
            };
            // Several versions: prefer the one the file's own project depends on directly.
            let preferred: Vec<usize> = match root.and_then(|r| direct_of.get(&r)) {
                Some(direct) => found
                    .iter()
                    .copied()
                    .filter(|i| direct.contains(i))
                    .collect(),
                None => Vec::new(),
            };
            for i in if preferred.is_empty() {
                found
            } else {
                preferred
            } {
                if !file_libs.contains(&i) {
                    file_libs.push(i);
                    first_line.insert(i, imp.line);
                }
            }
        }
        for &i in &file_libs {
            *use_files.entry(i).or_default() += 1;
            let v = uses.entry(i).or_default();
            if v.len() < MAX_USES {
                v.push(CodeUse {
                    path: file.clone(),
                    line: first_line[&i],
                });
            }
        }
        // Tie each finding in the file to the library that provides its algorithm.
        for a in by_file
            .get(file.as_str())
            .map(|v| v.as_slice())
            .unwrap_or_default()
        {
            let f = family(&a.algorithm);
            let matched: Vec<usize> = file_libs
                .iter()
                .copied()
                .filter(|i| libs.get(i).is_some_and(|l| l.contains(&f)))
                .collect();
            if !matched.is_empty() {
                for i in matched {
                    attributed.entry(i).or_default().push(a.id.clone());
                }
            } else if f.starts_with("JWT") {
                // No standard library implements JWT, and a JWT finding with no JWT library in the file
                // (a test mock, say) isn't the other import's doing.
            } else if let Some((id, ..)) = file_platform {
                let e = platforms
                    .get_mut(id)
                    .expect("platform entry was created with its import");
                e.assets.push(a);
                if let Some(r) = root {
                    e.projects.insert(r);
                }
            } else if file_libs.len() == 1 {
                attributed
                    .entry(file_libs[0])
                    .or_default()
                    .push(a.id.clone());
            }
        }
    }

    for cp in g.crypto_paths.iter_mut() {
        let Some(&i) = index.get(&cp.target) else {
            continue;
        };
        if let Some(u) = uses.remove(&i) {
            cp.used_in = u;
            cp.used_in_files = use_files.get(&i).copied().unwrap_or(0);
        }
        if let Some(mut a) = attributed.remove(&i) {
            a.sort();
            a.dedup();
            a.truncate(MAX_ASSETS);
            cp.assets = a;
        }
    }

    // Platform crypto: only when findings come from it, so an import alone adds no node.
    let mut ids: Vec<&'static str> = platforms.keys().copied().collect();
    ids.sort_unstable();
    for id in ids {
        let Platform {
            name,
            eco,
            assets: found,
            projects,
            files,
        } = platforms.remove(id).expect("key listed above");
        if found.is_empty() {
            continue;
        }
        let mut algos: Vec<String> = found.iter().map(|a| a.algorithm.clone()).collect();
        algos.sort();
        algos.dedup();
        let posture = found
            .iter()
            .map(|a| a.quantum_posture.as_str())
            .min_by_key(|p| posture_rank(p))
            .unwrap_or("Investigate")
            .to_string();
        let shown: Vec<String> = algos.iter().take(3).cloned().collect();
        let algorithm = if algos.len() > 3 {
            format!("{} and {} more", shown.join(", "), algos.len() - 3)
        } else {
            shown.join(", ")
        };
        g.packages.push(GraphPackage {
            id: id.to_string(),
            name: name.to_string(),
            version: None,
            ecosystem: eco.to_string(),
            root: false,
            direct: true,
            scope: "prod".into(),
            sources: Vec::new(),
            crypto: Some(GraphCrypto {
                algorithm,
                posture,
                pqc: false,
            }),
        });
        let mut shortest = Vec::new();
        for &r in &projects {
            let rid = g.packages[r].id.clone();
            g.edges.push([rid.clone(), id.to_string()]);
            shortest.push(vec![rid, id.to_string()]);
        }
        let mut asset_ids: Vec<String> = found.iter().map(|a| a.id.clone()).collect();
        asset_ids.sort();
        asset_ids.dedup();
        asset_ids.truncate(MAX_ASSETS);
        let mut file_set: Vec<CodeUse> = Vec::new();
        for u in files {
            if !file_set.iter().any(|x| x.path == u.path) {
                file_set.push(u);
            }
        }
        g.crypto_paths.push(CryptoPaths {
            target: id.to_string(),
            path_count: projects.len() as u64,
            direct_parents: 1,
            shortest,
            path_known: true,
            used_in_files: file_set.len(),
            used_in: file_set.into_iter().take(MAX_USES).collect(),
            assets: asset_ids,
        });
    }
    g.edges.sort();
    g.edges.dedup();
    sort_paths(&mut g.crypto_paths, &g.packages);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::graph::{build, imports::extract};

    fn asset(id: &str, path: &str, algorithm: &str, posture: &str) -> CryptoAsset {
        CryptoAsset {
            id: id.into(),
            asset_type: "algorithm".into(),
            path: path.into(),
            line: Some(3),
            algorithm: algorithm.into(),
            family: String::new(),
            purpose: String::new(),
            library: None,
            key_size: None,
            confidence: 0.9,
            quantum_posture: posture.into(),
            evidence: String::new(),
            rule_id: "R".into(),
            recommendation: String::new(),
            snippet: String::new(),
            snippet_start: 0,
        }
    }

    const LOCK: &str = r#"{"name":"app","lockfileVersion":3,"packages":{
        "":{"name":"app","dependencies":{"jsonwebtoken":"^9","jose":"^5"}},
        "node_modules/jsonwebtoken":{"version":"9.0.2","dependencies":{"jws":"^3"}},
        "node_modules/jws":{"version":"3.2.2"},
        "node_modules/jose":{"version":"5.2.0"}}}"#;

    #[test]
    fn families_match_jwt_and_cipher_names() {
        assert_eq!(family("RS256"), "RSA");
        assert_eq!(family("ES384"), "ECDSA");
        assert_eq!(family("AES-GCM"), "AES");
        assert_eq!(family("ECDSA-secp256k1"), "ECDSA");
        assert_eq!(family("JWT-none"), "JWT");
        assert_eq!(family("3DES"), "DES");
        assert_eq!(family("RSA/ECDSA"), "RSA");
        assert!(families(&["HS256".into()]).contains("JWT"));
    }

    #[test]
    fn code_findings_go_to_the_library_that_provides_them() {
        let files = vec![("package-lock.json".to_string(), LOCK.to_string())];
        let mut g = build(&files, &[]).expect("graph");
        let a = "import jwt from 'jsonwebtoken';\nimport { createHash } from 'node:crypto';\n";
        let b = "const jose = require('jose');\n";
        let imports = vec![
            ("src/a.js".to_string(), extract("src/a.js", a)),
            ("src/b.js".to_string(), extract("src/b.js", b)),
            (
                "src/d.js".to_string(),
                extract("src/d.js", "import crypto from 'crypto';\n"),
            ),
        ];
        let assets = vec![
            asset("a1", "src/a.js", "RSA", "Vulnerable"),
            asset("a2", "src/a.js", "MD5", "Investigate"),
            asset("b1", "src/b.js", "AES-ECB", "Investigate"),
            asset("c1", "src/c.js", "RSA", "Vulnerable"),
            // A JWT finding in a file without a JWT library (a test mock) isn't Node's.
            asset("d1", "src/d.js", "JWT-none", "Vulnerable"),
        ];
        attribute(&mut g, &imports, &assets);
        let by = |id: &str| g.crypto_paths.iter().find(|c| c.target == id).expect(id);

        let jwt = by("pkg:npm/jsonwebtoken@9.0.2");
        assert_eq!(jwt.assets, ["a1"]);
        assert_eq!(
            jwt.used_in,
            [CodeUse {
                path: "src/a.js".into(),
                line: 1
            }]
        );
        assert_eq!(jwt.used_in_files, 1);
        // The only crypto library b.js imports gets its finding even without an algorithm match.
        assert_eq!(by("pkg:npm/jose@5.2.0").assets, ["b1"]);
        // jws is only reached through jsonwebtoken: nothing in the code calls it.
        assert!(by("pkg:npm/jws@3.2.2").used_in.is_empty());

        // MD5 comes from Node's own crypto, which joins the graph under the project.
        let node = by("platform:npm/node-crypto");
        assert_eq!(node.assets, ["a2"]);
        assert_eq!(node.path_count, 1);
        assert_eq!(node.shortest[0][1], "platform:npm/node-crypto");
        let p = g
            .packages
            .iter()
            .find(|p| p.id == "platform:npm/node-crypto")
            .unwrap();
        assert_eq!(p.crypto.as_ref().unwrap().posture, "Investigate");
        assert!(g
            .edges
            .iter()
            .any(|[_, to]| to == "platform:npm/node-crypto"));
        // Libraries the code calls sort ahead of ones it doesn't, within the same risk.
        let order: Vec<&str> = g.crypto_paths.iter().map(|c| c.target.as_str()).collect();
        let pos = |id: &str| order.iter().position(|x| *x == id).unwrap();
        assert!(pos("pkg:npm/jsonwebtoken@9.0.2") < pos("pkg:npm/jws@3.2.2"));
    }

    #[test]
    fn an_import_alone_adds_no_platform_node() {
        let files = vec![("package-lock.json".to_string(), LOCK.to_string())];
        let mut g = build(&files, &[]).expect("graph");
        let imports = vec![(
            "x.js".to_string(),
            extract("x.js", "import crypto from 'crypto';\n"),
        )];
        attribute(&mut g, &imports, &[]);
        assert!(g.packages.iter().all(|p| !p.id.starts_with("platform:")));
    }

    #[test]
    fn python_and_go_imports_resolve_to_their_packages() {
        let req =
            "pyjwt==2.8.0\n    # via -r requirements.in\ncryptography==42.0.0\n    # via pyjwt\n";
        let gomod = "module example.com/app\n\ngo 1.22\n\nrequire (\n\tgithub.com/golang-jwt/jwt/v5 v5.2.0\n\tgolang.org/x/crypto v0.21.0\n)\n";
        let files = vec![
            ("requirements.txt".to_string(), req.to_string()),
            ("go.mod".to_string(), gomod.to_string()),
        ];
        let declared = crate::dependencies::list_dependencies("go.mod", gomod);
        let mut g = build(&files, &declared).expect("graph");
        let py = "import jwt\nfrom cryptography.hazmat.primitives.asymmetric import rsa\n";
        let go = "package main\nimport (\n\t\"github.com/golang-jwt/jwt/v5\"\n\t\"golang.org/x/crypto/bcrypt\"\n)\n";
        let imports = vec![
            ("app.py".to_string(), extract("app.py", py)),
            ("main.go".to_string(), extract("main.go", go)),
        ];
        let assets = vec![
            asset("p1", "app.py", "RSA", "Vulnerable"),
            asset("g1", "main.go", "bcrypt", "Investigate"),
        ];
        attribute(&mut g, &imports, &assets);
        let used = |name: &str| {
            g.crypto_paths
                .iter()
                .find(|c| c.target.contains(name))
                .map(|c| (c.used_in_files, c.assets.clone()))
        };
        assert_eq!(used("pypi/pyjwt").map(|u| u.0), Some(1));
        // pyjwt lists RS256 too, so the RSA finding belongs to both libraries the file imports.
        assert_eq!(used("pypi/cryptography"), Some((1, vec!["p1".to_string()])));
        assert_eq!(
            used("golang.org/x/crypto"),
            Some((1, vec!["g1".to_string()]))
        );
        assert_eq!(used("golang-jwt").map(|u| u.0), Some(1));
    }
}
