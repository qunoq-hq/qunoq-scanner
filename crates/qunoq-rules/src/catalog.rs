//! Data catalogs shipped with the rule pack: remediation text and the library catalog.
//! Both are plain YAML lists so they can be extended without touching Rust.

use std::collections::HashMap;

use once_cell::sync::Lazy;
use serde::Deserialize;

use crate::algo::normalize_algorithm;

pub const REMEDIATION_YAML: &str = include_str!("../remediation.yaml");
pub const LIBS_YAML: &str = include_str!("../libs.yaml");

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Remediation {
    pub id: String,
    pub summary: String,
    pub target_algorithm: String,
    #[serde(default)]
    pub refs: Vec<String>,
}

impl Remediation {
    /// Single-paragraph text used as the asset recommendation.
    pub fn text(&self) -> String {
        let summary = self
            .summary
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ");
        format!("{summary} Target: {}.", self.target_algorithm)
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LibEntry {
    pub name: String,
    pub ecosystem: String,
    #[serde(default)]
    pub algorithms: Vec<String>,
    #[serde(default)]
    pub pqc_support: bool,
    /// `ok`, `deprecated` or `vulnerable-primitive-only`.
    pub status: String,
    pub flagged_algorithm: Option<String>,
    pub primitive: Option<String>,
    pub usage: Option<String>,
    pub quantum_status: Option<String>,
    pub severity: Option<String>,
    pub remediation_id: Option<String>,
    #[serde(default)]
    pub refs: Vec<String>,
}

impl LibEntry {
    /// The algorithm name this library is reported under (feeds `family_of` / `risk_of`).
    pub fn asset_algorithm(&self) -> String {
        // "none" in the catalog means "no single flagged primitive" (a JWT library with known
        // defects), not the JWT `alg: none` attack, so it falls through to the algorithm list.
        if let Some(f) = self
            .flagged_algorithm
            .as_ref()
            .filter(|f| f.as_str() != "none")
        {
            return normalize_algorithm(f).unwrap_or_else(|| f.clone());
        }
        let has = |needles: &[&str]| {
            self.algorithms.iter().any(|a| {
                let u = a.to_ascii_uppercase();
                needles.iter().any(|n| u.contains(n))
            })
        };
        if self.pqc_support {
            if has(&["ML-KEM", "KYBER"]) {
                return "ML-KEM".into();
            }
            if has(&["ML-DSA", "DILITHIUM", "SLH-DSA", "SPHINCS"]) {
                return "ML-DSA".into();
            }
        }
        if has(&["RSA", "RS256", "PKCS1"]) {
            "RSA".into()
        } else if has(&["ECDSA", "ES256", "SECP256K1", "ECDH", "ECIES"]) {
            "ECDSA".into()
        } else if has(&["EDDSA", "ED25519", "X25519", "CURVE25519"]) {
            "Ed25519".into()
        } else if has(&["DH", "DIFFIE"]) {
            "DH".into()
        } else if has(&["DSA"]) {
            "DSA".into()
        } else {
            "Unknown".into()
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct LibraryCatalog {
    entries: Vec<LibEntry>,
    index: HashMap<(String, String), usize>,
}

impl LibraryCatalog {
    pub fn from_yaml(yaml: &str) -> Result<Self, String> {
        let entries: Vec<LibEntry> = serde_yaml::from_str(yaml).map_err(|e| e.to_string())?;
        let mut index = HashMap::new();
        for (i, e) in entries.iter().enumerate() {
            index.insert((e.ecosystem.clone(), e.name.to_ascii_lowercase()), i);
        }
        Ok(Self { entries, index })
    }

    pub fn entries(&self) -> &[LibEntry] {
        &self.entries
    }

    /// Case-insensitive exact match within an ecosystem (`npm`, `pypi`, `maven`, `go`,
    /// `cargo`, `rubygems`, `composer`, `nuget`, `swift`).
    pub fn lookup(&self, ecosystem: &str, name: &str) -> Option<&LibEntry> {
        self.index
            .get(&(ecosystem.to_string(), name.trim().to_ascii_lowercase()))
            .map(|i| &self.entries[*i])
    }
}

pub static LIBRARY_CATALOG: Lazy<LibraryCatalog> =
    Lazy::new(|| LibraryCatalog::from_yaml(LIBS_YAML).expect("bundled libs.yaml parses"));

pub static REMEDIATIONS: Lazy<Vec<Remediation>> =
    Lazy::new(|| serde_yaml::from_str(REMEDIATION_YAML).expect("bundled remediation.yaml parses"));

pub fn remediation(id: &str) -> Option<&'static Remediation> {
    REMEDIATIONS.iter().find(|r| r.id == id)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catalogs_load() {
        assert!(LIBRARY_CATALOG.entries().len() >= 100);
        assert!(REMEDIATIONS.len() >= 25);
        let jwt = LIBRARY_CATALOG.lookup("npm", "JsonWebToken").unwrap();
        assert_eq!(jwt.asset_algorithm(), "RSA");
    }

    #[test]
    fn flagged_libs_use_flagged_algorithm() {
        let md5 = LIBRARY_CATALOG.lookup("npm", "md5").unwrap();
        assert_eq!(md5.asset_algorithm(), "MD5");
    }

    #[test]
    fn every_flagged_lib_has_a_resolvable_remediation() {
        for e in LIBRARY_CATALOG.entries() {
            if e.status != "ok" {
                let id = e.remediation_id.as_deref().expect(&e.name);
                assert!(remediation(id).is_some(), "{} -> {id}", e.name);
            }
        }
    }

    #[test]
    fn flagged_none_falls_back_to_algorithm_list() {
        let e = LIBRARY_CATALOG
            .lookup("go", "github.com/dgrijalva/jwt-go")
            .unwrap();
        assert_eq!(e.asset_algorithm(), "RSA");
    }

    #[test]
    fn remediation_text_is_one_line() {
        let r = remediation("classical-pke-to-mlkem").unwrap();
        assert!(!r.text().contains('\n'));
        assert!(r.text().contains("Target: ML-KEM-768"));
    }
}
