//! High-performance cryptographic discovery engine.
//!
//! Pipeline: ignore-walk → Aho-Corasick prefilter → regex rules → manifest and OS package
//! parsers → x509 / config detectors → binary analysis → normalized [`CryptoAsset`] records.

/// Where users report bugs.
pub const ISSUES_URL: &str = "https://github.com/qunoq-hq/qunoq-scanner/issues";

pub mod binary;
pub mod deps;
pub mod detect;
pub mod export;
pub mod image;
pub mod model;
pub mod os_packages;
pub mod parse;
pub mod report;
pub mod scan;
pub mod score;
pub mod snippet;
pub mod treesitter;
pub mod usage;

pub use model::{CryptoAsset, Finding, ScanOptions, ScanResult, Severity};
pub use scan::{findings_for, scan_path};
pub use score::{priority_of, recommend, target_for, Priority, Recommendation};

use thiserror::Error;

/// Every bundled pattern rule (source code, manifests, certificates, TLS configuration).
pub fn rules() -> &'static [qunoq_rules::CompiledRule] {
    &qunoq_rules::RULES
}

#[derive(Debug, Error)]
pub enum EngineError {
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("parse: {0}")]
    Parse(String),
    #[error("export: {0}")]
    Export(String),
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use tempfile::tempdir;

    #[test]
    fn scans_java_rsa() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("KeyGen.java");
        std::fs::write(
            &path,
            r#"
            import java.security.KeyPairGenerator;
            public class KeyGen {
              void run() throws Exception {
                KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
                kpg.initialize(2048);
              }
            }
            "#,
        )
        .unwrap();
        let result = scan_path(dir.path(), &ScanOptions::default()).unwrap();
        assert!(
            result.assets.iter().any(|a| a.algorithm.contains("RSA")),
            "expected RSA asset, got {:?}",
            result.assets
        );
    }

    #[test]
    fn honors_gitignore() {
        let dir = tempdir().unwrap();
        std::fs::write(dir.path().join(".ignore"), "skip.java\n").unwrap();
        std::fs::write(
            dir.path().join("skip.java"),
            r#"KeyPairGenerator.getInstance("RSA")"#,
        )
        .unwrap();
        std::fs::write(dir.path().join("keep.txt"), "no crypto").unwrap();
        let result = scan_path(dir.path(), &ScanOptions::default()).unwrap();
        assert!(result.assets.is_empty());
    }

    #[test]
    fn incremental_skips_unchanged() {
        let dir = tempdir().unwrap();
        let f = dir.path().join("a.py");
        let mut file = std::fs::File::create(&f).unwrap();
        writeln!(
            file,
            "from cryptography.hazmat.primitives.asymmetric import rsa"
        )
        .unwrap();
        let first = scan_path(dir.path(), &ScanOptions::default()).unwrap();
        let opts = ScanOptions {
            prior_hashes: first.file_hashes.clone(),
            ..ScanOptions::default()
        };
        let second = scan_path(dir.path(), &opts).unwrap();
        assert_eq!(second.files_scanned, 0);
        assert!(second.files_skipped_cache >= 1);
        assert!(!first.assets.is_empty());
    }
}
