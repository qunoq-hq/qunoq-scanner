//! High-performance cryptographic discovery engine.
//!
//! Pipeline: ignore-walk → Aho-Corasick prefilter → regex rules → manifest and OS package
//! parsers → x509 / config detectors → binary analysis → normalized [`CryptoAsset`] records.

/// Where users report bugs.
pub const ISSUES_URL: &str = "https://github.com/qunoq-hq/qunoq-scanner/issues";

pub mod binary;
pub mod dependencies;
pub mod deps;
pub mod detect;
pub mod export;
pub mod graph;
pub mod image;
pub mod keyuse;
pub mod model;
pub mod os_packages;
pub mod parse;
pub mod report;
pub mod scan;
pub mod score;
pub mod snippet;
pub mod treesitter;
pub mod usage;

pub use model::{
    CryptoAsset, Dependency, Finding, NotRead, ScanOptions, ScanResult, Severity,
    AUDIT_MAX_FILE_BYTES,
};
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
    fn audit_reads_what_the_repository_ignores() {
        let dir = tempdir().unwrap();
        let rsa = r#"KeyPairGenerator.getInstance("RSA")"#;
        std::fs::write(dir.path().join(".ignore"), "hidden.java\n").unwrap();
        std::fs::write(dir.path().join(".gitignore"), "also.java\n").unwrap();
        std::fs::write(dir.path().join("hidden.java"), rsa).unwrap();
        std::fs::write(dir.path().join("also.java"), rsa).unwrap();
        std::fs::write(
            dir.path().join("README.md"),
            "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n",
        )
        .unwrap();
        let opts = ScanOptions {
            audit: true,
            ..ScanOptions::default()
        };
        let result = scan_path(dir.path(), &opts).unwrap();
        let paths: std::collections::HashSet<_> =
            result.assets.iter().map(|a| a.path.as_str()).collect();
        assert!(paths.contains("hidden.java"), "{paths:?}");
        assert!(paths.contains("also.java"), "{paths:?}");
        // Every file is read: the two ignore files, both sources and the doc.
        assert_eq!(result.files_scanned, 5);
        assert!(result.files_not_read.is_empty());
    }

    #[test]
    fn oversized_files_are_listed_not_dropped() {
        let dir = tempdir().unwrap();
        std::fs::write(dir.path().join("big.txt"), vec![b'a'; 2048]).unwrap();
        let opts = ScanOptions {
            max_file_bytes: 1024,
            ..ScanOptions::default()
        };
        let result = scan_path(dir.path(), &opts).unwrap();
        assert_eq!(
            result.files_not_read,
            vec![NotRead {
                path: "big.txt".into(),
                reason: "larger than 1 KB".into()
            }]
        );
    }

    #[cfg(unix)]
    #[test]
    fn symlinks_are_listed_not_dropped() {
        let dir = tempdir().unwrap();
        std::fs::write(dir.path().join("a.txt"), "no crypto").unwrap();
        std::os::unix::fs::symlink("a.txt", dir.path().join("b.txt")).unwrap();
        let result = scan_path(dir.path(), &ScanOptions::default()).unwrap();
        assert_eq!(result.files_not_read.len(), 1);
        assert_eq!(result.files_not_read[0].path, "b.txt");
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
