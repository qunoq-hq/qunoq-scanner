use qunoq_engine::{scan_path, ScanOptions};
use std::path::PathBuf;

#[test]
fn corpus_precision_recall() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../corpus");
    let result = scan_path(&root, &ScanOptions::default()).unwrap();
    let expected: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(root.join("expected.json")).unwrap())
            .unwrap();
    let must = expected["must_detect"].as_array().unwrap();
    let mut hits = 0usize;
    for exp in must {
        let path = exp["path"].as_str().unwrap();
        let found = result.assets.iter().any(|a| {
            a.path.ends_with(path)
                && (exp
                    .get("algorithm")
                    .and_then(|v| v.as_str())
                    .map(|alg| a.algorithm.contains(alg))
                    .unwrap_or(true))
                && (exp
                    .get("library")
                    .and_then(|v| v.as_str())
                    .map(|lib| a.library.as_deref() == Some(lib) || a.evidence.contains(lib))
                    .unwrap_or(true))
        });
        assert!(found, "missed {path} in {:?}", result.assets);
        hits += 1;
    }
    let recall = hits as f64 / must.len() as f64;
    assert!(recall >= 0.95, "recall {recall}");
    let high_conf_fps = result
        .assets
        .iter()
        .filter(|a| a.confidence >= 0.9 && a.quantum_posture == "Vulnerable")
        .filter(|a| {
            !must
                .iter()
                .any(|exp| a.path.ends_with(exp["path"].as_str().unwrap()))
        })
        .count();
    let precision_denom = result
        .assets
        .iter()
        .filter(|a| a.confidence >= 0.9)
        .count()
        .max(1);
    let precision = 1.0 - (high_conf_fps as f64 / precision_denom as f64);
    assert!(
        precision >= 0.80,
        "precision {precision} fps={high_conf_fps}"
    );
}
