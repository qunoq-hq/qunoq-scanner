use criterion::{criterion_group, criterion_main, Criterion};
use qunoq_engine::{scan_path, ScanOptions};
use std::fs;
use std::path::PathBuf;
use std::time::Duration;

fn bench_scan(c: &mut Criterion) {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../corpus");
    if !root.exists() {
        return;
    }
    let mut group = c.benchmark_group("scan");
    group.measurement_time(Duration::from_secs(3));
    group.bench_function("corpus", |b| {
        b.iter(|| scan_path(&root, &ScanOptions::default()).unwrap())
    });
    group.finish();
}

fn bench_prefilter_negative(c: &mut Criterion) {
    let dir = tempfile::tempdir().unwrap();
    for i in 0..200 {
        fs::write(
            dir.path().join(format!("f{i}.txt")),
            "lorem ipsum dolor sit amet\n",
        )
        .unwrap();
    }
    c.bench_function("negative_walk", |b| {
        b.iter(|| scan_path(dir.path(), &ScanOptions::default()).unwrap())
    });
}

criterion_group!(benches, bench_scan, bench_prefilter_negative);
criterion_main!(benches);
