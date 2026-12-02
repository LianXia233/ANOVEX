//! Performance benchmarks for the probe engine's CPU-side work: report aggregation
//! (success rate, jitter, P50/P95) and request scheduling helpers (dedupe keys, effective ports).
//! Live network probing is intentionally excluded — it is I/O-bound, not scheduler-bound.
//! Run with `cargo bench -p anovex-probe --bench probe_sched`.

use std::hint::black_box;

use anovex_probe::task::SampleStatus;
use anovex_probe::{ProbeReport, ProbeRequest, Sample, Target};
use criterion::{criterion_group, criterion_main, Criterion};

fn report_with(samples: usize, failures: usize) -> ProbeReport {
    let req = ProbeRequest::new(Target::host("bench.example.com")).port(443);
    let mut report = ProbeReport::new(&req);
    for i in 0..samples {
        let failed = i < failures;
        report.samples.push(Sample {
            total_ms: 10.0 + (i % 97) as f64 * 0.37,
            status: if failed {
                SampleStatus::Failure
            } else {
                SampleStatus::Success
            },
            error: if failed { Some("timeout".into()) } else { None },
        });
    }
    report
}

fn bench_finalize(c: &mut Criterion) {
    let mut group = c.benchmark_group("probe_sched/finalize");
    for n in [10usize, 100, 1000] {
        let report = report_with(n, n / 10);
        group.bench_function(format!("samples={n}"), |b| {
            b.iter(|| {
                let mut r = report.clone();
                r.finalize();
                black_box(r);
            });
        });
    }
    group.finish();
}

fn bench_dedupe_key(c: &mut Criterion) {
    let req = ProbeRequest::new(Target::host("bench.example.com"))
        .port(443)
        .https();
    c.bench_function("probe_sched/dedupe_key", |b| {
        b.iter(|| black_box(req.dedupe_key()));
    });
}

fn bench_effective_port(c: &mut Criterion) {
    let reqs: Vec<ProbeRequest> = ["http", "https", "tls"]
        .iter()
        .map(|p| {
            let mut r = ProbeRequest::new(Target::host("bench.example.com"));
            match *p {
                "https" => r = r.https(),
                "tls" => r = r.tls(),
                _ => r = r.http(),
            }
            r
        })
        .collect();
    let mut idx = 0usize;
    c.bench_function("probe_sched/effective_port", |b| {
        b.iter(|| {
            let r = &reqs[idx % reqs.len()];
            idx += 1;
            black_box(r.effective_port());
        });
    });
}

fn bench_report_new(c: &mut Criterion) {
    c.bench_function("probe_sched/report_new", |b| {
        b.iter(|| {
            let req = ProbeRequest::new(Target::host("bench.example.com")).port(80);
            black_box(ProbeReport::new(&req));
        });
    });
}

criterion_group!(
    benches,
    bench_finalize,
    bench_dedupe_key,
    bench_effective_port,
    bench_report_new
);
criterion_main!(benches);
