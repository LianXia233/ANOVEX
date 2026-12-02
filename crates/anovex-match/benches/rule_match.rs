//! Performance benchmarks for rule matching: large domain sets, suffix/keyword/regex matching,
//! and multi-field `CompiledRuleSet` evaluation. Run with
//! `cargo bench -p anovex-match --bench rule_match`.

use std::hint::black_box;

use anovex_match::{CompiledRuleSet, DomainMatcher, MatchContext};
use criterion::{criterion_group, criterion_main, Criterion};

fn domain_matcher_with(n: usize, regex: bool) -> DomainMatcher {
    let suffix: Vec<String> = (0..n / 2).map(|i| format!("suffix{i}.com")).collect();
    let exact: Vec<String> = (0..n / 4).map(|i| format!("exact{i}.net")).collect();
    let keyword: Vec<String> = (0..n / 8).map(|i| format!("kw{i}")).collect();
    let regexes: Vec<String> = if regex {
        (0..4)
            .map(|i| format!("^regex{i}[0-9]+\\.example\\.org$"))
            .collect()
    } else {
        Vec::new()
    };
    DomainMatcher::build(&exact, &suffix, &keyword, &regexes).expect("valid matcher")
}

fn bench_domain_matcher(c: &mut Criterion) {
    let mut group = c.benchmark_group("rule_match/domain");
    for n in [512usize, 8192] {
        let matcher = domain_matcher_with(n, false);
        group.bench_function(format!("plain/n={n}"), |b| {
            b.iter(|| {
                black_box(matcher.matches("exact7.net"));
                black_box(matcher.matches("host.suffix42.com"));
                black_box(matcher.matches("not-in-any-set.org"));
            });
        });
    }
    let regex_matcher = domain_matcher_with(2048, true);
    group.bench_function("with_regex/n=2048", |b| {
        b.iter(|| {
            black_box(regex_matcher.matches("regex3abc123.example.org"));
        });
    });
    group.finish();
}

fn bench_rule_set(c: &mut Criterion) {
    let matcher = domain_matcher_with(4096, false);
    let mut set = CompiledRuleSet::default();
    set.tag = "bench".into();
    set.domains = matcher;
    let ctx = MatchContext {
        domain: Some("host.suffix100.com"),
        dest_port: Some(443),
        network: Some("tcp"),
        ..Default::default()
    };
    c.bench_function("rule_match/compiled_rule_set", |b| {
        b.iter(|| black_box(set.matches(&ctx)));
    });
}

fn bench_hit_vs_miss(c: &mut Criterion) {
    let matcher = domain_matcher_with(4096, false);
    let mut group = c.benchmark_group("rule_match/hit_vs_miss");
    group.bench_function("hit", |b| {
        b.iter(|| black_box(matcher.matches("exact3.net")));
    });
    group.bench_function("miss", |b| {
        b.iter(|| black_box(matcher.matches("zzz-not-present.invalid")));
    });
    group.finish();
}

criterion_group!(
    benches,
    bench_domain_matcher,
    bench_rule_set,
    bench_hit_vs_miss
);
criterion_main!(benches);
