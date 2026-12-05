//! Performance benchmarks for the DNS cache: insertion, hot-cache lookup, optimistic stale
//! lookup, and LRU eviction pressure. Run with `cargo bench -p anovex-dns --bench dns_cache`.

use std::hint::black_box;
use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::Duration;

use anovex_dns::cache::{CacheKey, DnsCache};
use anovex_dns::message::{Message, Record};
use anovex_dns::name::Name;
use anovex_dns::record::{RData, RecordType};
use criterion::{criterion_group, criterion_main, Criterion};

fn response_for(name: &str) -> Message {
    let query = Message::new_query(1, Name::parse(name).unwrap(), RecordType::A);
    let mut response = Message::response_for(&query, anovex_dns::ResponseCode::NOERROR);
    response.answers.push(Record {
        name: query.question().unwrap().name.clone(),
        rtype: RecordType::A,
        class: 1,
        ttl: 300,
        rdata: RData::A(Ipv4Addr::new(93, 184, 216, 34)),
    });
    response
}

fn key_for(name: &str) -> CacheKey {
    CacheKey {
        name: Name::parse(name).unwrap(),
        qtype: RecordType::A.code(),
        qclass: 1,
    }
}

fn bench_insert(c: &mut Criterion) {
    let mut group = c.benchmark_group("dns_cache/insert");
    for capacity in [256usize, 8192] {
        group.bench_function(format!("cap={capacity}"), |b| {
            b.iter(|| {
                let cache = DnsCache::new(capacity, 60, 3600);
                for i in 0..512 {
                    let name = format!("host{i}.example.com");
                    cache.insert(key_for(&name), response_for(&name));
                }
                black_box(cache);
            });
        });
    }
    group.finish();
}

fn bench_hot_lookup(c: &mut Criterion) {
    let cache = DnsCache::new(8192, 60, 3600);
    for i in 0..2048 {
        let name = format!("host{i}.example.com");
        cache.insert(key_for(&name), response_for(&name));
    }
    let keys: Vec<CacheKey> = (0..2048)
        .map(|i| key_for(&format!("host{i}.example.com")))
        .collect();
    let mut idx = 0usize;
    c.bench_function("dns_cache/get_hot", |b| {
        b.iter(|| {
            let key = &keys[idx % keys.len()];
            idx += 1;
            black_box(cache.get(key));
        });
    });
}

fn bench_optimistic_lookup(c: &mut Criterion) {
    let cache = DnsCache::new(8192, 0, 0);
    for i in 0..1024 {
        let name = format!("stale{i}.example.com");
        cache.insert(key_for(&name), response_for(&name));
    }
    let keys: Vec<CacheKey> = (0..1024)
        .map(|i| key_for(&format!("stale{i}.example.com")))
        .collect();
    let mut idx = 0usize;
    c.bench_function("dns_cache/get_optimistic", |b| {
        b.iter(|| {
            let key = &keys[idx % keys.len()];
            idx += 1;
            black_box(cache.get_optimistic(key, Duration::from_secs(30)));
        });
    });
}

fn bench_lru_pressure(c: &mut Criterion) {
    let mut group = c.benchmark_group("dns_cache/lru_pressure");
    group.bench_function("cap=512/insert+evict-4096", |b| {
        b.iter(|| {
            let cache: Arc<DnsCache> = DnsCache::new(512, 60, 3600);
            for i in 0..4096 {
                let name = format!("churn{i}.example.com");
                cache.insert(key_for(&name), response_for(&name));
            }
            black_box(cache);
        });
    });
    group.finish();
}

fn bench_disable_expire(c: &mut Criterion) {
    let cache = DnsCache::with_disable_expire(8192, 60, 3600, true);
    for i in 0..2048 {
        let name = format!("perm{i}.example.com");
        cache.insert(key_for(&name), response_for(&name));
    }
    let keys: Vec<CacheKey> = (0..2048)
        .map(|i| key_for(&format!("perm{i}.example.com")))
        .collect();
    let mut idx = 0usize;
    c.bench_function("dns_cache/disable_expire_get", |b| {
        b.iter(|| {
            let key = &keys[idx % keys.len()];
            idx += 1;
            black_box(cache.get(key));
        });
    });
}

fn bench_concurrent_lookup(c: &mut Criterion) {
    let cache: Arc<DnsCache> = DnsCache::new(8192, 60, 3600);
    for i in 0..2048 {
        let name = format!("host{i}.example.com");
        cache.insert(key_for(&name), response_for(&name));
    }
    let keys = Arc::new(
        (0..2048)
            .map(|i| key_for(&format!("host{i}.example.com")))
            .collect::<Vec<_>>(),
    );
    let mut group = c.benchmark_group("dns_cache/concurrent_get");
    for threads in [1usize, 4, 8] {
        group.bench_function(format!("threads={threads}"), |b| {
            b.iter_custom(|iters| {
                let mut total = Duration::ZERO;
                for _ in 0..iters {
                    let barrier = Arc::new(std::sync::Barrier::new(threads));
                    let mut handles = Vec::new();
                    let start = std::time::Instant::now();
                    for t in 0..threads {
                        let cache = Arc::clone(&cache);
                        let keys = Arc::clone(&keys);
                        let barrier = Arc::clone(&barrier);
                        handles.push(std::thread::spawn(move || {
                            barrier.wait();
                            let mut idx = t;
                            let mut hits = 0usize;
                            for _ in 0..2000 {
                                let key = &keys[idx % keys.len()];
                                idx += threads;
                                if cache.get(key).is_some() {
                                    hits += 1;
                                }
                            }
                            black_box(hits);
                        }));
                    }
                    for h in handles {
                        h.join().unwrap();
                    }
                    total += start.elapsed();
                }
                total
            });
        });
    }
    group.finish();
}

criterion_group!(
    benches,
    bench_insert,
    bench_hot_lookup,
    bench_optimistic_lookup,
    bench_lru_pressure,
    bench_disable_expire,
    bench_concurrent_lookup
);
criterion_main!(benches);
