//! End-to-end: `experimental.cache_file` persists DNS cache entries across runtime restarts
//! and honours `cache_id`. Exercises the real runtime lifecycle, including the final flush on
//! graceful shutdown, not just the cache-file helper in isolation.

use std::net::Ipv4Addr;

use anovex_dns::cache::CacheKey;
use anovex_dns::message::{Message, Record};
use anovex_dns::name::Name;
use anovex_dns::record::{RData, RecordType};
use anovex_option::Config;
use anovex_runtime::Runtime;

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn config(dns_port: u16, cache_path: &str, cache_id: &str) -> String {
    format!(
        r#"
[log]
level = "warn"

[dns]
listen = "127.0.0.1"
listen_port = {dns_port}

[[dns.servers]]
tag = "local"
address = "127.0.0.1"
server_port = 9

[route]
final = "direct"

[[outbounds]]
tag = "direct"
type = "direct"

[experimental.cache_file]
enabled = true
path = "{cache_path}"
cache_id = "{cache_id}"
store_dns = true
store_fakeip = false
"#
    )
}

fn inject(cache: &std::sync::Arc<anovex_dns::cache::DnsCache>, name: &str) {
    let n = Name::parse(name).unwrap();
    let key = CacheKey {
        name: n.clone(),
        qtype: 1,
        qclass: 1,
    };
    let mut msg = Message::new_query(1, n.clone(), RecordType::A);
    msg.answers.push(Record {
        name: n,
        rtype: RecordType::A,
        class: 1,
        ttl: 600,
        rdata: RData::A(Ipv4Addr::new(9, 9, 9, 9)),
    });
    cache.insert(key, msg);
}

fn tmp_cache_path(tag: &str) -> String {
    std::env::temp_dir()
        .join(format!(
            "anovex-cachefile-e2e-{}-{tag}.json",
            std::process::id()
        ))
        .to_string_lossy()
        .replace('\\', "/")
}

#[tokio::test]
async fn cache_file_survives_restart_and_respects_cache_id() {
    let dns_port = free_port();
    let path = tmp_cache_path("restart");
    let _ = std::fs::remove_file(&path);

    // First runtime: inject an entry, then shut down so the final flush writes the file.
    let cfg = Config::parse_str(&config(dns_port, &path, "id-A")).expect("config parses");
    let runtime = Runtime::start(&cfg).await.expect("runtime starts");
    let cache = runtime
        .dns_engine()
        .expect("dns engine")
        .cache()
        .expect("cache enabled")
        .clone();
    inject(&cache, "persist.example");
    assert_eq!(cache.len(), 1);
    runtime.shutdown();
    runtime.wait().await;

    let bytes = std::fs::read(&path).expect("cache file written on shutdown");
    let doc: serde_json::Value = serde_json::from_slice(&bytes).expect("cache file is JSON");
    assert_eq!(doc["cache_id"], "id-A");
    assert!(!doc["dns"]["entries"].as_array().unwrap().is_empty());

    // Second runtime with the same cache_id: the entry is restored into the live cache.
    let cfg2 = Config::parse_str(&config(dns_port, &path, "id-A")).expect("config parses");
    let runtime2 = Runtime::start(&cfg2).await.expect("runtime restarts");
    let restored = runtime2
        .dns_engine()
        .expect("dns engine")
        .cache()
        .expect("cache enabled")
        .clone();
    assert!(
        !restored.is_empty(),
        "entry restored after restart with matching cache_id"
    );
    runtime2.shutdown();
    runtime2.wait().await;

    // A different cache_id invalidates the file: the cache starts empty.
    let cfg3 = Config::parse_str(&config(dns_port, &path, "id-B")).expect("config parses");
    let runtime3 = Runtime::start(&cfg3).await.expect("runtime restarts");
    assert_eq!(
        runtime3
            .dns_engine()
            .expect("dns engine")
            .cache()
            .expect("cache enabled")
            .len(),
        0,
        "mismatched cache_id discards the file"
    );
    runtime3.shutdown();
    runtime3.wait().await;

    let _ = std::fs::remove_file(&path);
}
