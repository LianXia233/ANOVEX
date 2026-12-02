//! DNS engine observability + AtomDNS-aligned capabilities E2E:
//! - `/flclash/api/dns/upstreams`: per-upstream stats, cache hit ratio, hot-domain ranking
//! - `/flclash/api/dns/queries`: WebUI-shaped query log
//! - `[dns.prewarm]` requery keeps hot domains warm without any client query
//! - DNS rules with `source_ip_cidr`: client-IP-based routing for DNS server inbound queries

use std::sync::Arc;
use std::time::Duration;

use anovex_dns::message::Message;
use anovex_option::Config;
use anovex_runtime::Runtime;
use serde_json::{json, Value};
use tokio::net::UdpSocket;
use tokio::sync::Mutex;

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// Mock UDP DNS upstream answering every A query with 198.51.100.7 while recording names.
async fn recording_upstream(queries: Arc<Mutex<Vec<String>>>) -> u16 {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = socket.local_addr().unwrap().port();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 4096];
        loop {
            let Ok((len, peer)) = socket.recv_from(&mut buf).await else {
                break;
            };
            let Ok(query) = Message::parse(&buf[..len]) else {
                continue;
            };
            if let Some(question) = query.questions.first() {
                queries
                    .lock()
                    .await
                    .push(question.name.to_string().trim_end_matches('.').to_string());
            }
            let mut response = Message::response_for(&query, anovex_dns::ResponseCode::NOERROR);
            if let Some(q) = query.question() {
                response.answers.push(anovex_dns::message::Record {
                    name: q.name.clone(),
                    rtype: anovex_dns::record::RecordType::A,
                    class: 1,
                    ttl: 300,
                    rdata: anovex_dns::record::RData::A("198.51.100.7".parse().unwrap()),
                });
            }
            let _ = socket.send_to(&response.to_bytes(), peer).await;
        }
    });
    port
}

fn auth_client(secret: &str) -> reqwest::Client {
    let mut headers = reqwest::header::HeaderMap::new();
    headers.insert(
        "x-flclash-secret",
        reqwest::header::HeaderValue::from_str(secret).unwrap(),
    );
    reqwest::Client::builder()
        .default_headers(headers)
        .build()
        .unwrap()
}

/// Engine observability: a resolve through the DNS server inbound shows up in
/// /dns/upstreams (stats + top domain ranking) and /dns/queries (WebUI shape).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dns_upstreams_and_queries_endpoints_track_engine_activity() {
    let queries = Arc::new(Mutex::new(Vec::new()));
    let upstream_port = recording_upstream(Arc::clone(&queries)).await;
    let dns_port = free_port();
    let clash_port = free_port();
    let text = format!(
        r#"
[experimental.clash_api]
external_controller = "127.0.0.1:{clash_port}"
secret = "k"

[[dns.servers]]
tag = "up-a"
type = "udp"
server = "127.0.0.1"
server_port = {upstream_port}

[dns]
listen = "127.0.0.1"
listen_port = {dns_port}

[[outbounds]]
tag = "direct"
type = "direct"

[route]
final = "direct"
"#
    );
    let cfg = Config::parse_str(&text).expect("config parses");
    let runtime = Runtime::start(&cfg).await.expect("runtime starts");
    let client = auth_client("k");
    let base = format!("http://127.0.0.1:{clash_port}/flclash/api");

    // Drive a real query through the DNS server inbound (UDP, from 127.0.0.1).
    let mut query = Message::new_query(
        7,
        anovex_dns::Name::parse("rank.example.test").unwrap(),
        anovex_dns::record::RecordType::A,
    );
    query.set_edns(1232, false);
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    socket
        .send_to(&query.to_bytes(), ("127.0.0.1", dns_port))
        .await
        .unwrap();
    let mut buf = vec![0u8; 4096];
    let (len, _) = tokio::time::timeout(Duration::from_secs(5), socket.recv_from(&mut buf))
        .await
        .expect("dns reply timeout")
        .expect("dns reply");
    let reply = Message::parse(&buf[..len]).expect("reply parses");
    assert!(reply
        .answer_ips()
        .contains(&"198.51.100.7".parse().unwrap()));

    // /dns/upstreams: stats + ranking reflect the real query.
    let upstreams: Value = client
        .get(format!("{base}/dns/upstreams"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let rows = upstreams["upstreams"].as_array().expect("upstream rows");
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["tag"], json!("up-a"));
    assert!(rows[0]["queries"].as_u64().unwrap() >= 1);
    assert_eq!(rows[0]["failures"], json!(0));
    let top = upstreams["topDomains"].as_array().expect("top domains");
    assert!(
        top.iter()
            .any(|entry| entry["name"] == json!("rank.example.test")),
        "hot-domain ranking must contain the queried domain: {upstreams}"
    );
    assert!(upstreams["total"].as_u64().unwrap() >= 1);
    assert!(upstreams["cacheHitRatio"].is_number());

    // /dns/queries: WebUI-shaped rows with domain/origin/result/elapsed/cached.
    let list: Value = client
        .get(format!("{base}/dns/queries"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let rows = list.as_array().expect("query rows array");
    assert!(
        rows.iter()
            .any(|row| row["domain"] == json!("rank.example.test")
                && row["origin"] == json!("up-a")
                && row["result"] == json!("198.51.100.7")
                && row["qtype"] == json!("A")),
        "query log row shape mismatch: {list}"
    );

    // /dns/flush purges and still answers via the upstream afterwards.
    let flushed: Value = client
        .post(format!("{base}/dns/flush"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(flushed["purged"].as_u64().unwrap() >= 1);

    runtime.shutdown();
    runtime.wait().await;
}

/// `[dns.prewarm]` requery: the engine resolves hot domains on its own interval — the
/// upstream sees queries with no client traffic at all.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn prewarm_requery_resolves_configured_domains() {
    let queries = Arc::new(Mutex::new(Vec::new()));
    let upstream_port = recording_upstream(Arc::clone(&queries)).await;
    let text = format!(
        r#"
[[dns.servers]]
tag = "up-a"
type = "udp"
server = "127.0.0.1"
server_port = {upstream_port}

[dns.prewarm]
domains = ["hot.example.test"]
interval = "1s"

[[outbounds]]
tag = "direct"
type = "direct"

[route]
final = "direct"
"#
    );
    let cfg = Config::parse_str(&text).expect("config parses");
    let runtime = Runtime::start(&cfg).await.expect("runtime starts");

    // The prewarm ticker fires immediately and then on the interval; poll until seen.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(8);
    let mut seen = false;
    while tokio::time::Instant::now() < deadline {
        if queries
            .lock()
            .await
            .iter()
            .any(|name| name == "hot.example.test")
        {
            seen = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    assert!(
        seen,
        "prewarm must requery the configured domain without client traffic"
    );

    runtime.shutdown();
    runtime.wait().await;
}

/// Client-IP-based DNS routing: DNS rules with `source_ip_cidr` steer queries from the DNS
/// server inbound to the matching upstream (AtomDNS 按客户端分流 alignment).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dns_rules_route_by_client_ip() {
    let seen_a = Arc::new(Mutex::new(Vec::new()));
    let seen_b = Arc::new(Mutex::new(Vec::new()));
    let port_a = recording_upstream(Arc::clone(&seen_a)).await;
    let port_b = recording_upstream(Arc::clone(&seen_b)).await;
    let dns_port = free_port();
    let text = format!(
        r#"
[[dns.servers]]
tag = "up-a"
type = "udp"
server = "127.0.0.1"
server_port = {port_a}

[[dns.servers]]
tag = "up-b"
type = "udp"
server = "127.0.0.1"
server_port = {port_b}

[dns]
listen = "127.0.0.1"
listen_port = {dns_port}

[[dns.rules]]
source_ip_cidr = ["127.0.0.0/8"]
server = "up-a"

[[outbounds]]
tag = "direct"
type = "direct"

[route]
final = "direct"
"#
    );
    let cfg = Config::parse_str(&text).expect("config parses");
    let runtime = Runtime::start(&cfg).await.expect("runtime starts");

    let query = Message::new_query(
        9,
        anovex_dns::Name::parse("client.example.test").unwrap(),
        anovex_dns::record::RecordType::A,
    );
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    socket
        .send_to(&query.to_bytes(), ("127.0.0.1", dns_port))
        .await
        .unwrap();
    let mut buf = vec![0u8; 4096];
    let (len, _) = tokio::time::timeout(Duration::from_secs(5), socket.recv_from(&mut buf))
        .await
        .expect("dns reply timeout")
        .expect("dns reply");
    let reply = Message::parse(&buf[..len]).expect("reply parses");
    assert!(!reply.answer_ips().is_empty());

    let a = seen_a.lock().await.clone();
    let b = seen_b.lock().await.clone();
    assert!(
        a.iter().any(|name| name == "client.example.test"),
        "client 127.0.0.1 must route to up-a via source_ip_cidr"
    );
    assert!(
        b.iter().all(|name| name != "client.example.test"),
        "up-b must not receive client-routed queries"
    );

    runtime.shutdown();
    runtime.wait().await;
}

/// Config-level guards: prewarm requires domains, optimistic interval parses.
#[test]
fn prewarm_and_optimistic_config_semantics() {
    let ok = r#"
[[dns.servers]]
tag = "up"
address = "223.5.5.5"

[dns.optimistic]
enabled = true
interval = "120s"

[dns.prewarm]
domains = ["a.example", "b.example"]
interval = "60s"

[[outbounds]]
tag = "direct"
type = "direct"
"#;
    let cfg = Config::parse_str(ok).expect("valid config");
    let prewarm = cfg.dns.prewarm.as_ref().expect("prewarm section");
    assert_eq!(prewarm.domains, vec!["a.example", "b.example"]);
    assert_eq!(
        prewarm.interval.as_ref().map(|d| d.get().as_secs()),
        Some(60)
    );
    let optimistic = cfg.dns.optimistic.as_ref().expect("optimistic section");
    assert_eq!(
        optimistic.interval.as_ref().map(|d| d.get().as_secs()),
        Some(120)
    );

    let bad = r#"
[[dns.servers]]
tag = "up"
address = "223.5.5.5"

[dns.prewarm]
domains = []

[[outbounds]]
tag = "direct"
type = "direct"
"#;
    assert!(
        Config::parse_str(bad).is_err(),
        "empty prewarm domains must be rejected"
    );
}
