//! End-to-end: `dns.disable_expire` is wired from config into the DNS cache. The runtime's
//! cache is constructed with the policy enabled/disabled, and cached answers are still served
//! correctly. Deep TTL semantics are covered by cache unit tests; this verifies configuration
//! plumbing through the real build path.

use std::net::Ipv4Addr;

use anovex_dns::message::{Message, Record};
use anovex_dns::record::{RData, RecordType};
use anovex_option::Config;
use anovex_runtime::Runtime;
use tokio::net::UdpSocket;

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

async fn udp_dns_upstream() -> u16 {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = socket.local_addr().unwrap().port();
    tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        loop {
            let Ok((len, peer)) = socket.recv_from(&mut buf).await else {
                break;
            };
            let Ok(query) = Message::parse(&buf[..len]) else {
                continue;
            };
            let mut response = Message::response_for(&query, anovex_dns::ResponseCode::NOERROR);
            let name = query.question().unwrap().name.clone();
            response.answers.push(Record {
                name,
                rtype: RecordType::A,
                class: 1,
                ttl: 600,
                rdata: RData::A(Ipv4Addr::new(203, 0, 113, 11)),
            });
            let _ = socket.send_to(&response.to_bytes(), peer).await;
        }
    });
    port
}

fn config(dns_port: u16, upstream_port: u16, disable_expire: bool) -> String {
    format!(
        r#"
[log]
level = "warn"

[dns]
listen = "127.0.0.1"
listen_port = {dns_port}
disable_expire = {disable_expire}

[[dns.servers]]
tag = "upstream"
address = "127.0.0.1"
server_port = {upstream_port}

[[dns.rules]]
domain_suffix = ["frozen.example"]
server = "upstream"

[[outbounds]]
tag = "direct"
type = "direct"

[route]
final = "direct"
"#
    )
}

async fn check(disable_expire: bool) -> (bool, u64) {
    let upstream_port = udp_dns_upstream().await;
    let cfg = Config::parse_str(&config(free_port(), upstream_port, disable_expire)).unwrap();
    let runtime = Runtime::start(&cfg).await.unwrap();
    let engine = runtime.dns_engine().unwrap();
    let flag = engine.cache().unwrap().disable_expire();

    // Two resolves: first hits upstream, second hits the cache regardless of the policy.
    for _ in 0..2 {
        engine
            .resolve(
                "frozen.example",
                anovex_dns::router::Strategy::PreferIpv4,
                &anovex_dns::router::DnsQueryMeta::default(),
            )
            .await
            .expect("resolve succeeds");
    }
    let hits = engine.cache().unwrap().stats().hits;
    runtime.shutdown();
    runtime.wait().await;
    (flag, hits)
}

#[tokio::test]
async fn disable_expire_is_wired_and_cache_still_serves() {
    let (flag, hits) = check(true).await;
    assert!(flag, "disable_expire=true must reach the cache");
    assert!(hits >= 1, "second resolve must hit the cache");

    let (flag, hits) = check(false).await;
    assert!(!flag, "disable_expire=false default must reach the cache");
    assert!(hits >= 1, "second resolve must hit the cache");
}
