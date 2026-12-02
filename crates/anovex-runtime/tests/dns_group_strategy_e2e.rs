//! End-to-end: `[[dns.groups]].strategy` is applied to real upstream responses.
//!
//! A real UDP DNS server answers every query with both A and AAAA records. A group with
//! `strategy = "ipv4_only"` fronts that server; resolving through the group must yield only
//! IPv4 addresses. A second run with `ipv6_only` must yield only IPv6.

use std::net::Ipv4Addr;

use anovex_dns::message::{Message, Record};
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

/// Returns the bound UDP port of a server that answers every query with A + AAAA records.
async fn dual_stack_upstream() -> u16 {
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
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
                name: name.clone(),
                rtype: RecordType::Aaaa,
                class: 1,
                ttl: 300,
                rdata: RData::Aaaa("2001:db8::1".parse().unwrap()),
            });
            response.answers.push(Record {
                name,
                rtype: RecordType::A,
                class: 1,
                ttl: 300,
                rdata: RData::A(Ipv4Addr::new(203, 0, 113, 7)),
            });
            let _ = socket.send_to(&response.to_bytes(), peer).await;
        }
    });
    port
}

fn config(dns_port: u16, upstream_port: u16, strategy: &str) -> String {
    format!(
        r#"
[log]
level = "warn"

[dns]
listen = "127.0.0.1"
listen_port = {dns_port}
strategy = "prefer_ipv4"

[[dns.servers]]
tag = "upstream"
address = "127.0.0.1"
server_port = {upstream_port}

[[dns.groups]]
tag = "filtered"
servers = ["upstream"]
strategy = "{strategy}"

[[dns.rules]]
domain_suffix = ["example.com"]
server = "filtered"

[route]
final = "direct"

[[outbounds]]
tag = "direct"
type = "direct"
"#
    )
}

async fn resolve_via_group(strategy: &str) -> Vec<std::net::IpAddr> {
    let upstream_port = dual_stack_upstream().await;
    let cfg =
        Config::parse_str(&config(free_port(), upstream_port, strategy)).expect("config parses");
    let runtime = Runtime::start(&cfg).await.expect("runtime starts");
    let engine = runtime.dns_engine().expect("dns engine");
    let result = engine
        .resolve(
            "strategy.example.com",
            anovex_dns::router::Strategy::PreferIpv4,
            &anovex_dns::router::DnsQueryMeta::default(),
        )
        .await
        .expect("resolve succeeds");
    runtime.shutdown();
    runtime.wait().await;
    result
}

#[tokio::test]
async fn group_ipv4_only_yields_only_v4() {
    let ips = resolve_via_group("ipv4_only").await;
    assert!(!ips.is_empty(), "expected at least one address");
    assert!(
        ips.iter().all(|ip| ip.is_ipv4()),
        "ipv4_only group leaked IPv6: {ips:?}"
    );
    // The upstream's A record is 203.0.113.7.
    assert!(ips
        .iter()
        .any(|ip| *ip == "203.0.113.7".parse::<std::net::IpAddr>().unwrap()));
}

#[tokio::test]
async fn group_ipv6_only_yields_only_v6() {
    let ips = resolve_via_group("ipv6_only").await;
    assert!(!ips.is_empty(), "expected at least one address");
    assert!(
        ips.iter().all(|ip| ip.is_ipv6()),
        "ipv6_only group leaked IPv4: {ips:?}"
    );
    assert!(ips
        .iter()
        .any(|ip| *ip == "2001:db8::1".parse::<std::net::IpAddr>().unwrap()));
}
