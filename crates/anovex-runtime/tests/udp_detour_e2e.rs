//! End-to-end: `dns.servers[].detour` with `type = "udp"` tunnels UDP DNS datagrams through the
//! configured outbound's UDP session (`OutboundUdp`) instead of dialing the upstream directly.
//! A real UDP DNS server answers; the query travels through `DirectOutbound::connect_udp_session`,
//! exercising config validation, registry lookup, `OutboundDatagramConnector` and the boxed
//! `DatagramSocket` exchange path (sing-box DNS detour semantics).

use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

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

struct UdpDnsUpstream {
    port: u16,
    queries: Arc<AtomicUsize>,
}

/// Starts a UDP DNS server that answers every query with 198.51.100.33 and counts questions.
async fn udp_dns_upstream() -> UdpDnsUpstream {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = socket.local_addr().unwrap().port();
    let queries = Arc::new(AtomicUsize::new(0));
    let counter = queries.clone();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 4096];
        loop {
            let Ok((n, from)) = socket.recv_from(&mut buf).await else {
                break;
            };
            let Ok(query) = Message::parse(&buf[..n]) else {
                continue;
            };
            counter.fetch_add(1, Ordering::SeqCst);
            let mut response = Message::response_for(&query, anovex_dns::ResponseCode::NOERROR);
            if let Some(q) = query.question() {
                response.answers.push(Record {
                    name: q.name.clone(),
                    rtype: RecordType::A,
                    class: 1,
                    ttl: 300,
                    rdata: RData::A(Ipv4Addr::new(198, 51, 100, 33)),
                });
            }
            let _ = socket.send_to(&response.to_bytes(), from).await;
        }
    });
    UdpDnsUpstream { port, queries }
}

fn config(dns_port: u16, upstream_port: u16, transport: &str, detour: &str) -> String {
    format!(
        r#"
[log]
level = "warn"

[dns]
listen = "127.0.0.1"
listen_port = {dns_port}

[[dns.servers]]
tag = "detoured"
type = "{transport}"
address = "127.0.0.1"
server_port = {upstream_port}
detour = "{detour}"

[[dns.rules]]
domain_suffix = ["detour.example"]
server = "detoured"

[[outbounds]]
tag = "direct"
type = "direct"

[route]
final = "direct"
"#
    )
}

#[tokio::test]
async fn udp_dns_query_tunnels_through_detour_udp_session() {
    let upstream = udp_dns_upstream().await;
    let cfg = Config::parse_str(&config(free_port(), upstream.port, "udp", "direct"))
        .expect("udp detour config parses");
    let runtime = Runtime::start(&cfg).await.expect("runtime starts");
    let engine = runtime.dns_engine().expect("dns engine");
    let ips = engine
        .resolve(
            "detour.example",
            anovex_dns::router::Strategy::PreferIpv4,
            &anovex_dns::router::DnsQueryMeta::default(),
        )
        .await
        .expect("resolve via udp detour succeeds");
    assert!(ips
        .iter()
        .any(|ip| *ip == "198.51.100.33".parse::<IpAddr>().unwrap()));
    assert!(
        upstream.queries.load(Ordering::SeqCst) >= 1,
        "upstream must have received the tunnelled query"
    );
    runtime.shutdown();
    runtime.wait().await;
}

#[tokio::test]
async fn udp_detour_rejects_unknown_outbound() {
    let bad_ref = config(free_port(), 53, "udp", "missing-outbound");
    assert!(
        Config::parse_str(&bad_ref).is_err(),
        "unknown detour outbound must be rejected at validation"
    );
}

#[tokio::test]
async fn detour_still_rejects_unsupported_transports() {
    // quic/h3 have no proxied transport yet; detour must not be silently ignored.
    // (https detour is covered by https_detour_e2e.rs.)
    for transport in ["quic", "h3"] {
        let cfg = config(free_port(), 853, transport, "direct");
        let result = Runtime::start(&Config::parse_str(&cfg).unwrap()).await;
        assert!(
            result.is_err(),
            "detour for `{transport}` transport must be rejected"
        );
    }
}
