//! End-to-end: `dns.servers[].detour` tunnels a TCP/DoT DNS query through a configured
//! outbound instead of dialing directly. A real TCP DNS server answers; the query is routed
//! through the `direct` outbound via OutboundConnector, exercising registry lookup, detour
//! validation and the boxed-stream transport path.

use std::net::Ipv4Addr;

use anovex_dns::message::{Message, Record};
use anovex_dns::record::{RData, RecordType};
use anovex_option::Config;
use anovex_runtime::Runtime;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// Starts a TCP DNS server (2-byte length prefix) that answers every query with 198.51.100.9.
async fn tcp_dns_upstream() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut len_buf = [0u8; 2];
                if socket.read_exact(&mut len_buf).await.is_err() {
                    return;
                }
                let len = u16::from_be_bytes(len_buf) as usize;
                let mut body = vec![0u8; len];
                if socket.read_exact(&mut body).await.is_err() {
                    return;
                }
                let Ok(query) = Message::parse(&body) else {
                    return;
                };
                let mut response = Message::response_for(&query, anovex_dns::ResponseCode::NOERROR);
                let name = query.question().unwrap().name.clone();
                response.answers.push(Record {
                    name,
                    rtype: RecordType::A,
                    class: 1,
                    ttl: 300,
                    rdata: RData::A(Ipv4Addr::new(198, 51, 100, 9)),
                });
                let bytes = response.to_bytes();
                let mut framed = Vec::with_capacity(bytes.len() + 2);
                framed.extend_from_slice(&(bytes.len() as u16).to_be_bytes());
                framed.extend_from_slice(&bytes);
                let _ = socket.write_all(&framed).await;
            });
        }
    });
    port
}

fn config(dns_port: u16, upstream_port: u16, detour: &str) -> String {
    format!(
        r#"
[log]
level = "warn"

[dns]
listen = "127.0.0.1"
listen_port = {dns_port}

[[dns.servers]]
tag = "detoured"
type = "tcp"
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
async fn tcp_dns_query_tunnels_through_detour_outbound() {
    let upstream_port = tcp_dns_upstream().await;
    let cfg =
        Config::parse_str(&config(free_port(), upstream_port, "direct")).expect("config parses");
    let runtime = Runtime::start(&cfg).await.expect("runtime starts");
    let engine = runtime.dns_engine().expect("dns engine");
    let ips = engine
        .resolve(
            "detour.example",
            anovex_dns::router::Strategy::PreferIpv4,
            &anovex_dns::router::DnsQueryMeta::default(),
        )
        .await
        .expect("resolve via detour succeeds");
    assert!(ips
        .iter()
        .any(|ip| *ip == "198.51.100.9".parse::<std::net::IpAddr>().unwrap()));
    runtime.shutdown();
    runtime.wait().await;
}

#[tokio::test]
async fn detour_rejects_unknown_outbound() {
    let bad_ref = config(free_port(), 53, "missing-outbound");
    // Unknown detour references are rejected at config validation time.
    assert!(
        Config::parse_str(&bad_ref).is_err(),
        "unknown detour outbound must be rejected"
    );

    // UDP detour is now supported (see udp_detour_e2e.rs); an unreachable upstream with a valid
    // detour still builds successfully — a query simply times out, which is a different path.
    let udp_detour = config(free_port(), 53, "direct").replace("type = \"tcp\"", "type = \"udp\"");
    assert!(
        Config::parse_str(&udp_detour).is_ok(),
        "udp detour config must now be accepted"
    );
}
