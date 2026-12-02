//! End-to-end: `dns.reverse_mapping` records resolved `IP → domain` mappings that can be
//! recovered via the DNS engine's reverse lookup. A real UDP DNS upstream answers with a fixed
//! A record; after resolving, the mapping must be present (and absent when the option is off).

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
                rdata: RData::A(Ipv4Addr::new(198, 51, 100, 9)),
            });
            let _ = socket.send_to(&response.to_bytes(), peer).await;
        }
    });
    port
}

fn config(dns_port: u16, upstream_port: u16, reverse: bool) -> String {
    format!(
        r#"
[log]
level = "warn"

[dns]
listen = "127.0.0.1"
listen_port = {dns_port}
reverse_mapping = {reverse}

[[dns.servers]]
tag = "upstream"
address = "127.0.0.1"
server_port = {upstream_port}

[[dns.rules]]
domain_suffix = ["reverse.example"]
server = "upstream"

[[outbounds]]
tag = "direct"
type = "direct"

[route]
final = "direct"
"#
    )
}

async fn resolve_and_check(reverse: bool) -> (Vec<std::net::IpAddr>, Option<String>) {
    let upstream_port = udp_dns_upstream().await;
    let cfg =
        Config::parse_str(&config(free_port(), upstream_port, reverse)).expect("config parses");
    let runtime = Runtime::start(&cfg).await.expect("runtime starts");
    let engine = runtime.dns_engine().expect("dns engine");
    let ips = engine
        .resolve(
            "reverse.example",
            anovex_dns::router::Strategy::PreferIpv4,
            &anovex_dns::router::DnsQueryMeta::default(),
        )
        .await
        .expect("resolve succeeds");
    let looked_up = engine.reverse_lookup("198.51.100.9".parse().unwrap());
    runtime.shutdown();
    runtime.wait().await;
    (ips, looked_up)
}

#[tokio::test]
async fn reverse_mapping_records_resolved_domain() {
    let (ips, looked_up) = resolve_and_check(true).await;
    assert!(ips
        .iter()
        .any(|ip| *ip == "198.51.100.9".parse::<std::net::IpAddr>().unwrap()));
    assert_eq!(looked_up.as_deref(), Some("reverse.example"));
}

#[tokio::test]
async fn reverse_mapping_disabled_records_nothing() {
    let (_, looked_up) = resolve_and_check(false).await;
    assert!(
        looked_up.is_none(),
        "disabled reverse_mapping must not record: {looked_up:?}"
    );
}
