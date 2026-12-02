//! End-to-end: `dns.client_subnet` injects an EDNS Client Subnet option (RFC 7871) into queries
//! sent to the upstream. A real UDP DNS server records the ECS option it receives; after a
//! resolve we assert the configured CIDR reached the wire.

use std::net::Ipv4Addr;
use std::sync::{Arc, Mutex};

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

async fn udp_dns_upstream(observed: Arc<Mutex<Option<Vec<u8>>>>) -> u16 {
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
            if let Some(ecs) = query.client_subnet() {
                *observed.lock().unwrap() = Some(ecs.to_vec());
            }
            let mut response = Message::response_for(&query, anovex_dns::ResponseCode::NOERROR);
            let name = query.question().unwrap().name.clone();
            response.answers.push(Record {
                name,
                rtype: RecordType::A,
                class: 1,
                ttl: 600,
                rdata: RData::A(Ipv4Addr::new(198, 51, 100, 21)),
            });
            let _ = socket.send_to(&response.to_bytes(), peer).await;
        }
    });
    port
}

fn config(dns_port: u16, upstream_port: u16, subnet: &str) -> String {
    format!(
        r#"
[log]
level = "warn"

[dns]
listen = "127.0.0.1"
listen_port = {dns_port}
client_subnet = "{subnet}"

[[dns.servers]]
tag = "upstream"
address = "127.0.0.1"
server_port = {upstream_port}

[[dns.rules]]
domain_suffix = ["ecs.example"]
server = "upstream"

[[outbounds]]
tag = "direct"
type = "direct"

[route]
final = "direct"
"#
    )
}

#[tokio::test]
async fn client_subnet_reaches_upstream() {
    let observed = Arc::new(Mutex::new(None));
    let upstream_port = udp_dns_upstream(observed.clone()).await;
    let cfg = Config::parse_str(&config(free_port(), upstream_port, "203.0.113.0/24")).unwrap();
    let runtime = Runtime::start(&cfg).await.unwrap();
    let engine = runtime.dns_engine().unwrap();
    engine
        .resolve(
            "ecs.example",
            anovex_dns::router::Strategy::PreferIpv4,
            &anovex_dns::router::DnsQueryMeta::default(),
        )
        .await
        .expect("resolve succeeds");
    runtime.shutdown();
    runtime.wait().await;

    let ecs = observed
        .lock()
        .unwrap()
        .clone()
        .expect("upstream saw ECS option");
    assert_eq!(&ecs[..4], &[0, 1, 24, 0], "family=1, source=/24, scope=0");
    assert_eq!(&ecs[4..], &[203, 0, 113], "network address 203.0.113.0");
}

#[tokio::test]
async fn no_client_subnet_by_default() {
    let observed = Arc::new(Mutex::new(None));
    let upstream_port = udp_dns_upstream(observed.clone()).await;
    let mut cfg_text = config(free_port(), upstream_port, "203.0.113.0/24");
    cfg_text = cfg_text.replace("client_subnet = \"203.0.113.0/24\"\n", "");
    let cfg = Config::parse_str(&cfg_text).unwrap();
    let runtime = Runtime::start(&cfg).await.unwrap();
    let engine = runtime.dns_engine().unwrap();
    engine
        .resolve(
            "ecs.example",
            anovex_dns::router::Strategy::PreferIpv4,
            &anovex_dns::router::DnsQueryMeta::default(),
        )
        .await
        .expect("resolve succeeds");
    runtime.shutdown();
    runtime.wait().await;
    assert!(observed.lock().unwrap().is_none(), "no ECS without config");
}
