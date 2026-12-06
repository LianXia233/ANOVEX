//! End-to-end: a `type = "quic"` DNS server in the typed config is built into a real
//! `QuicTransport`, wired into the DNS engine, and resolves through a live quinn server.

use std::sync::Arc;
use std::time::Duration;

use anovex_dns::router::{DnsQueryMeta, Strategy};
use anovex_option::Config;
use anovex_runtime::Runtime;
use quinn::{Connection, Endpoint, ServerConfig};

const CERT: &str = include_str!("data/cert.pem");
const KEY: &str = include_str!("data/key.pem");

fn free_port() -> u16 {
    std::net::UdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn doq_server_config() -> ServerConfig {
    let certs: Vec<_> = rustls_pemfile::certs(&mut CERT.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    let key = rustls_pemfile::private_key(&mut KEY.as_bytes())
        .unwrap()
        .unwrap();
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut rustls_config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .unwrap();
    rustls_config.alpn_protocols = vec![b"doq".to_vec()];
    let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(rustls_config).unwrap();
    ServerConfig::with_crypto(Arc::new(crypto))
}

fn start_doq_server(port: u16) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let addr = format!("127.0.0.1:{port}").parse().unwrap();
        let endpoint = Endpoint::server(doq_server_config(), addr).unwrap();
        while let Some(incoming) = endpoint.accept().await {
            let Ok(connection): Result<Connection, _> = incoming.await else {
                continue;
            };
            tokio::spawn(async move {
                loop {
                    let Ok((mut send, mut recv)) = connection.accept_bi().await else {
                        break;
                    };
                    let mut len_buf = [0u8; 2];
                    if recv.read_exact(&mut len_buf).await.is_err() {
                        break;
                    }
                    let len = u16::from_be_bytes(len_buf) as usize;
                    let mut body = vec![0u8; len];
                    if recv.read_exact(&mut body).await.is_err() {
                        break;
                    }
                    let Ok(mut response) = anovex_dns::Message::parse(&body) else {
                        continue;
                    };
                    response.header.set_response(true);
                    response.header.set_ra(true);
                    response.answers.push(anovex_dns::Record {
                        name: anovex_dns::Name::parse("example.com").unwrap(),
                        rtype: anovex_dns::RecordType::A,
                        class: 1,
                        ttl: 60,
                        rdata: anovex_dns::RData::A(std::net::Ipv4Addr::new(127, 0, 0, 1)),
                    });
                    let bytes = response.to_bytes();
                    let _ = send.write_all(&(bytes.len() as u16).to_be_bytes()).await;
                    let _ = send.write_all(&bytes).await;
                    let _ = send.finish();
                }
            });
        }
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn quic_dns_server_resolves_through_engine() {
    let port = free_port();
    let server = start_doq_server(port);
    tokio::time::sleep(Duration::from_millis(30)).await;

    let text = format!(
        r#"
[log]
level = "warn"

[dns]
final = "doq-up"

[[dns.servers]]
tag = "doq-up"
type = "quic"
server = "127.0.0.1"
server_port = {port}
[dns.servers.tls]
insecure = true
server_name = "localhost"

[[outbounds]]
tag = "direct"
type = "direct"

[route]
final = "direct"
"#
    );
    let cfg = Config::parse_str(&text).expect("config parses");
    cfg.validate().expect("config validates");
    let quic_kind = cfg
        .dns
        .servers
        .iter()
        .find(|s| s.tag == "doq-up")
        .and_then(|s| s.resolve_type().ok())
        .expect("server type resolves");
    assert_eq!(quic_kind, "quic");
    let runtime = Runtime::start(&cfg).await.expect("runtime starts");
    let engine = runtime.dns_engine().expect("dns engine built");

    let ips = tokio::time::timeout(
        // A QUIC handshake costs a round trip plus crypto setup; under a full
        // `cargo test --workspace` on a 2-core runner it can exceed a few seconds purely
        // from scheduler starvation (same case finishes in ~0.1s in isolation). Match the
        // budget `doh3_runtime_e2e` already uses: generous enough to absorb load, still tight
        // enough to catch a genuinely wedged handshake.
        Duration::from_secs(20),
        engine.resolve("example.com", Strategy::Ipv4Only, &DnsQueryMeta::default()),
    )
    .await
    .expect("resolve does not time out")
    .expect("resolve succeeds");
    assert!(ips.contains(&"127.0.0.1".parse().unwrap()));

    runtime.shutdown();
    runtime.wait().await;
    server.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn quic_dns_server_resolves_through_detour() {
    let port = free_port();
    let server = start_doq_server(port);
    tokio::time::sleep(Duration::from_millis(30)).await;
    let text = format!(
        r#"
[dns]
final = "doq-detour"

[[dns.servers]]
tag = "doq-detour"
type = "quic"
server = "127.0.0.1"
server_port = {port}
detour = "direct"

[dns.servers.tls]
enabled = true
server_name = "trojan.test"
insecure = true

[[outbounds]]
tag = "direct"
type = "direct"

[route]
final = "direct"
"#
    );
    let cfg = Config::parse_str(&text).expect("config parses");
    let runtime = Runtime::start(&cfg).await.expect("runtime starts");
    let engine = runtime.dns_engine().expect("dns engine built");

    let ips = tokio::time::timeout(
        // A QUIC handshake costs a round trip plus crypto setup; under a full
        // `cargo test --workspace` on a 2-core runner it can exceed a few seconds purely
        // from scheduler starvation (same case finishes in ~0.1s in isolation). Match the
        // budget `doh3_runtime_e2e` already uses: generous enough to absorb load, still tight
        // enough to catch a genuinely wedged handshake.
        Duration::from_secs(20),
        engine.resolve("example.com", Strategy::Ipv4Only, &DnsQueryMeta::default()),
    )
    .await
    .expect("resolve does not time out")
    .expect("resolve succeeds");
    assert!(ips.contains(&"127.0.0.1".parse().unwrap()));

    runtime.shutdown();
    runtime.wait().await;
    server.abort();
}
