//! End-to-end: a `type = "h3"` DNS server in the typed config is built into a real
//! `H3Transport`, wired into the DNS engine, and resolves through a live HTTP/3 (h3)
//! server over quinn. Verifies the full Runtime::start -> engine.resolve chain.

use std::sync::Arc;
use std::time::Duration;

use anovex_dns::router::{DnsQueryMeta, Strategy};
use anovex_option::Config;
use anovex_runtime::Runtime;
use bytes::Buf;
use quinn::{Endpoint, ServerConfig};

const CERT: &str = include_str!("data/cert.pem");
const KEY: &str = include_str!("data/key.pem");

fn free_port() -> u16 {
    std::net::UdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn h3_server_config() -> ServerConfig {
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
    rustls_config.alpn_protocols = vec![b"h3".to_vec()];
    let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(rustls_config).unwrap();
    ServerConfig::with_crypto(Arc::new(crypto))
}

/// Minimal RFC 8484 DoH3 server: read the POST body (a DNS query), flip the response
/// bit, attach one A record, and send the raw DNS wire message as the response body.
/// Binds the QUIC endpoint before returning, so the caller never races the server's warm-up.
fn start_doh3_server(port: u16) -> (Endpoint, tokio::task::JoinHandle<()>) {
    let addr = format!("127.0.0.1:{port}").parse().unwrap();
    let endpoint = Endpoint::server(h3_server_config(), addr).unwrap();
    let accept_endpoint = endpoint.clone();
    let handle = tokio::spawn(async move {
        let endpoint = accept_endpoint;
        while let Some(incoming) = endpoint.accept().await {
            let Ok(connection) = incoming.await else {
                continue;
            };
            tokio::spawn(async move {
                let h3_conn = h3_quinn::Connection::new(connection);
                let mut server = h3::server::builder().build(h3_conn).await.unwrap();
                loop {
                    match server.accept().await {
                        Ok(Some(resolver)) => {
                            tokio::spawn(async move {
                                let Ok((req, mut stream)) = resolver.resolve_request().await else {
                                    return;
                                };
                                if req.method() != http::Method::POST {
                                    return;
                                }
                                // Read the full request body (DNS query bytes).
                                let mut body = Vec::new();
                                loop {
                                    match stream.recv_data().await {
                                        Ok(Some(mut chunk)) => {
                                            body.extend_from_slice(chunk.chunk());
                                            chunk.advance(chunk.remaining());
                                        }
                                        Ok(None) => break,
                                        Err(_) => return,
                                    }
                                }
                                let Ok(mut response) = anovex_dns::Message::parse(&body) else {
                                    return;
                                };
                                response.header.set_response(true);
                                response.header.set_ra(true);
                                response.answers.push(anovex_dns::Record {
                                    name: anovex_dns::Name::parse("example.com").unwrap(),
                                    rtype: anovex_dns::RecordType::A,
                                    class: 1,
                                    ttl: 60,
                                    rdata: anovex_dns::RData::A(std::net::Ipv4Addr::new(
                                        127, 0, 0, 1,
                                    )),
                                });
                                let bytes = response.to_bytes();
                                let resp = http::Response::builder()
                                    .status(http::StatusCode::OK)
                                    .header(http::header::CONTENT_TYPE, "application/dns-message")
                                    .body(())
                                    .unwrap();
                                if stream.send_response(resp).await.is_err() {
                                    return;
                                }
                                if stream.send_data(bytes::Bytes::from(bytes)).await.is_err() {
                                    return;
                                }
                                let _ = stream.finish().await;
                            });
                        }
                        Ok(None) => break,
                        Err(_) => break,
                    }
                }
            });
        }
    });
    (endpoint, handle)
}

/// Resolves until the mock server answers. A single attempt can lose a QUIC handshake when the
/// box is saturated, so errors and unrelated answers are retried instead of failing the test.
async fn resolve_through_mock(
    engine: &Arc<anovex_dns::engine::DnsEngine>,
    expected: std::net::IpAddr,
) -> Result<Vec<std::net::IpAddr>, String> {
    let mut last = String::from("no attempt made");
    for attempt in 0..10 {
        match tokio::time::timeout(
            Duration::from_secs(20),
            engine.resolve("example.com", Strategy::Ipv4Only, &DnsQueryMeta::default()),
        )
        .await
        {
            Ok(Ok(ips)) if ips.contains(&expected) => return Ok(ips),
            Ok(Ok(ips)) => last = format!("attempt {attempt}: unexpected answers {ips:?}"),
            Ok(Err(e)) => last = format!("attempt {attempt}: {e}"),
            Err(_) => last = format!("attempt {attempt}: timed out"),
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    Err(last)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn h3_dns_server_resolves_through_engine() {
    let port = free_port();
    let (endpoint, server) = start_doh3_server(port);

    let text = format!(
        r#"
[log]
level = "warn"

[dns]
final = "doh3-up"
public_dns_fallback = false

[[dns.servers]]
tag = "doh3-up"
type = "h3"
server = "127.0.0.1"
server_port = {port}
path = "/dns-query"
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
    let kind = cfg
        .dns
        .servers
        .iter()
        .find(|s| s.tag == "doh3-up")
        .and_then(|s| s.resolve_type().ok())
        .expect("server type resolves");
    assert_eq!(kind, "h3");
    let runtime = Runtime::start(&cfg).await.expect("runtime starts");
    let engine = runtime.dns_engine().expect("dns engine built");

    // The mock h3 server may lose a handshake under parallel test load; retry until it answers.
    let expected: std::net::IpAddr = "127.0.0.1".parse().unwrap();
    resolve_through_mock(engine, expected)
        .await
        .unwrap_or_else(|e| panic!("h3 resolve failed: {e}"));

    // A second query exercises connection reuse on the same h3 session.
    let ips2 = tokio::time::timeout(
        Duration::from_secs(20),
        engine.resolve("example.com", Strategy::Ipv4Only, &DnsQueryMeta::default()),
    )
    .await
    .expect("second resolve does not time out")
    .expect("second resolve succeeds");
    assert!(ips2.contains(&expected));

    runtime.shutdown();
    runtime.wait().await;
    server.abort();
    endpoint.close(0u32.into(), b"done");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn doh3_dns_server_resolves_through_detour() {
    let port = free_port();
    let (endpoint, server) = start_doh3_server(port);
    let text = format!(
        r#"
[dns]
final = "doh3-detour"
public_dns_fallback = false

[[dns.servers]]
tag = "doh3-detour"
type = "h3"
server = "127.0.0.1"
server_port = {port}
path = "/dns-query"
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

    let expected: std::net::IpAddr = "127.0.0.1".parse().unwrap();
    resolve_through_mock(engine, expected)
        .await
        .unwrap_or_else(|e| panic!("h3 detour resolve failed: {e}"));

    runtime.shutdown();
    runtime.wait().await;
    server.abort();
    endpoint.close(0u32.into(), b"done");
}
