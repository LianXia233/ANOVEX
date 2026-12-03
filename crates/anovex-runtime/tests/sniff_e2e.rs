//! End-to-end inbound sniffing with real-IP DNS semantics.
//!
//! A `direct` inbound forwards to a fixed real IP (as a transparent redirect would). The client
//! sends a TLS ClientHello carrying an SNI. When sniffing is enabled, the recovered domain hits
//! a `domain_suffix` rule and the connection is routed to a second origin; with sniffing disabled
//! the connection goes to the default origin. This proves the sniffed domain really drives the
//! routing decision rather than being parsed and dropped.

use std::time::Duration;

use anovex_option::Config;
use anovex_runtime::Runtime;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// Origin server that echoes a fixed tag back on every connection.
async fn origin(tag: &'static str) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 512];
                let _ = stream.read(&mut buf).await;
                let _ = stream.write_all(tag.as_bytes()).await;
                let _ = stream.shutdown().await;
            });
        }
    });
    port
}

/// Build a minimal TLS ClientHello record carrying one SNI host name.
fn client_hello(domain: &str) -> Vec<u8> {
    let name = domain.as_bytes();
    let mut sni = vec![0u8, 0];
    sni.push(0x00);
    sni.extend_from_slice(&(name.len() as u16).to_be_bytes());
    sni.extend_from_slice(name);
    let list_len = (sni.len() - 2) as u16;
    sni[..2].copy_from_slice(&list_len.to_be_bytes());

    let mut extensions = vec![0x00, 0x00];
    extensions.extend_from_slice(&(sni.len() as u16).to_be_bytes());
    extensions.extend_from_slice(&sni);

    let mut body = vec![0x03, 0x03];
    body.extend_from_slice(&[0u8; 32]);
    body.push(0x00);
    body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]);
    body.push(0x01);
    body.push(0x00);
    body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
    body.extend_from_slice(&extensions);

    let mut hs = vec![0x01];
    hs.extend_from_slice(&[
        ((body.len() >> 16) & 0xff) as u8,
        ((body.len() >> 8) & 0xff) as u8,
        (body.len() & 0xff) as u8,
    ]);
    hs.extend_from_slice(&body);

    let mut record = vec![0x16, 0x03, 0x01];
    record.extend_from_slice(&(hs.len() as u16).to_be_bytes());
    record.extend_from_slice(&hs);
    record
}

fn config(inbound_port: u16, default_origin: u16, sniffed_origin: u16, sniff: bool) -> String {
    format!(
        r#"
[log]
level = "warn"

[route]
final = "default-out"

[[route.rules]]
domain_suffix = ["sniffed.example.com"]
outbound = "sniffed-out"

[[inbounds]]
tag = "direct-in"
type = "direct"
listen = "127.0.0.1"
listen_port = {inbound_port}
override_address = "127.0.0.1"
override_port = {default_origin}
sniff = {sniff}

[[outbounds]]
tag = "default-out"
type = "direct"

[[outbounds]]
tag = "sniffed-out"
type = "direct"
override_address = "127.0.0.1"
override_port = {sniffed_origin}
"#
    )
}

async fn probe(inbound_port: u16, sni: &str) -> String {
    let mut stream = TcpStream::connect(("127.0.0.1", inbound_port))
        .await
        .expect("connect to direct inbound");
    stream.write_all(&client_hello(sni)).await.unwrap();
    let mut buf = [0u8; 32];
    let n = tokio::time::timeout(Duration::from_secs(3), stream.read(&mut buf))
        .await
        .expect("origin replies")
        .expect("read succeeds");
    String::from_utf8_lossy(&buf[..n]).to_string()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sniffed_sni_routes_via_domain_rule() {
    let default_port = origin("DEFAULT").await;
    let sniffed_port = origin("SNIFFED").await;
    let inbound_port = free_port();

    let cfg = Config::parse_str(&config(inbound_port, default_port, sniffed_port, true))
        .expect("config parses");
    cfg.validate().expect("config validates");
    let runtime = Runtime::start(&cfg).await.expect("runtime starts");

    // Same real-IP target; only the SNI differs.
    assert_eq!(probe(inbound_port, "sniffed.example.com").await, "SNIFFED");
    assert_eq!(probe(inbound_port, "other.example.com").await, "DEFAULT");

    runtime.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sniff_disabled_ignores_sni() {
    let default_port = origin("DEFAULT").await;
    let sniffed_port = origin("SNIFFED").await;
    let inbound_port = free_port();

    let cfg = Config::parse_str(&config(inbound_port, default_port, sniffed_port, false))
        .expect("config parses");
    cfg.validate().expect("config validates");
    let runtime = Runtime::start(&cfg).await.expect("runtime starts");

    // With sniffing off the SNI cannot match the domain rule, so both go to the default origin.
    assert_eq!(probe(inbound_port, "sniffed.example.com").await, "DEFAULT");

    runtime.shutdown();
}
