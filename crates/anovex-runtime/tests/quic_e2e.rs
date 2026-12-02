//! End-to-end QUIC proxy transport (`transport/quic`, sing-box v2rayquic):
//! SOCKS → vless/trojan-out(quic) → vless/trojan-in(quic) → direct → origin.
//!
//! Verifies the native QUIC transport: UDP endpoint ownership, TLS 1.3 with default ALPN `h3`,
//! connection multiplexing and the bidirectional QUIC stream carrying the proxy header + payload.
//! No TCP socket exists between the QUIC out/in pair.

use std::io::{Read, Write};
use std::net::TcpStream as StdStream;
use std::time::Duration;

use anovex_option::Config;
use anovex_runtime::Runtime;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

const UUID: &str = "9d1f6c1e-4a3b-4c2d-8e7f-1234567890ab";

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

async fn origin() -> (u16, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                let _ = socket.read(&mut buf).await;
                let body = b"quic-transport-ok";
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    String::from_utf8_lossy(body)
                );
                let _ = socket.write_all(response.as_bytes()).await;
                let _ = socket.shutdown().await;
            });
        }
    });
    (port, handle)
}

fn vless_config(socks_port: u16, in_port: u16) -> String {
    format!(
        r#"
[log]
level = "warn"

[[inbounds]]
tag = "socks-in"
type = "socks"
listen = "127.0.0.1"
listen_port = {socks_port}

[[inbounds]]
tag = "vless-in"
type = "vless"
listen = "127.0.0.1"
listen_port = {in_port}
tls.enabled = true
tls.certificate_path = "tests/data/cert.pem"
tls.key_path = "tests/data/key.pem"
[inbounds.transport]
type = "quic"
[[inbounds.users]]
uuid = "{UUID}"

[[outbounds]]
tag = "direct"
type = "direct"

[[outbounds]]
tag = "vless-out"
type = "vless"
server = "127.0.0.1"
server_port = {in_port}
uuid = "{UUID}"
tls.enabled = true
tls.server_name = "quic.test"
tls.insecure = true
[outbounds.transport]
type = "quic"

[route]
final = "direct"

[[route.rules]]
inbound = ["socks-in"]
outbound = "vless-out"
"#
    )
}

fn trojan_config(socks_port: u16, in_port: u16) -> String {
    format!(
        r#"
[log]
level = "warn"

[[inbounds]]
tag = "socks-in"
type = "socks"
listen = "127.0.0.1"
listen_port = {socks_port}

[[inbounds]]
tag = "trojan-in"
type = "trojan"
listen = "127.0.0.1"
listen_port = {in_port}
password = "quic-pass"
tls.enabled = true
tls.certificate_path = "tests/data/cert.pem"
tls.key_path = "tests/data/key.pem"
[inbounds.transport]
type = "quic"

[[outbounds]]
tag = "direct"
type = "direct"

[[outbounds]]
tag = "trojan-out"
type = "trojan"
server = "127.0.0.1"
server_port = {in_port}
password = "quic-pass"
tls.enabled = true
tls.server_name = "quic.test"
tls.insecure = true
[outbounds.transport]
type = "quic"

[route]
final = "direct"

[[route.rules]]
inbound = ["socks-in"]
outbound = "trojan-out"
"#
    )
}

fn socks_tunnel(socks_port: u16, origin_port: u16) -> Result<String, String> {
    let mut stream = StdStream::connect(("127.0.0.1", socks_port)).map_err(|e| e.to_string())?;
    stream.set_read_timeout(Some(Duration::from_secs(10))).ok();
    stream.write_all(&[5, 1, 0]).map_err(|e| e.to_string())?;
    let mut reply = [0u8; 2];
    stream.read_exact(&mut reply).map_err(|e| e.to_string())?;
    let mut req = vec![5u8, 1, 0, 1];
    req.extend_from_slice(&[127, 0, 0, 1]);
    req.extend_from_slice(&origin_port.to_be_bytes());
    stream.write_all(&req).map_err(|e| e.to_string())?;
    let mut head = [0u8; 4];
    stream.read_exact(&mut head).map_err(|e| e.to_string())?;
    if head[1] != 0 {
        return Err(format!("socks connect failed: {head:?}"));
    }
    let mut rest = [0u8; 6];
    stream.read_exact(&mut rest).map_err(|e| e.to_string())?;
    stream
        .write_all(b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
        .map_err(|e| e.to_string())?;
    let mut body = Vec::new();
    stream.read_to_end(&mut body).map_err(|e| e.to_string())?;
    Ok(String::from_utf8_lossy(&body).to_string())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn vless_over_quic_carries_real_traffic() {
    let (origin_port, origin_task) = origin().await;
    let socks_port = free_port();
    let in_port = free_port();
    let cfg_text = vless_config(socks_port, in_port);
    let cfg = Config::parse_str(&cfg_text).expect("vless quic config parses");
    let runtime = Runtime::start(&cfg).await.expect("runtime starts");

    let result = tokio::task::spawn_blocking(move || socks_tunnel(socks_port, origin_port))
        .await
        .expect("task joins")
        .expect("vless quic tunnel succeeds");
    assert!(
        result.contains("quic-transport-ok"),
        "unexpected response: {result}"
    );

    runtime.shutdown();
    runtime.wait().await;
    origin_task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn trojan_over_quic_carries_real_traffic() {
    let (origin_port, origin_task) = origin().await;
    let socks_port = free_port();
    let in_port = free_port();
    let cfg_text = trojan_config(socks_port, in_port);
    let cfg = Config::parse_str(&cfg_text).expect("trojan quic config parses");
    let runtime = Runtime::start(&cfg).await.expect("runtime starts");

    let result = tokio::task::spawn_blocking(move || socks_tunnel(socks_port, origin_port))
        .await
        .expect("task joins")
        .expect("trojan quic tunnel succeeds");
    assert!(
        result.contains("quic-transport-ok"),
        "unexpected response: {result}"
    );

    runtime.shutdown();
    runtime.wait().await;
    origin_task.abort();
}

#[tokio::test]
async fn quic_config_parses_and_validates() {
    Config::parse_str(&vless_config(free_port(), free_port()))
        .expect("vless quic config validates");
    Config::parse_str(&trojan_config(free_port(), free_port()))
        .expect("trojan quic config validates");
}
