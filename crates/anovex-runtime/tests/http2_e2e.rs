//! End-to-end HTTP/2 CONNECT transport (`transport/http2`): SOCKS → trojan-out(http2) →
//! trojan-in(http2) → direct → origin. Verifies the h2 CONNECT handshake, ALPN `h2`, and the
//! raw-byte stream bridging that carries the trojan protocol + payload.

use std::io::{Read, Write};
use std::net::TcpStream as StdStream;
use std::time::Duration;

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
                let body = b"http2-ok";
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

fn config(socks_port: u16, in_port: u16) -> String {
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
password = "http2-pass"
tls.enabled = true
tls.alpn = ["h2"]
tls.certificate_path = "tests/data/cert.pem"
tls.key_path = "tests/data/key.pem"
[inbounds.transport]
type = "http2"
path = "/h2"

[[outbounds]]
tag = "direct"
type = "direct"

[[outbounds]]
tag = "trojan-out"
type = "trojan"
server = "127.0.0.1"
server_port = {in_port}
password = "http2-pass"
tls.enabled = true
tls.alpn = ["h2"]
tls.server_name = "trojan.test"
tls.insecure = true
[outbounds.transport]
type = "http2"
path = "/h2"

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
    stream.set_read_timeout(Some(Duration::from_secs(8))).ok();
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
async fn http2_connect_tunnel_carries_real_traffic() {
    let (origin_port, origin_task) = origin().await;
    let socks_port = free_port();
    let in_port = free_port();
    let cfg = Config::parse_str(&config(socks_port, in_port)).expect("config parses");
    let runtime = Runtime::start(&cfg).await.expect("runtime starts");

    let result = tokio::task::spawn_blocking(move || socks_tunnel(socks_port, origin_port))
        .await
        .expect("task joins")
        .expect("socks tunnel succeeds");
    assert!(result.contains("http2-ok"), "unexpected response: {result}");

    runtime.shutdown();
    runtime.wait().await;
    origin_task.abort();
}

#[tokio::test]
async fn http2_config_parses_and_is_accepted() {
    let cfg = Config::parse_str(&config(free_port(), free_port())).expect("http2 config parses");
    cfg.validate().expect("http2 config validates");
}
