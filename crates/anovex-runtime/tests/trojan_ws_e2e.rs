//! Trojan over WebSocket over TLS: SOCKS → trojan-out(ws) → trojan-in(ws) → direct.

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
                let response =
                    "HTTP/1.1 200 OK\r\nContent-Length: 9\r\nConnection: close\r\n\r\ntrojan-ws!";
                let _ = socket.write_all(response.as_bytes()).await;
                let _ = socket.shutdown().await;
            });
        }
    });
    (port, handle)
}

fn config(socks_port: u16, trojan_in: u16) -> String {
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
listen_port = {trojan_in}
password = "ws-pass"
tls.enabled = true
tls.certificate_path = "tests/data/cert.pem"
tls.key_path = "tests/data/key.pem"
[inbounds.transport]
type = "ws"
path = "/trojan"

[[outbounds]]
tag = "direct"
type = "direct"

[[outbounds]]
tag = "trojan-out"
type = "trojan"
server = "127.0.0.1"
server_port = {trojan_in}
password = "ws-pass"
tls.enabled = true
tls.server_name = "trojan.test"
tls.insecure = true
[outbounds.transport]
type = "ws"
path = "/trojan"

[route]
final = "direct"

[[route.rules]]
inbound = ["socks-in"]
outbound = "trojan-out"
"#
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn trojan_ws_tunnel() {
    let (origin_port, origin_task) = origin().await;
    let trojan_in = free_port();
    let socks_port = free_port();
    let cfg = config(socks_port, trojan_in);
    let config = Config::parse_str(&cfg).expect("config parses");
    config.validate().expect("config validates");
    let runtime = Runtime::start(&config).await.expect("runtime starts");

    let result = tokio::task::spawn_blocking(move || -> Result<String, String> {
        let mut stream =
            StdStream::connect(("127.0.0.1", socks_port)).map_err(|e| e.to_string())?;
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
            .write_all(b"GET / HTTP/1.1\r\nHost: origin\r\nConnection: close\r\n\r\n")
            .map_err(|e| e.to_string())?;
        let mut body = Vec::new();
        stream.read_to_end(&mut body).map_err(|e| e.to_string())?;
        let text = String::from_utf8_lossy(&body).into_owned();
        if !text.contains("trojan-ws!") {
            return Err(format!("origin body missing: {text}"));
        }
        Ok(text)
    })
    .await
    .expect("blocking task");
    assert!(result.is_ok(), "trojan ws tunnel failed: {result:?}");

    runtime.shutdown();
    runtime.wait().await;
    origin_task.abort();
}
