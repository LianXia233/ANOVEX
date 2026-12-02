//! End-to-end tests: TOML config → runtime → real inbound sockets → router → direct outbound.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use anovex_runtime::Runtime;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

async fn origin_server(body: &'static str) -> (u16, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let _ = socket.read(&mut buf).await;
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = socket.write_all(response.as_bytes()).await;
                let _ = socket.shutdown().await;
            });
        }
    });
    (port, handle)
}

fn free_port() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap().port()
}

fn config(inbound_port: u16, kind: &str) -> String {
    format!(
        r#"
[log]
level = "warn"

[[inbounds]]
tag = "in"
type = "{kind}"
listen = "127.0.0.1"
listen_port = {inbound_port}

[[outbounds]]
tag = "direct"
type = "direct"

[[outbounds]]
tag = "block"
type = "block"

[route]
final = "direct"

[[route.rules]]
domain_suffix = ["blocked.example"]
outbound = "block"
"#
    )
}

async fn socks_connect(proxy: u16, dest: SocketAddr) -> TcpStream {
    let mut stream = TcpStream::connect(("127.0.0.1", proxy)).await.unwrap();
    stream.write_all(&[5, 1, 0]).await.unwrap();
    let mut reply = [0u8; 2];
    stream.read_exact(&mut reply).await.unwrap();
    assert_eq!(reply, [5, 0]);

    let mut request = vec![5u8, 1, 0, 1];
    match dest.ip() {
        IpAddr::V4(ip) => request.extend_from_slice(&ip.octets()),
        IpAddr::V6(_) => panic!("ipv4 only in this test"),
    }
    request.extend_from_slice(&dest.port().to_be_bytes());
    stream.write_all(&request).await.unwrap();

    let mut head = [0u8; 4];
    stream.read_exact(&mut head).await.unwrap();
    assert_eq!(head[1], 0, "socks connect must succeed");
    match head[3] {
        1 => {
            let mut rest = [0u8; 6];
            stream.read_exact(&mut rest).await.unwrap();
        }
        4 => {
            let mut rest = [0u8; 18];
            stream.read_exact(&mut rest).await.unwrap();
        }
        other => panic!("unexpected atyp {other}"),
    }
    stream
}

#[tokio::test]
async fn socks_inbound_tunnels_through_direct_outbound() {
    let (origin_port, _origin) = origin_server("hello-through-socks").await;
    let proxy_port = free_port();
    let config = anovex_option::Config::parse_str(&config(proxy_port, "socks")).unwrap();
    let runtime = Runtime::start(&config).await.unwrap();

    let mut stream = socks_connect(
        proxy_port,
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), origin_port),
    )
    .await;
    stream
        .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut response = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut response))
        .await
        .unwrap()
        .unwrap();
    let text = String::from_utf8_lossy(&response);
    assert!(text.contains("200 OK"), "response: {text}");
    assert!(text.contains("hello-through-socks"), "response: {text}");

    assert!(runtime.snapshot().connections_total >= 1);
    runtime.shutdown();
    runtime.wait().await;
}

#[tokio::test]
async fn http_inbound_forwards_absolute_form_requests() {
    let (origin_port, _origin) = origin_server("hello-through-http").await;
    let proxy_port = free_port();
    let config = anovex_option::Config::parse_str(&config(proxy_port, "http")).unwrap();
    let runtime = Runtime::start(&config).await.unwrap();

    let mut stream = TcpStream::connect(("127.0.0.1", proxy_port)).await.unwrap();
    let request = format!(
        "GET http://127.0.0.1:{origin_port}/ HTTP/1.1\r\nHost: 127.0.0.1:{origin_port}\r\nConnection: close\r\n\r\n"
    );
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut response = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut response))
        .await
        .unwrap()
        .unwrap();
    let text = String::from_utf8_lossy(&response);
    assert!(text.contains("200 OK"), "response: {text}");
    assert!(text.contains("hello-through-http"), "response: {text}");

    runtime.shutdown();
    runtime.wait().await;
}

#[tokio::test]
async fn routing_rule_rejects_blocked_domain() {
    let (origin_port, _origin) = origin_server("should-not-arrive").await;
    let proxy_port = free_port();
    let config = anovex_option::Config::parse_str(&config(proxy_port, "http")).unwrap();
    let runtime = Runtime::start(&config).await.unwrap();

    let mut stream = TcpStream::connect(("127.0.0.1", proxy_port)).await.unwrap();
    let request = format!(
        "CONNECT something.blocked.example:{origin_port} HTTP/1.1\r\nHost: something.blocked.example:{origin_port}\r\n\r\n"
    );
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut head = Vec::new();
    let mut buf = [0u8; 256];
    loop {
        let n = stream.read(&mut buf).await.unwrap();
        if n == 0 {
            break;
        }
        head.extend_from_slice(&buf[..n]);
        if head.windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
    }
    let text = String::from_utf8_lossy(&head);
    assert!(
        text.contains("502"),
        "blocked request should fail with 502, got: {text}"
    );

    runtime.shutdown();
    runtime.wait().await;
}

#[tokio::test]
async fn mixed_inbound_detects_socks_and_http() {
    let (origin_port, _origin) = origin_server("mixed-ok").await;
    let proxy_port = free_port();
    let config = anovex_option::Config::parse_str(&config(proxy_port, "mixed")).unwrap();
    let runtime = Arc::new(Runtime::start(&config).await.unwrap());

    let mut socks = socks_connect(
        proxy_port,
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), origin_port),
    )
    .await;
    socks
        .write_all(b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut response = Vec::new();
    socks.read_to_end(&mut response).await.unwrap();
    assert!(String::from_utf8_lossy(&response).contains("mixed-ok"));

    let mut http = TcpStream::connect(("127.0.0.1", proxy_port)).await.unwrap();
    let request = format!("GET http://127.0.0.1:{origin_port}/ HTTP/1.1\r\nHost: 127.0.0.1:{origin_port}\r\nConnection: close\r\n\r\n");
    http.write_all(request.as_bytes()).await.unwrap();
    let mut response = Vec::new();
    http.read_to_end(&mut response).await.unwrap();
    assert!(String::from_utf8_lossy(&response).contains("mixed-ok"));

    runtime.shutdown();
    runtime.wait().await;
}

#[tokio::test]
async fn socks_chain_through_socks_outbound() {
    let (origin_port, _origin) = origin_server("chained").await;
    let front_port = free_port();
    let hop_port = free_port();
    let config_text = format!(
        r#"
[log]
level = "warn"

[[inbounds]]
tag = "front"
type = "socks"
listen = "127.0.0.1"
listen_port = {front_port}

[[inbounds]]
tag = "hop"
type = "socks"
listen = "127.0.0.1"
listen_port = {hop_port}

[[outbounds]]
tag = "direct"
type = "direct"

[[outbounds]]
tag = "proxy"
type = "socks"
server = "127.0.0.1"
server_port = {hop_port}

[route]
final = "proxy"

[[route.rules]]
inbound = ["hop"]
outbound = "direct"
"#
    );
    let config = anovex_option::Config::parse_str(&config_text).unwrap();
    let runtime = Runtime::start(&config).await.unwrap();

    let mut stream = socks_connect(
        front_port,
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), origin_port),
    )
    .await;
    stream
        .write_all(b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut response = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut response))
        .await
        .unwrap()
        .unwrap();
    assert!(String::from_utf8_lossy(&response).contains("chained"));
    assert!(
        runtime.snapshot().connections_total >= 2,
        "both inbound hops must be counted"
    );

    runtime.shutdown();
    runtime.wait().await;
}
