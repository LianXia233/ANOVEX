//! End-to-end Naive (HTTP/2 CONNECT over TLS): SOCKS → naive outbound → naive inbound → direct.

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
                    "HTTP/1.1 200 OK\r\nContent-Length: 8\r\nConnection: close\r\n\r\nnaive-ok";
                let _ = socket.write_all(response.as_bytes()).await;
                let _ = socket.shutdown().await;
            });
        }
    });
    (port, handle)
}

fn config(socks_port: u16, naive_in: u16) -> String {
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
tag = "naive-in"
type = "naive"
listen = "127.0.0.1"
listen_port = {naive_in}
tls.enabled = true
tls.certificate_path = "tests/data/cert.pem"
tls.key_path = "tests/data/key.pem"
[[inbounds.users]]
username = "alice"
password = "s3cret"

[[outbounds]]
tag = "direct"
type = "direct"

[[outbounds]]
tag = "naive-out"
type = "naive"
server = "127.0.0.1"
server_port = {naive_in}
username = "alice"
password = "s3cret"
tls.enabled = true
tls.server_name = "trojan.test"
tls.insecure = true

[route]
final = "direct"

[[route.rules]]
inbound = ["socks-in"]
outbound = "naive-out"
"#
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn naive_tunnel_through_real_inbound() {
    let (origin_port, origin_task) = origin().await;
    let naive_in = free_port();
    let socks_port = free_port();
    let cfg = Config::parse_str(&config(socks_port, naive_in)).expect("config parses");
    cfg.validate().expect("config validates");
    let runtime = Runtime::start(&cfg).await.expect("runtime starts");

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
        if !text.contains("naive-ok") {
            return Err(format!("origin body missing: {text}"));
        }
        Ok(text)
    })
    .await
    .expect("blocking task");
    assert!(result.is_ok(), "naive tunnel failed: {result:?}");

    runtime.shutdown();
    runtime.wait().await;
    origin_task.abort();
}

#[test]
fn naive_requires_tls() {
    let text = r#"
[[inbounds]]
tag = "naive-in"
type = "naive"
listen_port = 4443
[[inbounds.users]]
username = "u"
password = "p"

[[outbounds]]
tag = "direct"
type = "direct"
"#;
    assert!(Config::parse_str(text).is_err());
}

/// Upstream naive rejects CONNECT requests without the `Padding` header, so a client that speaks
/// plain HTTP/2 CONNECT must be turned away with 400 instead of being tunneled.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unpadded_connect_is_rejected() {
    let naive_in = free_port();
    let socks_port = free_port();
    let cfg = Config::parse_str(&config(socks_port, naive_in)).expect("config parses");
    cfg.validate().expect("config validates");
    let runtime = Runtime::start(&cfg).await.expect("runtime starts");

    let client_config =
        anovex_dns::tls_client::client_config(&anovex_dns::tls_client::TlsClientOptions {
            alpn: vec!["h2".to_string()],
            insecure: true,
            ..Default::default()
        })
        .expect("tls client config");
    let connector = tokio_rustls::TlsConnector::from(client_config);
    let tcp = tokio::net::TcpStream::connect(("127.0.0.1", naive_in))
        .await
        .expect("tcp connect");
    let server_name = anovex_dns::tls_client::server_name("trojan.test").expect("server name");
    let tls = connector
        .connect(server_name, tcp)
        .await
        .expect("tls handshake");

    let (mut sender, connection) = h2::client::handshake(tls).await.expect("h2 handshake");
    tokio::spawn(async move {
        let _ = connection.await;
    });
    let request = http::Request::builder()
        .method(http::Method::CONNECT)
        .uri("https://127.0.0.1:9/")
        .header(
            http::header::AUTHORIZATION,
            format!("Basic {}", {
                use base64::Engine;
                base64::engine::general_purpose::STANDARD.encode("alice:s3cret")
            }),
        )
        .body(())
        .expect("request builds");
    let (response, _send) = sender.send_request(request, false).expect("request sent");
    let status = response.await.expect("response received").status();
    assert_eq!(status, http::StatusCode::BAD_REQUEST);

    // A padded request with the wrong credentials is refused separately (407), not tunneled.
    let request = http::Request::builder()
        .method(http::Method::CONNECT)
        .uri("https://127.0.0.1:9/")
        .header("padding", "!#$()+<>?@[]^`{}~~~~~~~~~~~~~~~~")
        .header(
            http::header::AUTHORIZATION,
            format!("Basic {}", {
                use base64::Engine;
                base64::engine::general_purpose::STANDARD.encode("alice:wrong")
            }),
        )
        .body(())
        .expect("request builds");
    let (response, _send) = sender.send_request(request, false).expect("request sent");
    let status = response.await.expect("response received").status();
    assert_eq!(status, http::StatusCode::PROXY_AUTHENTICATION_REQUIRED);

    runtime.shutdown();
    runtime.wait().await;
}
