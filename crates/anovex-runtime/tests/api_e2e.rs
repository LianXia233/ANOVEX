//! REST API: status endpoint, bearer auth enforcement, shutdown.

use std::time::Duration;

use anovex_option::Config;
use anovex_runtime::Runtime;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

async fn get(port: u16, path: &str, token: Option<&str>) -> String {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let auth = token
        .map(|t| format!("Authorization: Bearer {t}\r\n"))
        .unwrap_or_default();
    let request =
        format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n{auth}\r\n");
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut out = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut out)).await;
    String::from_utf8_lossy(&out).into_owned()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn api_reports_status_and_enforces_auth() {
    let socks_port = free_port();
    let api_port = free_port();
    let text = format!(
        r#"
[experimental.api]
enabled = true
listen = "127.0.0.1:{api_port}"
secret = "topsecret"

[[inbounds]]
tag = "socks-in"
type = "socks"
listen = "127.0.0.1"
listen_port = {socks_port}

[[outbounds]]
tag = "direct"
type = "direct"

[route]
final = "direct"
"#
    );
    let cfg = Config::parse_str(&text).expect("config parses");
    let runtime = Runtime::start(&cfg).await.expect("runtime starts");

    let unauthorized = get(api_port, "/status", None).await;
    assert!(
        unauthorized.starts_with("HTTP/1.1 401"),
        "expected 401, got: {unauthorized}"
    );

    let ok = get(api_port, "/status", Some("topsecret")).await;
    assert!(ok.starts_with("HTTP/1.1 200"), "expected 200, got: {ok}");
    assert!(ok.contains("\"inbounds\":[\"socks-in\"]"), "body: {ok}");
    // A config with no [dns] now receives the built-in mainstream public DNS (domestic +
    // international), so the DNS engine is active out of the box.
    assert!(ok.contains("\"dns_enabled\":true"), "body: {ok}");

    runtime.shutdown();
    runtime.wait().await;
}
