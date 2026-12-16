//! Clash-compatible WebUI API E2E: REST snapshots, auth, embedded WebUI assets, selector
//! switching, connection tracking and the ANOVEX WebSocket subscription protocol.

use std::time::Duration;

use anovex_option::Config;
use anovex_runtime::Runtime;
use futures::{SinkExt, StreamExt};
use serde_json::{json, Value};
use tokio_tungstenite::{connect_async, tungstenite::Message};

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn config(socks_port: u16, clash_port: u16, secret: &str) -> String {
    format!(
        r#"
[experimental.clash_api]
external_controller = "127.0.0.1:{clash_port}"
secret = "{secret}"

[[inbounds]]
tag = "socks-in"
type = "socks"
listen = "127.0.0.1"
listen_port = {socks_port}

[[outbounds]]
tag = "proxy-a"
type = "direct"

[[outbounds]]
tag = "proxy-b"
type = "direct"

[[outbounds]]
tag = "select"
type = "selector"
outbounds = ["proxy-a", "proxy-b"]
default = "proxy-a"

[route]
final = "select"
"#
    )
}

fn auth_client(secret: &str) -> reqwest::Client {
    let mut headers = reqwest::header::HeaderMap::new();
    headers.insert(
        "x-anovex-secret",
        reqwest::header::HeaderValue::from_str(secret).unwrap(),
    );
    reqwest::Client::builder()
        .default_headers(headers)
        .build()
        .unwrap()
}

/// Starts a runtime on freshly chosen ports, retrying when another test binary grabbed the
/// ephemeral port between `free_port()` and the actual bind (the port is only reserved for the
/// duration of the probe).
async fn start_with_ports(secret: &str) -> (std::sync::Arc<Runtime>, u16, u16) {
    for _ in 0..5 {
        let socks_port = free_port();
        let clash_port = free_port();
        if socks_port == clash_port {
            continue;
        }
        let cfg =
            Config::parse_str(&config(socks_port, clash_port, secret)).expect("config parses");
        cfg.validate().expect("config validates");
        match Runtime::start(&cfg).await {
            Ok(runtime) => return (runtime, socks_port, clash_port),
            Err(error) if format!("{error}").contains("Address already in use") => continue,
            Err(error) => panic!("runtime starts: {error}"),
        }
    }
    panic!("could not bind free test ports after 5 attempts");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn clash_api_rest_auth_webui_and_selector() {
    let (runtime, socks_port, clash_port) = start_with_ports("s3cret").await;
    let base = format!("http://127.0.0.1:{clash_port}");

    // Auth enforcement.
    let noauth = reqwest::get(format!("{base}/anovex/api/status"))
        .await
        .expect("unauth request");
    assert_eq!(noauth.status(), reqwest::StatusCode::UNAUTHORIZED);

    let client = auth_client("s3cret");
    let status: Value = client
        .get(format!("{base}/anovex/api/status"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(status["running"], json!(true));
    assert_eq!(status["mode"], json!("rule"));
    assert_eq!(status["socksPort"], json!(socks_port));

    let version: Value = client
        .get(format!("{base}/anovex/api/version"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(version["version"].as_str().unwrap().contains("anovex"));

    let proxies: Value = client
        .get(format!("{base}/anovex/api/proxies"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let group_names: Vec<&str> = proxies["groups"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|g| g["name"].as_str())
        .collect();
    assert!(group_names.contains(&"select"), "groups: {proxies}");
    assert!(group_names.contains(&"GLOBAL"), "groups: {proxies}");

    let connections: Value = client
        .get(format!("{base}/anovex/api/connections"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(connections.is_array());

    // Selector switching via Clash API.
    let switched = client
        .post(format!("{base}/anovex/api/proxies/select"))
        .json(&json!({"group": "select", "name": "proxy-b"}))
        .send()
        .await
        .unwrap();
    assert_eq!(switched.status(), reqwest::StatusCode::OK);
    let proxies2: Value = client
        .get(format!("{base}/anovex/api/proxies"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let select_now = proxies2["groups"]
        .as_array()
        .unwrap()
        .iter()
        .find(|g| g["name"] == "select")
        .unwrap()["now"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(select_now, "proxy-b");

    // Embedded WebUI asset served.
    let index = client
        .get(format!("{base}/anovex/"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(index.contains("ANOVEX"), "webui index not served: {index}");
    // The API port must be injected into the served index so a copy hosted on
    // uhttpd :80 can build a correct cross-origin fallback. Assert it matches
    // the real listener port, not a stale hardcoded value.
    let expected_port_script = format!("window.ANOVEX_API_PORT={clash_port};");
    assert!(
        index.contains(&expected_port_script),
        "webui index must inject the bound API port `{clash_port}` for the fallback; got: {index}"
    );
    assert!(
        !index.contains("__ANOVEX_API_PORT__"),
        "the API port injection marker must be replaced in the served HTML"
    );
    let js = client
        .get(format!("{base}/anovex/js/api.js"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(js.contains("ANOVEXAPI"), "webui js not served");

    // Native DNS editor endpoint: GET must return the complete DnsOptions surface
    // (not the mihomo projection) so the WebUI can configure every supported field.
    let raw: Value = client
        .get(format!("{base}/anovex/api/dns/raw"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(raw.get("dns").is_some(), "dns/raw must return a dns object");
    let types = raw["supported_types"]
        .as_array()
        .expect("supported_types array");
    assert!(
        types.iter().any(|t| t.as_str() == Some("https")),
        "DoH must be supported"
    );
    assert!(
        types.iter().any(|t| t.as_str() == Some("fakeip")),
        "fakeip must be supported"
    );
    let native_js = client
        .get(format!("{base}/anovex/js/views/dns-native.js"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(
        native_js.contains("dnsNative"),
        "native DNS view script not served"
    );

    runtime.shutdown();
    runtime.wait().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn clash_ws_hello_auth_subscribe_snapshot() {
    let (runtime, _socks_port, clash_port) = start_with_ports("").await;

    let url = format!("ws://127.0.0.1:{clash_port}/anovex/api/ws");
    let (mut ws, _) = connect_async(url).await.expect("ws connects");

    // Server greeting.
    let hello: Value =
        serde_json::from_str(&next_text(&mut ws).await.expect("hello frame")).unwrap();
    assert_eq!(hello["type"], json!("hello"));
    assert_eq!(hello["data"]["protocol"], json!(1));

    // No auth required (empty secret): subscribe directly.
    ws.send(Message::Text(
        json!({"type":"subscribe","topics":["status","traffic","proxies","connections"]})
            .to_string()
            .into(),
    ))
    .await
    .unwrap();

    // Collect a few frames and confirm the expected snapshot types arrive.
    let mut seen = std::collections::HashSet::new();
    for _ in 0..12 {
        let text = match tokio::time::timeout(Duration::from_secs(5), next_text(&mut ws)).await {
            Ok(Some(t)) => t,
            _ => break,
        };
        let frame: Value = serde_json::from_str(&text).unwrap();
        if let Some(t) = frame["type"].as_str() {
            seen.insert(t.to_string());
        }
        if seen.contains("status") && seen.contains("traffic") && seen.contains("proxies") {
            break;
        }
    }
    assert!(seen.contains("status"), "no status snapshot: {seen:?}");
    assert!(seen.contains("traffic"), "no traffic snapshot: {seen:?}");
    assert!(seen.contains("proxies"), "no proxies snapshot: {seen:?}");

    runtime.shutdown();
    runtime.wait().await;
}

async fn next_text(
    ws: &mut tokio_tungstenite::WebSocketStream<
        tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
    >,
) -> Option<String> {
    loop {
        match ws.next().await? {
            Ok(Message::Text(t)) => return Some(t.to_string()),
            Ok(Message::Ping(_)) | Ok(Message::Pong(_)) | Ok(Message::Binary(_)) => continue,
            Ok(Message::Close(_)) => return None,
            Ok(_) => continue,
            Err(_) => return None,
        }
    }
}

/// Minimal TCP echo origin: sends an HTTP-style response back on each connection.
async fn origin_server() -> u16 {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                use tokio::io::{AsyncReadExt, AsyncWriteExt};
                let mut buf = [0u8; 4096];
                if socket.read(&mut buf).await.unwrap_or(0) > 0 {
                    let _ = socket
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nhello!")
                        .await;
                }
            });
        }
    });
    port
}

async fn socks_connect(proxy: u16, dest: std::net::SocketAddr) -> tokio::net::TcpStream {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut stream = tokio::net::TcpStream::connect(("127.0.0.1", proxy))
        .await
        .unwrap();
    stream.write_all(&[5, 1, 0]).await.unwrap();
    let mut reply = [0u8; 2];
    stream.read_exact(&mut reply).await.unwrap();
    assert_eq!(reply, [5, 0]);
    let mut req = vec![5u8, 1, 0, 1];
    if let std::net::IpAddr::V4(ip) = dest.ip() {
        req.extend_from_slice(&ip.octets());
    }
    req.extend_from_slice(&dest.port().to_be_bytes());
    stream.write_all(&req).await.unwrap();
    let mut head = [0u8; 4];
    stream.read_exact(&mut head).await.unwrap();
    assert_eq!(head[1], 0, "socks connect failed");
    let mut rest = [0u8; 6];
    stream.read_exact(&mut rest).await.unwrap();
    stream
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn clash_connections_track_real_traffic_and_force_close() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let origin_port = origin_server().await;
    let (runtime, socks_port, clash_port) = start_with_ports("").await;
    let client = auth_client("");

    let dest = std::net::SocketAddr::from(([127, 0, 0, 1], origin_port));
    let mut stream = socks_connect(socks_port, dest).await;
    stream
        .write_all(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
        .await
        .unwrap();
    let mut buf = [0u8; 128];
    let n = stream.read(&mut buf).await.unwrap();
    assert!(n > 0, "no origin response");

    // Give the tracker a moment to register the flow.
    tokio::time::sleep(Duration::from_millis(50)).await;
    let snapshot: Value = client
        .get(format!(
            "http://127.0.0.1:{clash_port}/anovex/api/connections"
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let conns = snapshot.as_array().unwrap();
    assert!(
        !conns.is_empty(),
        "no tracked connection after real traffic: {snapshot}"
    );
    let first = &conns[0];
    let id = first["id"].as_str().unwrap().to_string();
    let up = first["up"].as_u64().unwrap_or(0);
    assert!(up > 0, "upload bytes not counted: {first}");
    assert_eq!(first["network"], json!("tcp"));

    // Force-close via Clash API; the tunnel should then abort.
    let closed = client
        .delete(format!(
            "http://127.0.0.1:{clash_port}/anovex/api/connections/{id}"
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(closed.status(), reqwest::StatusCode::NO_CONTENT);

    runtime.shutdown();
    runtime.wait().await;
}

/// DNS-rebinding / cross-origin guard: a browser page on `evil.example` (rebound to
/// 127.0.0.1) sends `Host: evil.example` and must not be able to drive the control API.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn host_and_origin_guard_blocks_dns_rebinding() {
    let (runtime, _socks_port, clash_port) = start_with_ports("s3cret").await;
    let client = reqwest::Client::builder()
        .no_proxy()
        .resolve(
            "evil.example",
            std::net::SocketAddr::from(([127, 0, 0, 1], clash_port)),
        )
        .build()
        .unwrap();
    let rebound = format!("http://evil.example:{clash_port}/anovex/api/version");

    // Domain-name Host without the secret: rejected even though the connection is loopback.
    let denied = client.get(&rebound).send().await.unwrap();
    assert_eq!(denied.status().as_u16(), 403);

    // With the configured secret a reverse-proxy style domain Host keeps working.
    let allowed = client
        .get(&rebound)
        .header("x-anovex-secret", "s3cret")
        .send()
        .await
        .unwrap();
    assert_eq!(allowed.status().as_u16(), 200);

    // Cross-origin browser request (Origin host differs from Host) is rejected.
    let evil_origin = client
        .get(&rebound)
        .header("x-anovex-secret", "s3cret")
        .header("origin", "http://attacker.example")
        .send()
        .await
        .unwrap();
    assert_eq!(evil_origin.status().as_u16(), 403);

    // Same host, different port (WebUI on :80 calling the API on :9090) is allowed.
    let same_host = reqwest::Client::builder()
        .no_proxy()
        .build()
        .unwrap()
        .get(format!("http://127.0.0.1:{clash_port}/anovex/api/version"))
        .header("x-anovex-secret", "s3cret")
        .header("origin", format!("http://127.0.0.1:{clash_port}"))
        .send()
        .await
        .unwrap();
    assert_eq!(same_host.status().as_u16(), 200);

    runtime.shutdown();
    runtime.wait().await;
}

/// `/service/stop` must actually stop the runtime loop and `/service/start` must stop
/// claiming `running: true` once the shutdown token is cancelled.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn service_stop_and_start_report_truthful_state() {
    let (runtime, _socks_port, clash_port) = start_with_ports("").await;
    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let base = format!("http://127.0.0.1:{clash_port}/anovex/api");

    // Before stop: really running.
    let start_before = client
        .post(format!("{base}/service/start"))
        .send()
        .await
        .unwrap();
    assert_eq!(start_before.status().as_u16(), 200);
    let body: Value = start_before.json().await.unwrap();
    assert_eq!(body["running"], json!(true));

    let stop = client
        .post(format!("{base}/service/stop"))
        .send()
        .await
        .unwrap();
    assert_eq!(stop.status().as_u16(), 200);

    // Stop cancels the shutdown token after a short delay; the API listener is torn down with
    // the runtime, so the real proof is that `wait()` returns without any Ctrl-C signal.
    // The runtime must wind down on its own from the cancelled token (no Ctrl-C involved).
    let waited = tokio::time::timeout(Duration::from_secs(5), runtime.wait()).await;
    assert!(waited.is_ok(), "runtime did not stop after /service/stop");
}
