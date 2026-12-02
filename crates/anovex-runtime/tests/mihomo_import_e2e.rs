//! Mihomo/Clash import E2E: a YAML subscription converts to TOML, validates, starts the
//! kernel and tunnels real traffic; the built-in WebUI/Clash API is wired by default.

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

async fn origin_server() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let _ = stream.write_all(b"mihomo-import-ok").await;
            let _ = stream.shutdown().await;
        }
    });
    port
}

/// SOCKS5 hop standing in for a remote node (the imported config points at it by IP).
async fn socks_hop(port: u16) -> std::sync::Arc<Runtime> {
    let text = format!(
        r#"
[[inbounds]]
tag = "socks-in"
type = "socks"
listen = "127.0.0.1"
listen_port = {port}

[[outbounds]]
tag = "direct"
type = "direct"

[route]
final = "direct"
"#
    );
    let cfg = Config::parse_str(&text).unwrap();
    Runtime::start(&cfg).await.expect("hop starts")
}

async fn socks_connect(port: u16, target_port: u16) -> TcpStream {
    let mut stream = tokio::time::timeout(
        Duration::from_secs(5),
        TcpStream::connect(("127.0.0.1", port)),
    )
    .await
    .expect("connect inbound")
    .expect("inbound stream");
    stream.write_all(&[5u8, 1, 0]).await.unwrap();
    let mut reply = [0u8; 2];
    stream.read_exact(&mut reply).await.unwrap();
    assert_eq!(reply, [5, 0]);
    let mut request = vec![5u8, 1, 0, 1, 127, 0, 0, 1];
    request.extend_from_slice(&target_port.to_be_bytes());
    stream.write_all(&request).await.unwrap();
    let mut head = [0u8; 4];
    tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut head))
        .await
        .expect("socks reply timeout")
        .expect("socks reply");
    assert_eq!(head[1], 0, "socks connect must succeed");
    let rest = match head[3] {
        1 => 6,
        4 => 18,
        other => panic!("unexpected atyp {other}"),
    };
    let mut tail = vec![0u8; rest];
    stream.read_exact(&mut tail).await.unwrap();
    stream
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mihomo_yaml_import_tunnels_traffic_and_wires_webui() {
    let origin_port = origin_server().await;
    let hop_port = free_port();
    let mixed_port = free_port();
    let webui_port = free_port();
    let hop = socks_hop(hop_port).await;

    let yaml = format!(
        r#"
mixed-port: {mixed_port}
allow-lan: false
mode: rule
log-level: info
external-controller: 127.0.0.1:{webui_port}
secret: import-secret

proxies:
  - name: node-a
    type: socks5
    server: 127.0.0.1
    port: {hop_port}
  - name: node-b
    type: socks5
    server: 127.0.0.1
    port: {hop_port}

proxy-groups:
  - name: PROXY
    type: url-test
    proxies: [node-a, node-b]
    url: https://www.gstatic.com/generate_204
    interval: 300

rules:
  - DOMAIN-SUFFIX,blocked.example,REJECT
  - MATCH,PROXY
"#
    );

    let converted = anovex_option::mihomo::mihomo_to_toml(&yaml).expect("yaml converts");
    assert!(converted.errors.is_empty());
    let config = Config::parse_str(&converted.toml).expect("converted TOML validates");
    let runtime = Runtime::start(&config).await.expect("runtime starts");

    let mut stream = socks_connect(mixed_port, origin_port).await;
    let mut banner = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut banner))
        .await
        .expect("banner timeout")
        .expect("banner read");
    assert_eq!(banner, b"mihomo-import-ok");

    // Clash API + embedded WebUI are served on the imported controller address.
    let client = reqwest::Client::new();
    let mut headers = reqwest::header::HeaderMap::new();
    headers.insert(
        "x-flclash-secret",
        reqwest::header::HeaderValue::from_static("import-secret"),
    );
    let version: serde_json::Value = client
        .get(format!("http://127.0.0.1:{webui_port}/flclash/api/version"))
        .headers(headers.clone())
        .send()
        .await
        .expect("clash api reachable")
        .json()
        .await
        .expect("json");
    assert!(!version["version"].as_str().unwrap_or("").is_empty());

    let webui = client
        .get(format!("http://127.0.0.1:{webui_port}/flclash/"))
        .send()
        .await
        .expect("webui reachable");
    assert!(webui.status().is_success());
    let html = webui.text().await.unwrap();
    assert!(html.contains("FlClash") || html.contains("app.js"));

    runtime.shutdown();
    runtime.wait().await;
    hop.shutdown();
    hop.wait().await;
}

/// `[experimental.clash_api]` without `external_controller` binds the designated high port
/// 127.0.0.1:9090 so the built-in WebUI is always reachable.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn webui_defaults_to_designated_high_port() {
    // Skip when the port is occupied on the host running the tests.
    if std::net::TcpListener::bind(anovex_option::config::DEFAULT_WEBUI_CONTROLLER).is_err() {
        eprintln!("skipping: 9090 is already in use on this host");
        return;
    }
    let text = r#"
[experimental.clash_api]
secret = ""

[[outbounds]]
tag = "direct"
type = "direct"

[route]
final = "direct"
"#;
    let cfg = Config::parse_str(text).expect("config parses");
    let runtime = Runtime::start(&cfg).await.expect("runtime starts");
    let response = reqwest::get(format!(
        "http://{}/flclash/api/version",
        anovex_option::config::DEFAULT_WEBUI_CONTROLLER
    ))
    .await
    .expect("webui api reachable without explicit controller");
    assert!(response.status().is_success());
    runtime.shutdown();
    runtime.wait().await;
}
