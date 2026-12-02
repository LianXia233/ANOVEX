//! End-to-end: real v2ray StatsService gRPC API backed by live connection traffic.
//!
//! Drives SOCKS → direct → origin traffic through the runtime, then uses a hand-written
//! h2/gRPC client (same wire format as the server, no tonic/prost) to call GetStats,
//! QueryStats and ListStats and verify the per-tag uplink/downlink counters reflect the bytes.

use std::io::{Read, Write};
use std::net::TcpStream as StdStream;
use std::time::Duration;

use anovex_option::Config;
use anovex_runtime::Runtime;
use bytes::Bytes;
use http::{Request, Uri};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const SERVICE: &str = "v2ray.core.app.stats.command.StatsService";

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
                let body = b"v2ray-stats-ok";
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

fn config(socks_port: u16, v2ray_port: u16) -> String {
    format!(
        r#"
[log]
level = "warn"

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

[experimental.v2ray_api]
listen = "127.0.0.1:{v2ray_port}"
[experimental.v2ray_api.stats]
enabled = true
inbounds = ["socks-in"]
outbounds = ["direct"]
"#
    )
}

// ---- minimal protobuf / gRPC client helpers ----

fn write_varint(out: &mut Vec<u8>, mut value: u64) {
    while value >= 0x80 {
        out.push((value as u8) | 0x80);
        value >>= 7;
    }
    out.push(value as u8);
}

fn read_varint(buf: &[u8]) -> (u64, usize) {
    let mut value = 0u64;
    let mut shift = 0;
    for (i, &byte) in buf.iter().enumerate() {
        value |= ((byte & 0x7f) as u64) << shift;
        if byte & 0x80 == 0 {
            return (value, i + 1);
        }
        shift += 7;
    }
    (0, 1)
}

fn frame(method: &str, name: &str, reset: bool) -> Bytes {
    let mut payload = Vec::new();
    if method != "ListStats" {
        // field 1 (string name/pattern)
        payload.push(0x0a);
        write_varint(&mut payload, name.len() as u64);
        payload.extend_from_slice(name.as_bytes());
        // field 2 (bool reset)
        payload.push(0x10);
        write_varint(&mut payload, u64::from(reset));
    }
    let mut frame = Vec::with_capacity(5 + payload.len());
    frame.push(0);
    frame.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    frame.extend_from_slice(&payload);
    Bytes::from(frame)
}

/// Parses `{ repeated Stat stat = 1 }` into (name, value) pairs.
fn parse_stats(payload: &[u8]) -> Vec<(String, u64)> {
    let mut out = Vec::new();
    let mut cursor = payload;
    while !cursor.is_empty() {
        let (key, used) = read_varint(cursor);
        cursor = &cursor[used..];
        if key != 0x0a {
            break;
        }
        let (len, used) = read_varint(cursor);
        cursor = &cursor[used..];
        let stat = &cursor[..len as usize];
        cursor = &cursor[len as usize..];
        // Stat { string name = 1; int64 value = 2; }
        let mut sc = stat;
        let mut name = String::new();
        let mut value = 0u64;
        while !sc.is_empty() {
            let (k, u) = read_varint(sc);
            sc = &sc[u..];
            match k {
                0x0a => {
                    let (nlen, u) = read_varint(sc);
                    sc = &sc[u..];
                    name = String::from_utf8_lossy(&sc[..nlen as usize]).into_owned();
                    sc = &sc[nlen as usize..];
                }
                0x10 => {
                    let (v, u) = read_varint(sc);
                    sc = &sc[u..];
                    value = v;
                }
                _ => break,
            }
        }
        out.push((name, value));
    }
    out
}

async fn grpc_call(port: u16, method: &str, name: &str, reset: bool) -> Vec<(String, u64)> {
    let tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let (mut client, connection) = h2::client::handshake(tcp).await.unwrap();
    tokio::spawn(async move {
        let _ = connection.await;
    });
    let uri: Uri = format!("http://127.0.0.1:{port}/{SERVICE}/{method}")
        .parse()
        .unwrap();
    let request = Request::builder()
        .method("POST")
        .uri(uri)
        .header("content-type", "application/grpc")
        .body(())
        .unwrap();
    let (response, mut stream) = client.send_request(request, false).unwrap();
    stream.send_data(frame(method, name, reset), true).unwrap();
    let response = response.await.unwrap();
    assert_eq!(response.status(), 200);
    assert!(response
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.eq_ignore_ascii_case("application/grpc")));
    let mut body = response.into_body();
    let mut bytes = Vec::new();
    while let Some(chunk) = body.data().await {
        bytes.extend_from_slice(&chunk.unwrap());
    }
    let trailers = body.trailers().await.unwrap().expect("trailers present");
    assert_eq!(
        trailers.get("grpc-status").and_then(|v| v.to_str().ok()),
        Some("0"),
        "gRPC status must be OK"
    );
    assert!(bytes.len() >= 5);
    let len = u32::from_be_bytes([bytes[1], bytes[2], bytes[3], bytes[4]]) as usize;
    assert_eq!(bytes[0], 0);
    let payload = &bytes[5..5 + len];
    parse_stats(payload)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn v2ray_stats_service_reflects_real_traffic() {
    let (origin_port, origin_task) = origin().await;
    let socks_port = free_port();
    let v2ray_port = free_port();
    let cfg = Config::parse_str(&config(socks_port, v2ray_port)).expect("config parses");
    cfg.validate().expect("config validates");
    let runtime = Runtime::start(&cfg).await.expect("runtime starts");

    // Drive a real SOCKS request through the runtime.
    let origin_port_copy = origin_port;
    let result = tokio::task::spawn_blocking(move || -> Result<String, String> {
        let mut stream =
            StdStream::connect(("127.0.0.1", socks_port)).map_err(|e| e.to_string())?;
        stream.set_read_timeout(Some(Duration::from_secs(5))).ok();
        stream.write_all(&[5, 1, 0]).map_err(|e| e.to_string())?;
        let mut m = [0u8; 2];
        stream.read_exact(&mut m).map_err(|e| e.to_string())?;
        let mut req = vec![5u8, 1, 0, 1];
        req.extend_from_slice(&[127, 0, 0, 1]);
        req.extend_from_slice(&origin_port_copy.to_be_bytes());
        stream.write_all(&req).map_err(|e| e.to_string())?;
        let mut head = [0u8; 4];
        stream.read_exact(&mut head).map_err(|e| e.to_string())?;
        if head[1] != 0 {
            return Err(format!("socks connect failed: {head:?}"));
        }
        let mut rest = [0u8; 6];
        stream.read_exact(&mut rest).map_err(|e| e.to_string())?;
        let request = b"GET / HTTP/1.1\r\nHost: origin\r\nConnection: close\r\n\r\n";
        stream.write_all(request).map_err(|e| e.to_string())?;
        let mut body = Vec::new();
        stream.read_to_end(&mut body).map_err(|e| e.to_string())?;
        if !String::from_utf8_lossy(&body).contains("v2ray-stats-ok") {
            return Err("origin body missing".into());
        }
        Ok(String::from_utf8_lossy(&body).into_owned())
    })
    .await
    .expect("blocking task");
    assert!(result.is_ok(), "traffic failed: {result:?}");
    // Allow the tracked stream's final byte accounting to settle.
    tokio::time::sleep(Duration::from_millis(50)).await;

    // GetStats for a specific inbound counter.
    let get = grpc_call(
        v2ray_port,
        "GetStats",
        "inbound>>>socks-in>>>traffic>>>uplink",
        false,
    )
    .await;
    assert_eq!(get.len(), 1);
    assert_eq!(get[0].0, "inbound>>>socks-in>>>traffic>>>uplink");
    assert!(get[0].1 > 0, "inbound uplink must count the request bytes");

    // QueryStats with a pattern over all socks-in traffic.
    let query = grpc_call(v2ray_port, "QueryStats", "^inbound>>>socks-in>>>", false).await;
    assert_eq!(query.len(), 2, "uplink + downlink expected");
    for (name, value) in &query {
        assert!(name.starts_with("inbound>>>socks-in>>>"));
        assert!(*value > 0, "{name} must be non-zero");
    }

    // ListStats contains both pre-created inbound/outbound counters.
    let list = grpc_call(v2ray_port, "ListStats", "", false).await;
    let names: Vec<&str> = list.iter().map(|(n, _)| n.as_str()).collect();
    assert!(names.contains(&"inbound>>>socks-in>>>traffic>>>uplink"));
    assert!(names.contains(&"inbound>>>socks-in>>>traffic>>>downlink"));
    assert!(names.contains(&"outbound>>>direct>>>traffic>>>uplink"));
    assert!(names.contains(&"outbound>>>direct>>>traffic>>>downlink"));

    // Reset semantics: GetStats(reset=true) returns the value then zeroes it.
    let first = grpc_call(
        v2ray_port,
        "GetStats",
        "inbound>>>socks-in>>>traffic>>>uplink",
        true,
    )
    .await;
    assert!(first[0].1 > 0);
    let after = grpc_call(
        v2ray_port,
        "GetStats",
        "inbound>>>socks-in>>>traffic>>>uplink",
        false,
    )
    .await;
    assert_eq!(after[0].1, 0, "counter must be zero after reset");

    runtime.shutdown();
    runtime.wait().await;
    origin_task.abort();
}
