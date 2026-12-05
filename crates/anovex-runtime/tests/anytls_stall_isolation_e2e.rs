//! AnyTLS stall isolation: one stream whose consumer never reads must not freeze the other streams
//! sharing the same TLS session (TD-033).

use std::io::{Read, Write};
use std::net::TcpStream as StdStream;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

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

/// Origin that streams a large body and never reads, so the proxied stream stalls as soon as the
/// client stops consuming it.
async fn flood_origin() -> (u16, Arc<AtomicUsize>, tokio::task::JoinHandle<()>) {
    const BODY: usize = 64 * 1024 * 1024;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let written = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&written);
    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            let counter = Arc::clone(&counter);
            tokio::spawn(async move {
                let header =
                    b"HTTP/1.1 200 OK\r\nContent-Length: 67108864\r\nConnection: close\r\n\r\n";
                if socket.write_all(header).await.is_err() {
                    return;
                }
                let chunk = vec![0x5au8; 64 * 1024];
                for _ in 0..(BODY / chunk.len()) {
                    if socket.write_all(&chunk).await.is_err() {
                        return;
                    }
                    counter.fetch_add(chunk.len(), Ordering::Relaxed);
                }
                let _ = socket.shutdown().await;
            });
        }
    });
    (port, written, handle)
}

async fn tiny_origin() -> (u16, tokio::task::JoinHandle<()>) {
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
                let body = "small-ok";
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = socket.write_all(response.as_bytes()).await;
                let _ = socket.shutdown().await;
            });
        }
    });
    (port, handle)
}

fn config(socks_port: u16, anytls_in: u16) -> String {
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
tag = "anytls-in"
type = "anytls"
listen = "127.0.0.1"
listen_port = {anytls_in}
password = "s3cret"
tls.enabled = true
tls.certificate_path = "tests/data/cert.pem"
tls.key_path = "tests/data/key.pem"

[[outbounds]]
tag = "direct"
type = "direct"

[[outbounds]]
tag = "anytls-out"
type = "anytls"
server = "127.0.0.1"
server_port = {anytls_in}
password = "s3cret"
tls.enabled = true
tls.server_name = "trojan.test"
tls.insecure = true

[route]
final = "direct"

[[route.rules]]
inbound = ["socks-in"]
outbound = "anytls-out"
"#
    )
}

/// Performs the SOCKS5 CONNECT handshake and returns the ready stream.
fn socks_connect(socks_port: u16, target_port: u16) -> Result<StdStream, String> {
    let mut stream = StdStream::connect(("127.0.0.1", socks_port)).map_err(|e| e.to_string())?;
    stream.set_read_timeout(Some(Duration::from_secs(10))).ok();
    stream.write_all(&[5, 1, 0]).map_err(|e| e.to_string())?;
    let mut reply = [0u8; 2];
    stream.read_exact(&mut reply).map_err(|e| e.to_string())?;
    let mut req = vec![5u8, 1, 0, 1];
    req.extend_from_slice(&[127, 0, 0, 1]);
    req.extend_from_slice(&target_port.to_be_bytes());
    stream.write_all(&req).map_err(|e| e.to_string())?;
    let mut head = [0u8; 4];
    stream.read_exact(&mut head).map_err(|e| e.to_string())?;
    if head[1] != 0 {
        return Err(format!("socks connect failed: {head:?}"));
    }
    let mut rest = [0u8; 6];
    stream.read_exact(&mut rest).map_err(|e| e.to_string())?;
    Ok(stream)
}

fn socks_request(socks_port: u16, target_port: u16) -> Result<String, String> {
    let mut stream = socks_connect(socks_port, target_port)?;
    stream
        .write_all(b"GET / HTTP/1.1\r\nHost: origin\r\nConnection: close\r\n\r\n")
        .map_err(|e| e.to_string())?;
    let mut body = Vec::new();
    stream.read_to_end(&mut body).map_err(|e| e.to_string())?;
    Ok(String::from_utf8_lossy(&body).into_owned())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stalled_stream_does_not_block_the_session() {
    let (flood_port, flooded, flood_task) = flood_origin().await;
    let (tiny_port, tiny_task) = tiny_origin().await;
    let anytls_in = free_port();
    let socks_port = free_port();
    let cfg = Config::parse_str(&config(socks_port, anytls_in)).expect("config");
    cfg.validate().expect("config validates");
    let runtime = Runtime::start(&cfg).await.expect("runtime starts");

    // Stream A: get the body flowing, then stop reading entirely and keep the socket open.
    let mut stalled = tokio::task::spawn_blocking(move || socks_connect(socks_port, flood_port))
        .await
        .expect("blocking task")
        .expect("stalled stream connects");
    // Let the proxy push data into A until its per-stream budget is exhausted.
    tokio::time::sleep(Duration::from_millis(400)).await;

    // Stream B shares the same TLS session and must stay usable.
    let started = Instant::now();
    let small = tokio::task::spawn_blocking(move || socks_request(socks_port, tiny_port))
        .await
        .expect("blocking task");
    let elapsed = started.elapsed();
    let body = small.unwrap_or_else(|e| panic!("second stream failed while A was stalled: {e}"));
    assert!(
        body.contains("small-ok"),
        "second stream returned an unexpected body: {body}"
    );
    assert!(
        elapsed < Duration::from_secs(8),
        "second stream took {elapsed:?}; the stalled stream still blocks the session"
    );

    // Stream A is failed on its own: its socket must reach EOF/reset instead of hanging.
    let closed = tokio::task::spawn_blocking(move || {
        let mut buf = vec![0u8; 64 * 1024];
        let mut drained = 0usize;
        loop {
            match stalled.read(&mut buf) {
                Ok(0) => return Ok(drained),
                Ok(n) => {
                    drained += n;
                    if drained > 32 * 1024 * 1024 {
                        return Err(format!("stalled stream kept delivering {drained} bytes"));
                    }
                }
                Err(e) => return Ok(drained).map_err(|_: ()| e.to_string()),
            }
        }
    })
    .await
    .expect("blocking task");
    let delivered = closed.as_ref().copied().unwrap_or_default();
    assert!(
        closed.is_ok(),
        "stalled stream never ended: {closed:?} (origin wrote {} bytes)",
        flooded.load(Ordering::Relaxed)
    );
    // The stalled stream is cut by its budget instead of buffering the whole 64 MiB body: what the
    // client can still drain afterwards is only what the kernel had already accepted.
    assert!(
        delivered < 8 * 1024 * 1024,
        "the stalled stream buffered {delivered} bytes in user space; the per-stream budget is not enforced"
    );

    runtime.shutdown();
    runtime.wait().await;
    flood_task.abort();
    tiny_task.abort();
}
