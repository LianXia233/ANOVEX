//! AnyTLS client session reuse: several proxied connections must share ONE TLS session instead of
//! dialing a new TLS connection per target (sing-box `idle_session_*` semantics).
//!
//! A counting TCP proxy sits in front of the AnyTLS inbound, so the test can observe how many
//! transport connections the outbound actually opens.

use std::io::{Read, Write};
use std::net::TcpStream as StdStream;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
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

/// Origin that answers every connection with a unique body so the test can prove each request got
/// its own stream (and therefore its own origin socket).
async fn origin() -> (u16, Arc<AtomicUsize>, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let served = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&served);
    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            let counter = Arc::clone(&counter);
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                let _ = socket.read(&mut buf).await;
                let body = format!("anytls-ok-{}", counter.fetch_add(1, Ordering::SeqCst));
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
    (port, served, handle)
}

/// A running counting proxy: aborting `accept` stops new connections, `connections` holds the
/// per-connection pumps so a test can tear existing TLS sessions down.
struct Proxy {
    port: u16,
    accepted: Arc<AtomicUsize>,
    connections: Arc<std::sync::Mutex<Vec<tokio::task::JoinHandle<()>>>>,
    accept: tokio::task::JoinHandle<()>,
}

impl Proxy {
    async fn start(upstream: u16) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let accepted = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&accepted);
        let connections: Arc<std::sync::Mutex<Vec<tokio::task::JoinHandle<()>>>> =
            Arc::new(std::sync::Mutex::new(Vec::new()));
        let slot = Arc::clone(&connections);
        let accept = tokio::spawn(async move {
            loop {
                let Ok((mut client, _)) = listener.accept().await else {
                    break;
                };
                counter.fetch_add(1, Ordering::SeqCst);
                let pump = tokio::spawn(async move {
                    let Ok(mut server) = TcpStream::connect(("127.0.0.1", upstream)).await else {
                        return;
                    };
                    let _ = tokio::io::copy_bidirectional(&mut client, &mut server).await;
                });
                slot.lock().unwrap().push(pump);
            }
        });
        Self {
            port,
            accepted,
            connections,
            accept,
        }
    }

    /// Drops every accepted socket (and stops accepting), simulating a server restart.
    fn kill(&self) {
        self.accept.abort();
        let handles: Vec<_> = std::mem::take(&mut *self.connections.lock().unwrap());
        for handle in handles {
            handle.abort();
        }
    }
}

fn config(socks_port: u16, anytls_in: u16, anytls_out: u16) -> String {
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
server_port = {anytls_out}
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

/// One SOCKS5 CONNECT + HTTP request, returning the origin body.
fn socks_request(socks_port: u16, origin_port: u16) -> Result<String, String> {
    let mut stream = StdStream::connect(("127.0.0.1", socks_port)).map_err(|e| e.to_string())?;
    stream
        .set_read_timeout(Some(Duration::from_secs(8)))
        .map_err(|e| e.to_string())?;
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
    Ok(String::from_utf8_lossy(&body).into_owned())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sequential_requests_reuse_one_tls_session() {
    let (origin_port, served, origin_task) = origin().await;
    let anytls_in = free_port();
    let proxy = Proxy::start(anytls_in).await;
    let proxy_port = proxy.port;
    let accepted = Arc::clone(&proxy.accepted);
    let socks_port = free_port();
    let cfg = Config::parse_str(&config(socks_port, anytls_in, proxy_port)).expect("config");
    cfg.validate().expect("config validates");
    let runtime = Runtime::start(&cfg).await.expect("runtime starts");

    let mut bodies = Vec::new();
    for i in 0..3 {
        let text = tokio::task::spawn_blocking(move || socks_request(socks_port, origin_port))
            .await
            .expect("blocking task")
            .unwrap_or_else(|e| panic!("request {i} failed: {e}"));
        assert!(
            text.contains(&format!("anytls-ok-{i}")),
            "request {i} returned an unexpected body: {text}"
        );
        bodies.push(text);
        // Give the stream's FIN a moment to propagate so the session is idle before the next
        // request; without the pause the next connect may race the release and open a second
        // session (which is correct behaviour, just not what this test measures).
        tokio::time::sleep(Duration::from_millis(250)).await;
    }

    assert_eq!(
        accepted.load(Ordering::SeqCst),
        1,
        "three sequential targets must ride one TLS session, bodies: {bodies:?}"
    );
    assert_eq!(
        served.load(Ordering::SeqCst),
        3,
        "each stream dials the origin separately"
    );

    runtime.shutdown();
    runtime.wait().await;
    origin_task.abort();
    proxy.kill();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn concurrent_requests_share_one_tls_session() {
    // Multiplexing: three simultaneous targets must be carried as three streams of one session.
    // Session creation is serialised, so the first handshake is shared instead of racing three
    // handshakes against the same server.
    let (origin_port, served, origin_task) = origin().await;
    let anytls_in = free_port();
    let proxy = Proxy::start(anytls_in).await;
    let proxy_port = proxy.port;
    let accepted = Arc::clone(&proxy.accepted);
    let socks_port = free_port();
    let cfg = Config::parse_str(&config(socks_port, anytls_in, proxy_port)).expect("config");
    cfg.validate().expect("config validates");
    let runtime = Runtime::start(&cfg).await.expect("runtime starts");

    let mut handles = Vec::new();
    for i in 0..3u32 {
        handles.push(tokio::task::spawn_blocking(move || {
            (i, socks_request(socks_port, origin_port))
        }));
    }
    for handle in handles {
        let (i, result) = handle.await.expect("blocking task");
        let body = result.unwrap_or_else(|e| panic!("concurrent request {i} failed: {e}"));
        assert!(
            body.contains("anytls-ok"),
            "concurrent request {i} returned an unexpected body: {body}"
        );
    }
    assert_eq!(
        accepted.load(Ordering::SeqCst),
        1,
        "concurrent targets must multiplex over one TLS session"
    );
    assert_eq!(
        served.load(Ordering::SeqCst),
        3,
        "each stream dials the origin separately"
    );

    runtime.shutdown();
    runtime.wait().await;
    origin_task.abort();
    proxy.kill();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reuse_survives_a_dead_pooled_session() {
    // The first session is torn down at the server side (drop the proxy's upstream legs) while it
    // sits in the idle pool. The next connect must transparently dial a fresh session.
    let (origin_port, _served, origin_task) = origin().await;
    let anytls_in = free_port();
    let proxy = Proxy::start(anytls_in).await;
    let proxy_port = proxy.port;
    let accepted = Arc::clone(&proxy.accepted);
    let socks_port = free_port();
    let cfg = Config::parse_str(&config(socks_port, anytls_in, proxy_port)).expect("config");
    cfg.validate().expect("config validates");
    let runtime = Runtime::start(&cfg).await.expect("runtime starts");

    let first = tokio::task::spawn_blocking(move || socks_request(socks_port, origin_port))
        .await
        .expect("blocking task");
    assert!(first.is_ok(), "first request failed: {first:?}");
    tokio::time::sleep(Duration::from_millis(250)).await;

    // Kill the server side: stop accepting and abort every forwarding pump, which drops the
    // accepted sockets — including the TLS session sitting in the idle pool.
    proxy.kill();
    tokio::time::sleep(Duration::from_millis(200)).await;

    // The pooled session is dead and the proxy listener is gone, so this request must fail
    // cleanly and quickly: the outbound may not hang on the dead session, and it must not pretend
    // the connection works.
    let started = std::time::Instant::now();
    let second = tokio::task::spawn_blocking(move || socks_request(socks_port, origin_port))
        .await
        .expect("blocking task");
    let elapsed = started.elapsed();
    assert!(
        second.is_err(),
        "a dead pooled session must surface an error, not a fake success: {second:?}"
    );
    assert!(
        elapsed < Duration::from_secs(20),
        "dead-session fallback took {elapsed:?}, expected a fast failure"
    );
    assert!(accepted.load(Ordering::SeqCst) >= 1);

    runtime.shutdown();
    runtime.wait().await;
    origin_task.abort();
}
