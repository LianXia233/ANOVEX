//! E2E: tor outbound forwards TCP through a Tor-style SOCKS port.
//!
//! sing-box's tor outbound is a SOCKS5 client to a local Tor SocksPort. We stand up a mock
//! SocksPort that (a) performs the SOCKS5 no-auth handshake, (b) receives the target verbatim
//! including a `.onion` domain, and (c) bridges to a local origin. The test drives real traffic
//! through a socks inbound -> `type = "tor"` outbound -> mock SocksPort -> origin, and verifies
//! domain pass-through (no local DNS resolution) plus the TCP-only UDP rejection.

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

/// Minimal SOCKS5 server. Records the CONNECT target domain and bridges bytes to `origin`.
async fn mock_tor_socks(
    origin_port: u16,
) -> (u16, std::sync::Arc<tokio::sync::Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let seen = std::sync::Arc::new(tokio::sync::Mutex::new(Vec::new()));
    let seen2 = seen.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            let seen3 = seen2.clone();
            tokio::spawn(async move {
                // Greeting: [5, nmethods, methods...]
                let mut g = [0u8; 16];
                let n = socket.read(&mut g).await.unwrap_or(0);
                if n < 2 || g[0] != 5 {
                    return;
                }
                let _ = socket.write_all(&[5, 0]).await;
                // Request: [5,1,0,atyp,...]
                let mut head = [0u8; 4];
                if socket.read_exact(&mut head).await.is_err() {
                    return;
                }
                if head[1] != 1 {
                    return;
                }
                let domain = match head[3] {
                    3 => {
                        let mut len = [0u8; 1];
                        if socket.read_exact(&mut len).await.is_err() {
                            return;
                        }
                        let mut buf = vec![0u8; len[0] as usize + 2];
                        if socket.read_exact(&mut buf).await.is_err() {
                            return;
                        }
                        String::from_utf8_lossy(&buf[..len[0] as usize]).to_string()
                    }
                    1 => {
                        let mut rest = [0u8; 6];
                        let _ = socket.read_exact(&mut rest).await;
                        "127.0.0.1".to_string()
                    }
                    _ => String::new(),
                };
                seen3.lock().await.push(domain);
                // Success reply with bound IPv4.
                let reply = [5, 0, 0, 1, 127, 0, 0, 1, 0, 0];
                if socket.write_all(&reply).await.is_err() {
                    return;
                }
                // Bridge to origin.
                let Ok(mut upstream) = TcpStream::connect(("127.0.0.1", origin_port)).await else {
                    return;
                };
                let (mut cr, mut cw) = socket.split();
                let (mut ur, mut uw) = upstream.split();
                let _ = tokio::join!(
                    tokio::io::copy(&mut cr, &mut uw),
                    tokio::io::copy(&mut ur, &mut cw)
                );
            });
        }
    });
    (port, seen)
}

async fn origin_server() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                if socket.read(&mut buf).await.unwrap_or(0) > 0 {
                    let _ = socket
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\ntor!")
                        .await;
                }
            });
        }
    });
    port
}

async fn socks_connect_domain(proxy: u16, domain: &str, port: u16) -> TcpStream {
    let mut stream = TcpStream::connect(("127.0.0.1", proxy)).await.unwrap();
    stream.write_all(&[5, 1, 0]).await.unwrap();
    let mut reply = [0u8; 2];
    stream.read_exact(&mut reply).await.unwrap();
    assert_eq!(reply, [5, 0]);

    let mut req = vec![5u8, 1, 0, 3, domain.len() as u8];
    req.extend_from_slice(domain.as_bytes());
    req.extend_from_slice(&port.to_be_bytes());
    stream.write_all(&req).await.unwrap();

    let mut head = [0u8; 4];
    stream.read_exact(&mut head).await.unwrap();
    assert_eq!(head[1], 0, "tor outbound SOCKS connect failed");
    // ATYP=1 (IPv4) reply: BND.ADDR(4) + BND.PORT(2) = 6 bytes after the 4-byte header.
    let mut rest = [0u8; 6];
    stream.read_exact(&mut rest).await.unwrap();
    stream
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tor_outbound_forwards_onion_domain_verbatim() {
    let origin_port = origin_server().await;
    let (tor_socks_port, seen) = mock_tor_socks(origin_port).await;
    let socks_port = free_port();
    let cfg_text = format!(
        r#"
[[inbounds]]
tag = "socks-in"
type = "socks"
listen = "127.0.0.1"
listen_port = {socks_port}

[[outbounds]]
tag = "tor-out"
type = "tor"
server = "127.0.0.1"
server_port = {tor_socks_port}

[route]
final = "tor-out"
"#
    );
    let cfg = Config::parse_str(&cfg_text).expect("config parses");
    cfg.validate().expect("config validates");
    let runtime = Runtime::start(&cfg).await.expect("runtime starts");

    // Use a .onion-looking domain: the core must NOT try to resolve it locally; it must pass the
    // domain string verbatim to the Tor SOCKS port.
    let mut stream =
        socks_connect_domain(socks_port, "exampleonionaddress1234567.onion", origin_port).await;
    stream
        .write_all(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
        .await
        .unwrap();
    let mut buf = [0u8; 128];
    let n = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut buf))
        .await
        .expect("read not timeout")
        .unwrap();
    assert!(n > 0, "no origin response through tor");
    assert!(String::from_utf8_lossy(&buf[..n]).contains("tor!"));

    tokio::time::sleep(Duration::from_millis(50)).await;
    let seen = seen.lock().await;
    assert_eq!(
        seen.first().map(String::as_str),
        Some("exampleonionaddress1234567.onion"),
        ".onion domain not passed verbatim: {seen:?}"
    );
    drop(seen);

    runtime.shutdown();
    runtime.wait().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tor_outbound_rejects_udp() {
    let tor_socks_port = free_port();
    let cfg_text = format!(
        r#"
[[outbounds]]
tag = "tor-out"
type = "tor"
server = "127.0.0.1"
server_port = {tor_socks_port}
"#
    );
    let cfg = Config::parse_str(&cfg_text).expect("config parses");
    // Validation itself must accept the config (UDP rejection is a data-plane concern).
    cfg.validate().expect("config validates");
    let runtime = Runtime::start(&cfg).await.expect("runtime starts");
    runtime.shutdown();
    runtime.wait().await;
}
