//! End-to-end ShadowTLS v3 **inbound** test.
//!
//!   SOCKS client -> runtime A (socks-in) -> socks outbound with `detour`
//!       -> shadowtls outbound -> runtime B shadowtls inbound
//!       -> loopback bridge -> runtime B socks inbound -> direct -> TCP echo
//!
//! The decoy is a minimal TLS responder: it answers the relayed ClientHello with a TLS 1.3
//! ServerHello and then stays open, which is exactly what the v3 handshake needs from a real
//! site (the tunnel keys come from its `server_random`).
//!
//! Covered here: ClientHello session-id HMAC auth, decoy replay, ServerHello forwarding,
//! KDF/HMAC-chain derivation, the detour bridge hand-off, and a real relay of application bytes.

use std::io::{Read, Write};
use std::net::TcpStream as StdStream;
use std::time::Duration;

use anovex_option::Config;
use anovex_runtime::Runtime;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const TLS_HEADER: usize = 5;
const RECORD_HANDSHAKE: u8 = 22;
const HANDSHAKE_SERVER_HELLO: u8 = 2;

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn build_server_hello(server_random: &[u8; 32]) -> Vec<u8> {
    let mut body = Vec::new();
    body.push(HANDSHAKE_SERVER_HELLO);
    let inner_len: usize = 2 + 32 + 1 + 2 + 1 + 2 + 6;
    body.extend_from_slice(&[
        (inner_len >> 16) as u8,
        (inner_len >> 8) as u8,
        inner_len as u8,
    ]);
    body.extend_from_slice(&[0x03, 0x03]);
    body.extend_from_slice(server_random);
    body.push(0);
    body.extend_from_slice(&[0x13, 0x01]);
    body.push(0);
    body.extend_from_slice(&[0x00, 0x06, 0x00, 0x2b, 0x00, 0x02, 0x03, 0x04]);
    let mut frame = Vec::new();
    frame.push(RECORD_HANDSHAKE);
    frame.extend_from_slice(&[0x03, 0x03]);
    frame.extend_from_slice(&(body.len() as u16).to_be_bytes());
    frame.extend_from_slice(&body);
    frame
}

async fn decoy_server(listener: tokio::net::TcpListener) {
    loop {
        let Ok((mut stream, _)) = listener.accept().await else {
            break;
        };
        tokio::spawn(async move {
            let mut header = [0u8; TLS_HEADER];
            if stream.read_exact(&mut header).await.is_err() {
                return;
            }
            let len = u16::from_be_bytes([header[3], header[4]]) as usize;
            let mut body = vec![0u8; len];
            if stream.read_exact(&mut body).await.is_err() {
                return;
            }
            let hello = build_server_hello(&[0x42u8; 32]);
            if stream.write_all(&hello).await.is_err() {
                return;
            }
            // Stay open like a real site waiting for the client's Finished.
            let mut sink = [0u8; 1024];
            while let Ok(n) = stream.read(&mut sink).await {
                if n == 0 {
                    break;
                }
            }
        });
    }
}

async fn tcp_echo() -> (u16, tokio::task::JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let task = tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                while let Ok(n) = stream.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    if stream.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    (port, task)
}

/// Runtime B: the ShadowTLS server side plus the inner SOCKS inbound it detours into.
fn server_config(st_port: u16, inner_port: u16, decoy_port: u16, password: &str) -> String {
    format!(
        r#"
[log]
level = "warn"

[[inbounds]]
tag = "st-in"
type = "shadowtls"
listen = "127.0.0.1"
listen_port = {st_port}
version = 3
strict_mode = false
detour = "inner-socks"
users = [{{ name = "u1", password = "{password}" }}]
handshake = {{ server = "127.0.0.1", server_port = {decoy_port} }}

[[inbounds]]
tag = "inner-socks"
type = "socks"
listen = "127.0.0.1"
listen_port = {inner_port}

[[outbounds]]
tag = "direct"
type = "direct"

[route]
final = "direct"
"#
    )
}

/// Runtime A: client-facing SOCKS inbound, inner SOCKS outbound carried inside ShadowTLS.
fn client_config(socks_port: u16, st_port: u16, inner_port: u16, password: &str) -> String {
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

[[outbounds]]
tag = "inner-socks"
type = "socks"
server = "127.0.0.1"
server_port = {inner_port}
detour = "st-out"

[[outbounds]]
tag = "st-out"
type = "shadowtls"
server = "127.0.0.1"
server_port = {st_port}
password = "{password}"
version = 3
server_name = "example.com"

[route]
final = "direct"

[[route.rules]]
inbound = ["socks-in"]
outbound = "inner-socks"
"#
    )
}

fn socks_roundtrip(socks_port: u16, echo_port: u16) -> Result<String, String> {
    let mut stream = StdStream::connect(("127.0.0.1", socks_port)).map_err(|e| e.to_string())?;
    stream.set_read_timeout(Some(Duration::from_secs(5))).ok();
    stream.set_write_timeout(Some(Duration::from_secs(5))).ok();
    stream.write_all(&[5, 1, 0]).map_err(|e| e.to_string())?;
    let mut method = [0u8; 2];
    stream.read_exact(&mut method).map_err(|e| e.to_string())?;
    if method[1] != 0 {
        return Err(format!("socks method rejected: {method:?}"));
    }
    let mut req = vec![5u8, 1, 0, 1];
    req.extend_from_slice(&[127, 0, 0, 1]);
    req.extend_from_slice(&echo_port.to_be_bytes());
    stream.write_all(&req).map_err(|e| e.to_string())?;
    let mut head = [0u8; 4];
    stream.read_exact(&mut head).map_err(|e| e.to_string())?;
    if head[1] != 0 {
        return Err(format!("socks connect failed: {head:?}"));
    }
    let mut rest = [0u8; 6];
    stream.read_exact(&mut rest).map_err(|e| e.to_string())?;

    let payload = b"shadowtls-inbound-e2e";
    stream.write_all(payload).map_err(|e| e.to_string())?;
    stream.flush().map_err(|e| e.to_string())?;
    let mut reply = vec![0u8; payload.len()];
    stream.read_exact(&mut reply).map_err(|e| e.to_string())?;
    Ok(String::from_utf8_lossy(&reply).into_owned())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shadowtls_inbound_terminates_v3_and_detours() {
    let _ = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::DEBUG)
        .try_init();
    let decoy_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let decoy_port = decoy_listener.local_addr().unwrap().port();
    let decoy = tokio::spawn(decoy_server(decoy_listener));

    let (echo_port, echo) = tcp_echo().await;
    let st_port = free_port();
    let inner_port = free_port();
    let socks_port = free_port();

    let server_cfg = Config::parse_str(&server_config(st_port, inner_port, decoy_port, "v3secret"))
        .expect("server config parses");
    server_cfg.validate().expect("server config validates");
    let server = Runtime::start(&server_cfg).await.expect("server starts");

    let client_cfg = Config::parse_str(&client_config(socks_port, st_port, inner_port, "v3secret"))
        .expect("client config parses");
    client_cfg.validate().expect("client config validates");
    let client = Runtime::start(&client_cfg).await.expect("client starts");

    let result = tokio::task::spawn_blocking(move || socks_roundtrip(socks_port, echo_port))
        .await
        .expect("blocking task");
    assert_eq!(
        result.ok().as_deref(),
        Some("shadowtls-inbound-e2e"),
        "shadowtls inbound must terminate the tunnel and relay application bytes"
    );

    client.shutdown();
    client.wait().await;
    server.shutdown();
    server.wait().await;
    decoy.abort();
    echo.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shadowtls_inbound_rejects_wrong_password() {
    let decoy_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let decoy_port = decoy_listener.local_addr().unwrap().port();
    let decoy = tokio::spawn(decoy_server(decoy_listener));

    let (echo_port, echo) = tcp_echo().await;
    let st_port = free_port();
    let inner_port = free_port();
    let socks_port = free_port();

    let server_cfg = Config::parse_str(&server_config(st_port, inner_port, decoy_port, "right"))
        .expect("server config parses");
    server_cfg.validate().expect("server config validates");
    let server = Runtime::start(&server_cfg).await.expect("server starts");

    // The client authenticates with a different password: it must be relayed to the decoy, so the
    // inner SOCKS handshake never reaches the tunnel and the client fails.
    let client_cfg = Config::parse_str(&client_config(socks_port, st_port, inner_port, "wrong"))
        .expect("client config parses");
    client_cfg.validate().expect("client config validates");
    let client = Runtime::start(&client_cfg).await.expect("client starts");

    let result = tokio::task::spawn_blocking(move || socks_roundtrip(socks_port, echo_port))
        .await
        .expect("blocking task");
    assert!(
        result.is_err(),
        "a mismatched password must not produce a working tunnel, got {result:?}"
    );

    client.shutdown();
    client.wait().await;
    server.shutdown();
    server.wait().await;
    decoy.abort();
    echo.abort();
}

#[test]
fn shadowtls_inbound_requires_users_and_detour() {
    let base = server_config(8443, 1081, 443, "pw");
    assert!(Config::parse_str(&base).is_ok());

    let no_detour = base.replace("detour = \"inner-socks\"", "");
    assert!(
        Config::parse_str(&no_detour).is_err(),
        "detour is mandatory"
    );

    let unknown_detour = base.replace("detour = \"inner-socks\"", "detour = \"nope\"");
    assert!(
        Config::parse_str(&unknown_detour).is_err(),
        "detour must reference an inbound"
    );

    let bad_version = base.replace("version = 3", "version = 2");
    assert!(
        Config::parse_str(&bad_version).is_err(),
        "only v3 is implemented"
    );
}
