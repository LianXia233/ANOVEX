//! End-to-end ShadowTLS v3 test: SOCKS client → shadowtls outbound → real ShadowTLS v3
//! server (decoy handshake + authenticated tunnel) → echo.
//!
//! Exercises the full path: TOML config parsing/validation, runtime component construction,
//! the Dialer → TCP dial, the v3 ClientHello/ServerHello handshake, the HMAC-chained framed
//! record layer, XOR obscuring, and bidirectional relay through the boxed outbound stream.

use std::io::{Read, Write};
use std::net::TcpStream as StdStream;
use std::time::Duration;

use anovex_option::Config;
use anovex_runtime::Runtime;
use hmac::{Hmac, Mac};
use sha1::Sha1;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

type HmacSha1 = Hmac<Sha1>;

const TLS_HEADER: usize = 5;
const TLS_HMAC_HEADER: usize = TLS_HEADER + 4;
const HMAC_SIZE: usize = 4;
const TLS_RANDOM_SIZE: usize = 32;
const SESSION_ID_SIZE: usize = 32;
const RECORD_HANDSHAKE: u8 = 22;
const RECORD_APP_DATA: u8 = 23;
const HANDSHAKE_CLIENT_HELLO: u8 = 1;
const HANDSHAKE_SERVER_HELLO: u8 = 2;
// Handshake body offsets relative to the TLS record start.
const SESSION_ID_START: usize = TLS_HEADER + 1 + 3 + 2 + TLS_RANDOM_SIZE + 1;

fn hmac_sha1(key: &[u8]) -> HmacSha1 {
    <HmacSha1 as Mac>::new_from_slice(key).expect("HMAC accepts any key length")
}

fn kdf(password: &str, server_random: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(password.as_bytes());
    hasher.update(server_random);
    let mut out = [0u8; 32];
    out.copy_from_slice(&hasher.finalize());
    out
}

fn xor_slice(data: &mut [u8], key: &[u8]) {
    for (i, byte) in data.iter_mut().enumerate() {
        *byte ^= key[i % key.len()];
    }
}

/// Stateful HMAC-SHA1 chain mirroring the client side.
struct Chain {
    inner: HmacSha1,
}

impl Chain {
    fn new(password: &str, server_random: &[u8], suffix: u8) -> Self {
        let mut inner = hmac_sha1(password.as_bytes());
        inner.update(server_random);
        inner.update(&[suffix]);
        Self { inner }
    }

    fn tag(&mut self, payload: &[u8]) -> [u8; HMAC_SIZE] {
        self.inner.update(payload);
        let full = self.inner.clone().finalize().into_bytes();
        let mut tag = [0u8; HMAC_SIZE];
        tag.copy_from_slice(&full[..HMAC_SIZE]);
        self.inner.update(&tag);
        tag
    }

    fn verify(&mut self, payload: &[u8], expected: &[u8]) -> bool {
        self.inner.update(payload);
        let full = self.inner.clone().finalize().into_bytes();
        let ok = expected == &full[..HMAC_SIZE];
        self.inner.update(&full[..HMAC_SIZE]);
        ok
    }
}

async fn read_frame(stream: &mut tokio::net::TcpStream) -> std::io::Result<Vec<u8>> {
    let mut header = [0u8; TLS_HEADER];
    stream.read_exact(&mut header).await?;
    let len = u16::from_be_bytes([header[3], header[4]]) as usize;
    let mut frame = vec![0u8; TLS_HEADER + len];
    frame[..TLS_HEADER].copy_from_slice(&header);
    stream.read_exact(&mut frame[TLS_HEADER..]).await?;
    Ok(frame)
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
    body.push(0); // empty session id
    body.extend_from_slice(&[0x13, 0x01]); // TLS_AES_128_GCM
    body.push(0); // null compression
                  // supported_versions extension (43) = TLS 1.3
    body.extend_from_slice(&[0x00, 0x06, 0x00, 0x2b, 0x00, 0x02, 0x03, 0x04]);
    let mut frame = Vec::new();
    frame.push(RECORD_HANDSHAKE);
    frame.extend_from_slice(&[0x03, 0x03]);
    frame.extend_from_slice(&(body.len() as u16).to_be_bytes());
    frame.extend_from_slice(&body);
    frame
}

/// A minimal ShadowTLS v3 server: verifies the ClientHello session-id HMAC, sends a
/// TLS 1.3 ServerHello, then authenticates/decrypts each record and echoes plaintext.
async fn shadowtls_server(listener: tokio::net::TcpListener, password: String) {
    let (mut stream, _) = listener.accept().await.expect("accept client");

    // 1. Verify ClientHello session-id HMAC.
    let hello = read_frame(&mut stream).await.expect("read client hello");
    assert_eq!(hello[0], RECORD_HANDSHAKE);
    assert_eq!(hello[TLS_HEADER], HANDSHAKE_CLIENT_HELLO);
    assert_eq!(
        hello[TLS_HEADER + 1 + 3 + 2 + TLS_RANDOM_SIZE],
        SESSION_ID_SIZE as u8
    );
    let hmac_index = SESSION_ID_START + SESSION_ID_SIZE - HMAC_SIZE;
    let tag = &hello[hmac_index..hmac_index + HMAC_SIZE];
    let mut verify_input = hello[TLS_HEADER..].to_vec();
    verify_input[hmac_index - TLS_HEADER..hmac_index - TLS_HEADER + HMAC_SIZE].fill(0);
    let mut mac = hmac_sha1(password.as_bytes());
    mac.update(&verify_input);
    let expected = mac.finalize().into_bytes();
    assert_eq!(tag, &expected[..HMAC_SIZE], "server rejected client HMAC");

    // 2. Send ServerHello with a fixed server_random.
    let server_random = [0x42u8; 32];
    stream
        .write_all(&build_server_hello(&server_random))
        .await
        .expect("send server hello");

    // 3. Authenticated echo loop.
    let key = kdf(&password, &server_random);
    let mut write_chain = Chain::new(&password, &server_random, b'S');
    let mut read_chain = Chain::new(&password, &server_random, b'C');
    loop {
        let frame = match read_frame(&mut stream).await {
            Ok(f) => f,
            Err(_) => break,
        };
        if frame.len() < TLS_HMAC_HEADER || frame[0] != RECORD_APP_DATA {
            break;
        }
        let tag = &frame[TLS_HEADER..TLS_HEADER + HMAC_SIZE];
        let payload = &frame[TLS_HMAC_HEADER..];
        assert!(
            read_chain.verify(payload, tag),
            "client frame HMAC mismatch"
        );
        let mut plain = payload.to_vec();
        xor_slice(&mut plain, &key);

        let mut obscured = plain.clone();
        xor_slice(&mut obscured, &key);
        let s_tag = write_chain.tag(&obscured);
        let mut out = vec![RECORD_APP_DATA, 0x03, 0x03];
        out.extend_from_slice(&((HMAC_SIZE + obscured.len()) as u16).to_be_bytes());
        out.extend_from_slice(&s_tag);
        out.extend_from_slice(&obscured);
        if stream.write_all(&out).await.is_err() {
            break;
        }
    }
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn config(socks_port: u16, shadowtls_port: u16) -> String {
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
tag = "st-out"
type = "shadowtls"
server = "127.0.0.1"
server_port = {shadowtls_port}
password = "v3secret"
version = 3
server_name = "example.com"

[route]
final = "st-out"
"#
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shadowtls_tunnel_carries_real_traffic() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let st_port = listener.local_addr().unwrap().port();
    let server_task = tokio::spawn(shadowtls_server(listener, "v3secret".to_string()));

    let socks_port = free_port();
    let config = Config::parse_str(&config(socks_port, st_port)).expect("config parses");
    config.validate().expect("config validates");
    let runtime = Runtime::start(&config).await.expect("runtime starts");

    let payload = b"hello-shadowtls-e2e-payload";
    let result = tokio::task::spawn_blocking(move || -> Result<String, String> {
        let mut stream =
            StdStream::connect(("127.0.0.1", socks_port)).map_err(|e| e.to_string())?;
        stream.set_read_timeout(Some(Duration::from_secs(5))).ok();
        stream.set_write_timeout(Some(Duration::from_secs(5))).ok();

        // SOCKS5 greeting + no-auth method.
        stream.write_all(&[5, 1, 0]).map_err(|e| e.to_string())?;
        let mut method = [0u8; 2];
        stream.read_exact(&mut method).map_err(|e| e.to_string())?;
        if method[1] != 0 {
            return Err(format!("socks auth method rejected: {:?}", method));
        }

        // CONNECT to an arbitrary target; the shadowtls outbound ignores it and tunnels.
        let mut req = vec![5u8, 1, 0, 1];
        req.extend_from_slice(&[127, 0, 0, 1]);
        req.extend_from_slice(&80u16.to_be_bytes());
        stream.write_all(&req).map_err(|e| e.to_string())?;
        let mut head = [0u8; 4];
        stream.read_exact(&mut head).map_err(|e| e.to_string())?;
        if head[1] != 0 {
            return Err(format!("socks connect failed: {:?}", head));
        }
        let mut rest = [0u8; 6];
        stream.read_exact(&mut rest).map_err(|e| e.to_string())?;

        // Push application bytes into the ShadowTLS tunnel and read the echo.
        stream.write_all(payload).map_err(|e| e.to_string())?;
        stream.flush().map_err(|e| e.to_string())?;
        let mut reply = vec![0u8; payload.len()];
        stream.read_exact(&mut reply).map_err(|e| e.to_string())?;
        if reply != payload {
            return Err(format!(
                "echo mismatch: got {:?}",
                String::from_utf8_lossy(&reply)
            ));
        }
        Ok(String::from_utf8_lossy(&reply).into_owned())
    })
    .await
    .expect("blocking task");

    assert!(result.is_ok(), "shadowtls tunnel failed: {result:?}");
    assert_eq!(result.unwrap().as_bytes(), payload);

    runtime.shutdown();
    runtime.wait().await;
    server_task.abort();
}

#[test]
fn wrong_version_and_empty_password_are_rejected() {
    let base = config(1080, 443);
    let bad_version = base.replace("version = 3", "version = 2");
    assert!(
        Config::parse_str(&bad_version).is_err(),
        "shadowtls v2 must be rejected at parse/validate time"
    );

    let empty_password = base.replace("password = \"v3secret\"", "password = \"\"");
    assert!(
        Config::parse_str(&empty_password).is_err(),
        "empty shadowtls password must be rejected at parse/validate time"
    );
}
