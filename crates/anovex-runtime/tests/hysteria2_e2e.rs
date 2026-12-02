//! End-to-end: SOCKS → hysteria2 outbound → a real hysteria2 test server → origin.
//!
//! The test server speaks the actual hysteria2 wire protocol over quinn:
//! HTTP/3 `POST /auth` (status 233, `Hysteria-UDP: false`) on the first stream, then
//! raw bidirectional streams carrying `[varint 0x401][varint addrLen][addr][varint padLen]`
//! TCPRequest messages that are tunneled to the origin.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream as StdStream};
use std::sync::Arc;
use std::time::Duration;

use anovex_option::Config;
use anovex_runtime::Runtime;
use bytes::Bytes;
use quinn::{Endpoint, ServerConfig};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

const CERT: &str = include_str!("data/cert.pem");
const KEY: &str = include_str!("data/key.pem");
const PASSWORD: &str = "s3cret";

fn free_udp_port() -> u16 {
    std::net::UdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn free_tcp_port() -> u16 {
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
        while let Ok((mut socket, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                let _ = socket.read(&mut buf).await;
                let _ = socket
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 14\r\nConnection: close\r\n\r\nhysteria2-ok!!")
                    .await;
                let _ = socket.shutdown().await;
            });
        }
    });
    (port, handle)
}

fn server_config() -> ServerConfig {
    let certs: Vec<_> = rustls_pemfile::certs(&mut CERT.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    let key = rustls_pemfile::private_key(&mut KEY.as_bytes())
        .unwrap()
        .unwrap();
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut rustls_config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .unwrap();
    rustls_config.alpn_protocols = vec![b"hysteria".to_vec()];
    let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(rustls_config).unwrap();
    let mut config = ServerConfig::with_crypto(Arc::new(crypto));
    let mut transport = quinn::TransportConfig::default();
    transport.datagram_receive_buffer_size(Some(65536));
    config.transport_config(Arc::new(transport));
    config
}

fn put_varint(buf: &mut Vec<u8>, v: u64) {
    if v < (1 << 6) {
        buf.push(v as u8);
    } else if v < (1 << 14) {
        buf.extend_from_slice(&((v as u16) | 0x4000).to_be_bytes());
    } else if v < (1 << 30) {
        buf.extend_from_slice(&((v as u32) | 0x8000_0000).to_be_bytes());
    } else {
        buf.extend_from_slice(&(v | 0xC000_0000_0000_0000).to_be_bytes());
    }
}

async fn read_varint<R: AsyncRead + Unpin>(r: &mut R) -> std::io::Result<u64> {
    let mut first = [0u8; 1];
    r.read_exact(&mut first).await?;
    let b = first[0];
    match b >> 6 {
        0 => Ok((b & 0x3f) as u64),
        1 => {
            let mut rest = [0u8; 1];
            r.read_exact(&mut rest).await?;
            Ok((((b & 0x3f) as u64) << 8) | rest[0] as u64)
        }
        2 => {
            let mut rest = [0u8; 3];
            r.read_exact(&mut rest).await?;
            Ok((((b & 0x3f) as u64) << 24)
                | ((rest[0] as u64) << 16)
                | ((rest[1] as u64) << 8)
                | rest[2] as u64)
        }
        _ => {
            let mut rest = [0u8; 7];
            r.read_exact(&mut rest).await?;
            let mut v = (b & 0x3f) as u64;
            for x in rest {
                v = (v << 8) | u64::from(x);
            }
            Ok(v)
        }
    }
}

fn start_server(port: u16) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
        let endpoint = Endpoint::server(server_config(), addr).unwrap();
        while let Some(incoming) = endpoint.accept().await {
            let Ok(conn) = incoming.await else {
                continue;
            };
            tokio::spawn(async move {
                // HTTP/3 authentication on the h3 server; keep the underlying quinn
                // connection alive afterwards by forgetting the h3 server (its Drop
                // otherwise closes the whole QUIC connection).
                let raw = conn.clone();
                let h3_conn = h3_quinn::Connection::new(conn);
                let Ok(mut server) = h3::server::builder()
                    .build::<h3_quinn::Connection, Bytes>(h3_conn)
                    .await
                else {
                    return;
                };
                loop {
                    let Ok(Some(resolver)) = server.accept().await else {
                        break;
                    };
                    let Ok((req, mut stream)) = resolver.resolve_request().await else {
                        break;
                    };
                    let authenticated = req.method() == http::Method::POST
                        && req.uri().path() == "/auth"
                        && req
                            .headers()
                            .get("hysteria-auth")
                            .and_then(|v| v.to_str().ok())
                            == Some(PASSWORD);
                    let status = if authenticated { 233 } else { 401 };
                    let response = http::Response::builder()
                        .status(http::StatusCode::from_u16(status).unwrap())
                        .header("hysteria-udp", "false")
                        .body(())
                        .unwrap();
                    if stream.send_response(response).await.is_err() {
                        break;
                    }
                    let _ = stream.finish().await;
                    if authenticated {
                        break;
                    }
                }
                // Preserve the QUIC connection for raw TCPRequest streams.
                std::mem::forget(server);

                // Raw TCP tunnels on fresh bidirectional streams.
                loop {
                    let Ok((mut send, mut recv)) = raw.accept_bi().await else {
                        break;
                    };
                    tokio::spawn(async move {
                        let Ok(frame_type) = read_varint(&mut recv).await else {
                            return;
                        };
                        if frame_type != 0x401 {
                            return;
                        }
                        let Ok(addr_len) = read_varint(&mut recv).await else {
                            return;
                        };
                        let mut addr_bytes = vec![0u8; addr_len as usize];
                        if recv.read_exact(&mut addr_bytes).await.is_err() {
                            return;
                        }
                        let Ok(pad_len) = read_varint(&mut recv).await else {
                            return;
                        };
                        if pad_len > 0 {
                            let mut pad = vec![0u8; pad_len as usize];
                            if recv.read_exact(&mut pad).await.is_err() {
                                return;
                            }
                        }
                        let addr = String::from_utf8_lossy(&addr_bytes).into_owned();
                        let upstream = match tokio::net::TcpStream::connect(&addr).await {
                            Ok(s) => s,
                            Err(_) => {
                                let mut response = Vec::new();
                                response.push(0x01);
                                put_varint(&mut response, 0);
                                put_varint(&mut response, 0);
                                let _ = send.write_all(&response).await;
                                return;
                            }
                        };
                        // TCPResponse: status 0, empty msg, empty padding.
                        let mut response = Vec::new();
                        response.push(0x00);
                        put_varint(&mut response, 0);
                        put_varint(&mut response, 0);
                        if send.write_all(&response).await.is_err() {
                            return;
                        }
                        let (mut upstream_read, mut upstream_write) = tokio::io::split(upstream);
                        let up = tokio::spawn(async move {
                            let _ = tokio::io::copy(&mut recv, &mut upstream_write).await;
                        });
                        let down = tokio::spawn(async move {
                            let _ = tokio::io::copy(&mut upstream_read, &mut send).await;
                        });
                        let _ = up.await;
                        let _ = down.await;
                    });
                }
            });
        }
    })
}

fn config(socks_port: u16, hs_port: u16) -> String {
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
tag = "hs-out"
type = "hysteria2"
server = "127.0.0.1"
server_port = {hs_port}
password = "{PASSWORD}"
tls.enabled = true
tls.server_name = "hysteria.test"
tls.insecure = true

[route]
final = "direct"

[[route.rules]]
inbound = ["socks-in"]
outbound = "hs-out"
"#
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn hysteria2_tunnel_through_real_server() {
    let (origin_port, origin_task) = origin().await;
    let hs_port = free_udp_port();
    let socks_port = free_tcp_port();
    let server = start_server(hs_port);

    let cfg = Config::parse_str(&config(socks_port, hs_port)).expect("config parses");
    cfg.validate().expect("config validates");
    let runtime = Runtime::start(&cfg).await.expect("runtime starts");

    let result = tokio::task::spawn_blocking(move || -> Result<String, String> {
        let mut stream =
            StdStream::connect(("127.0.0.1", socks_port)).map_err(|e| e.to_string())?;
        stream.set_read_timeout(Some(Duration::from_secs(10))).ok();
        stream.set_write_timeout(Some(Duration::from_secs(10))).ok();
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
        if !text.contains("hysteria2-ok") {
            return Err(format!("origin body missing: {text}"));
        }
        Ok(text)
    })
    .await
    .expect("blocking task");
    assert!(result.is_ok(), "hysteria2 tunnel failed: {result:?}");

    runtime.shutdown();
    runtime.wait().await;
    origin_task.abort();
    server.abort();
}

#[test]
fn hysteria2_requires_password_and_tls() {
    let base = r#"
[[inbounds]]
tag = "in"
type = "socks"
listen_port = 4000

[[outbounds]]
tag = "direct"
type = "direct"

[[outbounds]]
tag = "hs"
type = "hysteria2"
server = "127.0.0.1"
server_port = 443
password = ""

[route]
final = "direct"
"#;
    assert!(Config::parse_str(base).is_err(), "empty password rejected");

    let no_tls = r#"
[[inbounds]]
tag = "in"
type = "socks"
listen_port = 4000

[[outbounds]]
tag = "direct"
type = "direct"

[[outbounds]]
tag = "hs"
type = "hysteria2"
server = "127.0.0.1"
server_port = 443
password = "pw"

[route]
final = "direct"
"#;
    assert!(
        Config::parse_str(no_tls).is_err(),
        "hysteria2 without TLS rejected"
    );
}
