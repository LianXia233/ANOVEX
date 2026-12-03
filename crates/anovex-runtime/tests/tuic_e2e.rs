//! End-to-end: SOCKS → TUIC v5 outbound → a real TUIC test server → origin.
//!
//! The test server speaks the actual TUIC v5 wire protocol over quinn:
//! - authentication on a unidirectional stream: `[0x05][0x00][UUID:16][TOKEN:32]`, where
//!   TOKEN is verified via TLS keying-material exporter (label=UUID, context=password);
//! - TCP relay on bidirectional streams: `[0x05][0x01][ADDR]` header, then raw forwarding;
//! - heartbeat datagrams `[0x05][0x04]` are ignored.

use std::collections::hash_map::Entry;
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream as StdStream};
// uuid is used by the test server to derive the expected auth token.
use std::sync::Arc;
use std::time::Duration;

use anovex_option::Config;
use anovex_runtime::Runtime;
use bytes::Bytes;
use quinn::{Endpoint, ServerConfig};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};

const CERT: &str = include_str!("data/cert.pem");
const KEY: &str = include_str!("data/key.pem");
const PASSWORD: &str = "tuic-secret";
const UUID_STR: &str = "00000000-0000-0000-0000-000000000001";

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
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\nConnection: close\r\n\r\ntuic-ok!!!")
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
    rustls_config.alpn_protocols = vec![b"tuic-v5".to_vec()];
    let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(rustls_config).unwrap();
    let mut config = ServerConfig::with_crypto(Arc::new(crypto));
    let mut transport = quinn::TransportConfig::default();
    transport.datagram_receive_buffer_size(Some(65536));
    config.transport_config(Arc::new(transport));
    config
}

fn start_server(port: u16, origin_port: u16) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
        let endpoint = Endpoint::server(server_config(), addr).unwrap();
        while let Some(incoming) = endpoint.accept().await {
            let Ok(conn) = incoming.await else {
                continue;
            };
            let expected_uuid = uuid::Uuid::parse_str(UUID_STR).unwrap();
            let mut expected_token = [0u8; 32];
            if conn
                .export_keying_material(
                    &mut expected_token,
                    expected_uuid.as_bytes(),
                    PASSWORD.as_bytes(),
                )
                .is_err()
            {
                continue;
            }
            let op = origin_port;
            tokio::spawn(async move {
                // Authentication over unidirectional stream.
                let auth_conn = conn.clone();
                let mut auth = tokio::spawn(async move {
                    let Ok(mut recv) = auth_conn.accept_uni().await else {
                        return false;
                    };
                    let mut header = [0u8; 2];
                    if recv.read_exact(&mut header).await.is_err() {
                        return false;
                    }
                    if header != [0x05, 0x00] {
                        return false;
                    }
                    let mut auth_body = [0u8; 48]; // UUID 16 + TOKEN 32
                    if recv.read_exact(&mut auth_body).await.is_err() {
                        return false;
                    }
                    auth_body[..16] == expected_uuid.as_bytes()[..]
                        && auth_body[16..] == expected_token[..]
                });

                // TCP relays on bidirectional streams.
                loop {
                    let Ok((mut send, mut recv)) = conn.accept_bi().await else {
                        break;
                    };
                    let authenticated = (&mut auth).await.unwrap_or(false);
                    if !authenticated {
                        let _ = send.finish();
                        break;
                    }
                    let mut header = [0u8; 2];
                    if recv.read_exact(&mut header).await.is_err() {
                        continue;
                    }
                    if header != [0x05, 0x01] {
                        continue;
                    }
                    // Read the variable-length ADDR: we know our client targets 127.0.0.1:origin_port.
                    // Read type byte then the exact field width, then port.
                    let mut atype = [0u8; 1];
                    if recv.read_exact(&mut atype).await.is_err() {
                        continue;
                    }
                    let (host, port) = match atype[0] {
                        0x01 => {
                            let mut ip = [0u8; 4];
                            if recv.read_exact(&mut ip).await.is_err() {
                                continue;
                            }
                            let mut p = [0u8; 2];
                            if recv.read_exact(&mut p).await.is_err() {
                                continue;
                            }
                            (
                                IpAddr::V4(Ipv4Addr::new(ip[0], ip[1], ip[2], ip[3])).to_string(),
                                u16::from_be_bytes(p),
                            )
                        }
                        0x02 => {
                            let mut ip = [0u8; 16];
                            if recv.read_exact(&mut ip).await.is_err() {
                                continue;
                            }
                            let mut p = [0u8; 2];
                            if recv.read_exact(&mut p).await.is_err() {
                                continue;
                            }
                            (
                                IpAddr::V6(Ipv6Addr::from(ip)).to_string(),
                                u16::from_be_bytes(p),
                            )
                        }
                        0x00 => {
                            let mut len = [0u8; 1];
                            if recv.read_exact(&mut len).await.is_err() {
                                continue;
                            }
                            let mut domain = vec![0u8; len[0] as usize];
                            if recv.read_exact(&mut domain).await.is_err() {
                                continue;
                            }
                            let mut p = [0u8; 2];
                            if recv.read_exact(&mut p).await.is_err() {
                                continue;
                            }
                            (
                                String::from_utf8_lossy(&domain).into_owned(),
                                u16::from_be_bytes(p),
                            )
                        }
                        _ => continue,
                    };
                    let _ = (host, port); // origin_port is authoritative for the local test
                    let upstream = match tokio::net::TcpStream::connect(("127.0.0.1", op)).await {
                        Ok(s) => s,
                        Err(_) => continue,
                    };
                    let (mut up_read, mut up_write) = tokio::io::split(upstream);
                    let up = tokio::spawn(async move {
                        let _ = tokio::io::copy(&mut recv, &mut up_write).await;
                    });
                    let down = tokio::spawn(async move {
                        let _ = tokio::io::copy(&mut up_read, &mut send).await;
                    });
                    let _ = up.await;
                    let _ = down.await;
                }
            });
        }
    })
}

async fn udp_echo() -> (u16, tokio::task::JoinHandle<()>) {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = socket.local_addr().unwrap().port();
    let task = tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        loop {
            let Ok((n, from)) = socket.recv_from(&mut buf).await else {
                break;
            };
            let mut data = buf[..n].to_vec();
            data.extend_from_slice(b"-echo");
            let _ = socket.send_to(&data, from).await;
        }
    });
    (port, task)
}

/// Reads a TUIC ADDR field from a datagram cursor, returning (host, port, consumed_bytes).
fn parse_addr_cursor(cursor: &[u8]) -> Option<(String, u16, usize)> {
    let attr = *cursor.first()?;
    match attr {
        0x01 => {
            if cursor.len() < 7 {
                return None;
            }
            let host =
                IpAddr::V4(Ipv4Addr::new(cursor[1], cursor[2], cursor[3], cursor[4])).to_string();
            let port = u16::from_be_bytes([cursor[5], cursor[6]]);
            Some((host, port, 7))
        }
        0x02 => {
            if cursor.len() < 19 {
                return None;
            }
            let mut arr = [0u8; 16];
            arr.copy_from_slice(&cursor[1..17]);
            let host = IpAddr::V6(Ipv6Addr::from(arr)).to_string();
            let port = u16::from_be_bytes([cursor[17], cursor[18]]);
            Some((host, port, 19))
        }
        0x00 => {
            let len = *cursor.get(1)? as usize;
            if cursor.len() < 2 + len + 2 {
                return None;
            }
            let host = std::str::from_utf8(&cursor[2..2 + len]).ok()?.to_string();
            let port = u16::from_be_bytes([cursor[2 + len], cursor[3 + len]]);
            Some((host, port, 2 + len + 2))
        }
        _ => None,
    }
}

/// Encodes a TUIC ADDR field for a socket address (used for Packet reply source).
fn encode_addr_bytes(addr: SocketAddr) -> Vec<u8> {
    let mut out = Vec::new();
    match addr.ip() {
        IpAddr::V4(v4) => {
            out.push(0x01);
            out.extend_from_slice(&v4.octets());
        }
        IpAddr::V6(v6) => {
            out.push(0x02);
            out.extend_from_slice(&v6.octets());
        }
    }
    out.extend_from_slice(&addr.port().to_be_bytes());
    out
}

/// TUIC server that authenticates and relays UDP over QUIC datagrams (native mode).
fn start_udp_server(port: u16) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
        let endpoint = Endpoint::server(server_config(), addr).unwrap();
        while let Some(incoming) = endpoint.accept().await {
            let Ok(conn) = incoming.await else {
                continue;
            };
            let expected_uuid = uuid::Uuid::parse_str(UUID_STR).unwrap();
            let mut expected_token = [0u8; 32];
            if conn
                .export_keying_material(
                    &mut expected_token,
                    expected_uuid.as_bytes(),
                    PASSWORD.as_bytes(),
                )
                .is_err()
            {
                continue;
            }
            let auth_conn = conn.clone();
            let mut auth = tokio::spawn(async move {
                let Ok(mut recv) = auth_conn.accept_uni().await else {
                    return false;
                };
                let mut header = [0u8; 2];
                if recv.read_exact(&mut header).await.is_err() {
                    return false;
                }
                let mut body = [0u8; 48];
                if recv.read_exact(&mut body).await.is_err() {
                    return false;
                }
                header == [0x05, 0x00]
                    && body[..16] == expected_uuid.as_bytes()[..]
                    && body[16..] == expected_token[..]
            });
            if !(&mut auth).await.unwrap_or(false) {
                continue;
            }
            let data_conn = conn.clone();
            tokio::spawn(async move {
                let mut sessions: HashMap<u16, Arc<UdpSocket>> = HashMap::new();
                loop {
                    let Ok(datagram) = data_conn.read_datagram().await else {
                        break;
                    };
                    if datagram.len() < 2 || datagram[0] != 0x05 || datagram[1] != 0x02 {
                        continue; // heartbeat / dissociate / unknown
                    }
                    if datagram.len() < 12 {
                        continue;
                    }
                    let assoc_id = u16::from_be_bytes([datagram[2], datagram[3]]);
                    let packet_id = u16::from_be_bytes([datagram[4], datagram[5]]);
                    let frag_total = datagram[6];
                    let frag_id = datagram[7];
                    let size = u16::from_be_bytes([datagram[8], datagram[9]]) as usize;
                    if frag_total != 1 || frag_id != 0 {
                        continue; // test clients send single-fragment packets
                    }
                    let Some((host, port, consumed)) = parse_addr_cursor(&datagram[10..]) else {
                        continue;
                    };
                    let payload = &datagram[10 + consumed..];
                    if payload.len() != size {
                        continue;
                    }
                    let socket = match sessions.entry(assoc_id) {
                        Entry::Occupied(e) => Arc::clone(e.get()),
                        Entry::Vacant(e) => {
                            let s = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
                            // Spawn a per-association forwarder: relay replies back as Packet datagrams.
                            let forward = Arc::clone(&s);
                            let oc = data_conn.clone();
                            tokio::spawn(async move {
                                let mut buf = [0u8; 4096];
                                let mut reply_id = packet_id.wrapping_add(1);
                                loop {
                                    let Ok((n, from)) = forward.recv_from(&mut buf).await else {
                                        break;
                                    };
                                    let mut out = Vec::with_capacity(12 + 32 + n);
                                    out.push(0x05);
                                    out.push(0x02);
                                    out.extend_from_slice(&assoc_id.to_be_bytes());
                                    out.extend_from_slice(&reply_id.to_be_bytes());
                                    reply_id = reply_id.wrapping_add(1);
                                    out.push(1); // frag total
                                    out.push(0); // frag id
                                    out.extend_from_slice(&(n as u16).to_be_bytes());
                                    out.extend_from_slice(&encode_addr_bytes(from));
                                    out.extend_from_slice(&buf[..n]);
                                    if oc.send_datagram(Bytes::from(out)).is_err() {
                                        break;
                                    }
                                }
                            });
                            e.insert(s.clone());
                            s
                        }
                    };
                    let _ = socket.send_to(payload, (host.as_str(), port)).await;
                }
            });
        }
    })
}

fn config(socks_port: u16, tuic_port: u16) -> String {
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
tag = "tuic-out"
type = "tuic"
server = "127.0.0.1"
server_port = {tuic_port}
uuid = "{UUID_STR}"
password = "{PASSWORD}"
udp_relay_mode = "native"
tls.enabled = true
tls.server_name = "tuic.test"
tls.insecure = true

[route]
final = "direct"

[[route.rules]]
inbound = ["socks-in"]
outbound = "tuic-out"
"#
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tuic_tunnel_through_real_server() {
    let (origin_port, origin_task) = origin().await;
    let tuic_port = free_udp_port();
    let socks_port = free_tcp_port();
    let server = start_server(tuic_port, origin_port);

    let cfg = Config::parse_str(&config(socks_port, tuic_port)).expect("config parses");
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
        if !text.contains("tuic-ok") {
            return Err(format!("origin body missing: {text}"));
        }
        Ok(text)
    })
    .await
    .expect("blocking task");
    assert!(result.is_ok(), "tuic tunnel failed: {result:?}");

    runtime.shutdown();
    runtime.wait().await;
    origin_task.abort();
    server.abort();
}

#[test]
fn tuic_requires_uuid_password_and_tls() {
    let base = r#"
[[inbounds]]
tag = "in"
type = "socks"
listen_port = 4000

[[outbounds]]
tag = "direct"
type = "direct"

[[outbounds]]
tag = "tuic"
type = "tuic"
server = "127.0.0.1"
server_port = 443
uuid = "not-a-uuid"
password = "pw"
"#;
    assert!(Config::parse_str(base).is_err(), "invalid uuid rejected");

    let no_tls = r#"
[[inbounds]]
tag = "in"
type = "socks"
listen_port = 4000

[[outbounds]]
tag = "direct"
type = "direct"

[[outbounds]]
tag = "tuic"
type = "tuic"
server = "127.0.0.1"
server_port = 443
uuid = "00000000-0000-0000-0000-000000000001"
password = "pw"
"#;
    assert!(
        Config::parse_str(no_tls).is_err(),
        "tuic without TLS rejected"
    );

    let empty_pw = r#"
[[inbounds]]
tag = "in"
type = "socks"
listen_port = 4000

[[outbounds]]
tag = "direct"
type = "direct"

[[outbounds]]
tag = "tuic"
type = "tuic"
server = "127.0.0.1"
server_port = 443
uuid = "00000000-0000-0000-0000-000000000001"
password = ""
tls.enabled = true
"#;
    assert!(
        Config::parse_str(empty_pw).is_err(),
        "tuic with empty password rejected"
    );

    // Both typed options below used to be rejected as unsupported. They are now
    // implemented on the outbound (UoT + 0-RTT) and must parse and validate.
    let unsupported = r#"
[[inbounds]]
tag = "in"
type = "socks"
listen_port = 4000

[[outbounds]]
tag = "direct"
type = "direct"

[[outbounds]]
tag = "tuic"
type = "tuic"
server = "127.0.0.1"
server_port = 443
uuid = "00000000-0000-0000-0000-000000000001"
password = "pw"
udp_relay_mode = "quic"
tls.enabled = true
"#;
    // `udp_relay_mode=quic` (UoT) is now implemented; it must parse and validate.
    assert!(
        Config::parse_str(unsupported).is_ok(),
        "tuic udp_relay_mode=quic (UoT) must be accepted"
    );

    let zero_rtt = unsupported.replace("udp_relay_mode = \"quic\"", "zero_rtt_handshake = true");
    assert!(
        Config::parse_str(&zero_rtt).is_ok(),
        "tuic outbound zero_rtt_handshake must be accepted (0-RTT implemented)"
    );
}

/// Speaks SOCKS5 UDP ASSOCIATE and sends one datagram through the TUIC UDP relay.
fn socks_udp_roundtrip(socks_port: u16, echo_port: u16) -> Result<String, String> {
    use std::net::TcpStream as StdTcp;

    let mut control = StdTcp::connect(("127.0.0.1", socks_port)).map_err(|e| e.to_string())?;
    control.set_read_timeout(Some(Duration::from_secs(10))).ok();
    control.write_all(&[5, 1, 0]).map_err(|e| e.to_string())?;
    let mut reply = [0u8; 2];
    control.read_exact(&mut reply).map_err(|e| e.to_string())?;

    let mut req = vec![5u8, 3, 0, 1];
    req.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
    control.write_all(&req).map_err(|e| e.to_string())?;
    let mut head = [0u8; 4];
    control.read_exact(&mut head).map_err(|e| e.to_string())?;
    if head[1] != 0 {
        return Err(format!("udp associate failed: {head:?}"));
    }
    let mut bnd_addr = [0u8; 4];
    control
        .read_exact(&mut bnd_addr)
        .map_err(|e| e.to_string())?;
    let mut bnd_port = [0u8; 2];
    control
        .read_exact(&mut bnd_port)
        .map_err(|e| e.to_string())?;
    let relay = SocketAddr::from((bnd_addr, u16::from_be_bytes(bnd_port)));

    let mut packet = vec![0u8, 0, 0, 1];
    packet.extend_from_slice(&[127, 0, 0, 1]);
    packet.extend_from_slice(&echo_port.to_be_bytes());
    packet.extend_from_slice(b"ping");

    let client = std::net::UdpSocket::bind("127.0.0.1:0").map_err(|e| e.to_string())?;
    client.set_read_timeout(Some(Duration::from_secs(10))).ok();
    client.send_to(&packet, relay).map_err(|e| e.to_string())?;

    let mut recv = [0u8; 4096];
    let (n, _) = client.recv_from(&mut recv).map_err(|e| e.to_string())?;
    if n < 10 {
        return Err(format!("short udp reply: {n}"));
    }
    let text = String::from_utf8_lossy(&recv[10..n]).into_owned();
    Ok(text)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tuic_udp_relay_through_real_server() {
    let (echo_port, echo_task) = udp_echo().await;
    let tuic_port = free_udp_port();
    let socks_port = free_tcp_port();
    let server = start_udp_server(tuic_port);

    let cfg = Config::parse_str(&config(socks_port, tuic_port)).expect("config parses");
    cfg.validate().expect("config validates");
    let runtime = Runtime::start(&cfg).await.expect("runtime starts");

    let result = tokio::task::spawn_blocking(move || socks_udp_roundtrip(socks_port, echo_port))
        .await
        .expect("blocking task");
    assert_eq!(
        result.as_ref().ok().map(|s| s.as_str()),
        Some("ping-echo"),
        "tuic udp relay roundtrip failed: {result:?}"
    );

    runtime.shutdown();
    runtime.wait().await;
    echo_task.abort();
    server.abort();
}

/// TUIC server that authenticates and relays UDP over unidirectional streams (UoT mode).
/// Each client UDP packet arrives on its own client-initiated uni stream; each reply is
/// written back on a fresh server-initiated uni stream. Dissociate streams are ignored.
fn start_uot_udp_server(port: u16, echo_port: u16) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
        let endpoint = Endpoint::server(server_config(), addr).unwrap();
        while let Some(incoming) = endpoint.accept().await {
            let Ok(conn) = incoming.await else {
                continue;
            };
            let expected_uuid = uuid::Uuid::parse_str(UUID_STR).unwrap();
            let mut expected_token = [0u8; 32];
            if conn
                .export_keying_material(
                    &mut expected_token,
                    expected_uuid.as_bytes(),
                    PASSWORD.as_bytes(),
                )
                .is_err()
            {
                continue;
            }
            // Authenticate on the first uni stream.
            let auth_conn = conn.clone();
            let mut auth = tokio::spawn(async move {
                let Ok(mut recv) = auth_conn.accept_uni().await else {
                    return false;
                };
                let mut header = [0u8; 2];
                if recv.read_exact(&mut header).await.is_err() {
                    return false;
                }
                let mut body = [0u8; 48];
                if recv.read_exact(&mut body).await.is_err() {
                    return false;
                }
                header == [0x05, 0x00]
                    && body[..16] == expected_uuid.as_bytes()[..]
                    && body[16..] == expected_token[..]
            });
            if !(&mut auth).await.unwrap_or(false) {
                continue;
            }
            let data_conn = conn.clone();
            tokio::spawn(async move {
                let mut sessions: HashMap<u16, Arc<UdpSocket>> = HashMap::new();
                loop {
                    // Each UDP packet / dissociate arrives on a client-initiated uni stream.
                    let mut recv = match data_conn.accept_uni().await {
                        Ok(recv) => recv,
                        Err(_) => break,
                    };
                    let bytes = match recv.read_to_end(64 * 1024).await {
                        Ok(bytes) => bytes,
                        Err(_) => continue,
                    };
                    if bytes.len() < 4 || bytes[0] != 0x05 {
                        continue;
                    }
                    if bytes[1] == 0x03 {
                        continue; // Dissociate
                    }
                    if bytes[1] != 0x02 || bytes.len() < 12 {
                        continue;
                    }
                    let assoc_id = u16::from_be_bytes([bytes[2], bytes[3]]);
                    let packet_id = u16::from_be_bytes([bytes[4], bytes[5]]);
                    let frag_total = bytes[6];
                    let frag_id = bytes[7];
                    let size = u16::from_be_bytes([bytes[8], bytes[9]]) as usize;
                    if frag_total != 1 || frag_id != 0 {
                        continue;
                    }
                    let Some((host, port, consumed)) = parse_addr_cursor(&bytes[10..]) else {
                        continue;
                    };
                    let payload = &bytes[10 + consumed..];
                    if payload.len() != size {
                        continue;
                    }
                    let socket = match sessions.entry(assoc_id) {
                        Entry::Occupied(e) => Arc::clone(e.get()),
                        Entry::Vacant(e) => {
                            let s = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
                            // Per-association forwarder: relay replies as server-initiated uni streams.
                            let forward = Arc::clone(&s);
                            let oc = data_conn.clone();
                            tokio::spawn(async move {
                                let mut buf = [0u8; 4096];
                                let mut reply_id = packet_id.wrapping_add(1);
                                loop {
                                    let Ok((n, from)) = forward.recv_from(&mut buf).await else {
                                        break;
                                    };
                                    let mut out = Vec::with_capacity(12 + 32 + n);
                                    out.push(0x05);
                                    out.push(0x02);
                                    out.extend_from_slice(&assoc_id.to_be_bytes());
                                    out.extend_from_slice(&reply_id.to_be_bytes());
                                    reply_id = reply_id.wrapping_add(1);
                                    out.push(1); // frag total
                                    out.push(0); // frag id
                                    out.extend_from_slice(&(n as u16).to_be_bytes());
                                    out.extend_from_slice(&encode_addr_bytes(from));
                                    out.extend_from_slice(&buf[..n]);
                                    if let Ok(mut send) = oc.open_uni().await {
                                        let _ = send.write_all(&out).await;
                                        let _ = send.finish();
                                    }
                                }
                            });
                            e.insert(s.clone());
                            s
                        }
                    };
                    // Forward to the configured upstream echo target (ignore packet's own target).
                    let _ = (host, port);
                    let _ = socket.send_to(payload, ("127.0.0.1", echo_port)).await;
                }
            });
        }
    })
}

fn config_uot(socks_port: u16, tuic_port: u16) -> String {
    config(socks_port, tuic_port)
        .replace("udp_relay_mode = \"native\"", "udp_relay_mode = \"quic\"")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tuic_uot_udp_relay_through_real_server() {
    let tuic_port = free_udp_port();
    let socks_port = free_tcp_port();
    // Upstream UDP echo server the TUIC server forwards packets to.
    let (echo_port, echo_task) = udp_echo().await;
    let server = start_uot_udp_server(tuic_port, echo_port);

    let cfg = Config::parse_str(&config_uot(socks_port, tuic_port)).expect("config parses");
    cfg.validate().expect("config validates");
    let runtime = Runtime::start(&cfg).await.expect("runtime starts");

    let result = tokio::task::spawn_blocking(move || socks_udp_roundtrip(socks_port, echo_port))
        .await
        .expect("blocking task");
    assert_eq!(
        result.as_ref().ok().map(|s| s.as_str()),
        Some("ping-echo"),
        "tuic UoT udp relay roundtrip failed: {result:?}"
    );

    runtime.shutdown();
    runtime.wait().await;
    echo_task.abort();
    server.abort();
}

fn inbound_loopback_config(
    socks_port: u16,
    tuic_port: u16,
    udp_relay_mode: &str,
    outbound_password: &str,
) -> String {
    let cert_path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/cert.pem").replace('\\', "/");
    let key_path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/key.pem").replace('\\', "/");
    format!(
        r#"
[[inbounds]]
tag = "socks-in"
type = "socks"
listen = "127.0.0.1"
listen_port = {socks_port}

[[inbounds]]
tag = "tuic-in"
type = "tuic"
listen = "127.0.0.1"
listen_port = {tuic_port}

[[inbounds.users]]
name = "alice"
uuid = "{UUID_STR}"
password = "{PASSWORD}"

[inbounds.tls]
enabled = true
certificate_path = "{cert_path}"
key_path = "{key_path}"

[[outbounds]]
tag = "direct"
type = "direct"

[[outbounds]]
tag = "tuic-out"
type = "tuic"
server = "127.0.0.1"
server_port = {tuic_port}
uuid = "{UUID_STR}"
password = "{outbound_password}"
udp_relay_mode = "{udp_relay_mode}"
congestion_control = "cubic"
heartbeat = "2s"

[outbounds.tls]
enabled = true
server_name = "trojan.test"
insecure = true

[[route.rules]]
inbound = ["socks-in"]
outbound = "tuic-out"

[route]
final = "direct"
"#
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tuic_inbound_tcp_and_native_udp_e2e() {
    let (origin_port, origin_task) = origin().await;
    let (echo_port, echo_task) = udp_echo().await;
    let tuic_port = free_udp_port();
    let socks_port = free_tcp_port();

    let cfg = Config::parse_str(&inbound_loopback_config(
        socks_port, tuic_port, "native", PASSWORD,
    ))
    .expect("valid config");
    let runtime = Runtime::start(&cfg).await.expect("start runtime");

    let tcp_res = tokio::task::spawn_blocking(move || -> Result<String, String> {
        let mut stream =
            StdStream::connect(format!("127.0.0.1:{socks_port}")).map_err(|e| e.to_string())?;
        stream.set_read_timeout(Some(Duration::from_secs(10))).ok();
        stream.write_all(&[5, 1, 0]).map_err(|e| e.to_string())?;
        let mut reply = [0u8; 2];
        stream.read_exact(&mut reply).map_err(|e| e.to_string())?;
        let mut req = vec![5u8, 1, 0, 1];
        req.extend_from_slice(&[127, 0, 0, 1]);
        req.extend_from_slice(&origin_port.to_be_bytes());
        stream.write_all(&req).map_err(|e| e.to_string())?;
        let mut head = [0u8; 10];
        stream.read_exact(&mut head).map_err(|e| e.to_string())?;
        if head[1] != 0 {
            return Err(format!("socks connect failed: {head:?}"));
        }
        stream
            .write_all(b"GET / HTTP/1.1\r\nHost: origin\r\nConnection: close\r\n\r\n")
            .map_err(|e| e.to_string())?;
        let mut body = Vec::new();
        stream.read_to_end(&mut body).map_err(|e| e.to_string())?;
        let text = String::from_utf8_lossy(&body).into_owned();
        if !text.contains("tuic-ok!!!") {
            return Err(format!("origin body missing: {text}"));
        }
        Ok(text)
    })
    .await
    .expect("blocking task");
    assert!(tcp_res.is_ok(), "tuic inbound TCP failed: {tcp_res:?}");

    let udp_res = tokio::task::spawn_blocking(move || socks_udp_roundtrip(socks_port, echo_port))
        .await
        .expect("blocking udp task");
    assert_eq!(
        udp_res.as_ref().ok().map(|s| s.as_str()),
        Some("ping-echo"),
        "tuic inbound native UDP failed: {udp_res:?}"
    );

    runtime.shutdown();
    runtime.wait().await;
    origin_task.abort();
    echo_task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tuic_inbound_uot_udp_e2e() {
    let (echo_port, echo_task) = udp_echo().await;
    let tuic_port = free_udp_port();
    let socks_port = free_tcp_port();

    let cfg = Config::parse_str(&inbound_loopback_config(
        socks_port, tuic_port, "quic", PASSWORD,
    ))
    .expect("valid config");
    let runtime = Runtime::start(&cfg).await.expect("start runtime");

    let udp_res = tokio::task::spawn_blocking(move || socks_udp_roundtrip(socks_port, echo_port))
        .await
        .expect("blocking uot task");
    assert_eq!(
        udp_res.as_ref().ok().map(|s| s.as_str()),
        Some("ping-echo"),
        "tuic inbound UoT UDP failed: {udp_res:?}"
    );

    runtime.shutdown();
    runtime.wait().await;
    echo_task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tuic_inbound_rejects_wrong_password() {
    let (origin_port, origin_task) = origin().await;
    let tuic_port = free_udp_port();
    let socks_port = free_tcp_port();

    let cfg = Config::parse_str(&inbound_loopback_config(
        socks_port,
        tuic_port,
        "native",
        "wrong-secret",
    ))
    .expect("valid config");
    let runtime = Runtime::start(&cfg).await.expect("start runtime");

    let ok = tokio::task::spawn_blocking(move || -> bool {
        let Ok(mut stream) = StdStream::connect(format!("127.0.0.1:{socks_port}")) else {
            return false;
        };
        stream.set_read_timeout(Some(Duration::from_secs(4))).ok();
        let _ = stream.write_all(&[5, 1, 0]);
        let mut reply = [0u8; 2];
        if stream.read_exact(&mut reply).is_err() {
            return false;
        }
        let mut req = vec![5u8, 1, 0, 1];
        req.extend_from_slice(&[127, 0, 0, 1]);
        req.extend_from_slice(&origin_port.to_be_bytes());
        let _ = stream.write_all(&req);
        let mut head = [0u8; 10];
        if stream.read_exact(&mut head).is_err() || head[1] != 0 {
            return false;
        }
        let _ = stream.write_all(b"GET / HTTP/1.1\r\nHost: origin\r\nConnection: close\r\n\r\n");
        let mut body = Vec::new();
        stream.read_to_end(&mut body).is_ok()
            && String::from_utf8_lossy(&body).contains("tuic-ok!!!")
    })
    .await
    .unwrap();
    assert!(!ok, "wrong password must fail tuic auth");

    runtime.shutdown();
    runtime.wait().await;
    origin_task.abort();
}
