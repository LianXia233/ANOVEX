//! End-to-end Shadowsocks UDP test:
//! SOCKS UDP ASSOCIATE → ss outbound (AEAD datagrams) → ss inbound → direct UDP → echo server.
//! Exercises OutboundUdp sessions, per-datagram salt/subkey derivation and the fat UDP channel.

use std::net::{Ipv4Addr, SocketAddr, UdpSocket as StdUdp};
use std::time::Duration;

use anovex_option::Config;
use anovex_runtime::Runtime;
use tokio::net::UdpSocket;

fn free_port() -> u16 {
    StdUdp::bind((Ipv4Addr::LOCALHOST, 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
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

fn config(socks_port: u16, ss_in: u16) -> String {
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
tag = "ss-in"
type = "shadowsocks"
listen = "127.0.0.1"
listen_port = {ss_in}
method = "chacha20-ietf-poly1305"
password = "test-password"

[[outbounds]]
tag = "direct"
type = "direct"

[[outbounds]]
tag = "ss-out"
type = "shadowsocks"
server = "127.0.0.1"
server_port = {ss_in}
method = "chacha20-ietf-poly1305"
password = "test-password"

[route]
final = "direct"

[[route.rules]]
inbound = ["socks-in"]
outbound = "ss-out"
"#
    )
}

/// Speaks the SOCKS5 UDP ASSOCIATE handshake and sends one UDP datagram.
fn socks_udp_roundtrip(socks_port: u16, echo_port: u16) -> Result<String, String> {
    use std::io::{Read, Write};
    use std::net::TcpStream as StdTcp;

    let mut control = StdTcp::connect(("127.0.0.1", socks_port)).map_err(|e| e.to_string())?;
    control.set_read_timeout(Some(Duration::from_secs(5))).ok();
    control.write_all(&[5, 1, 0]).map_err(|e| e.to_string())?;
    let mut reply = [0u8; 2];
    control.read_exact(&mut reply).map_err(|e| e.to_string())?;

    // UDP ASSOCIATE with an unspecified destination; the client must use the replied relay addr.
    let mut req = vec![5u8, 3, 0, 1];
    req.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
    control.write_all(&req).map_err(|e| e.to_string())?;
    let mut head = [0u8; 4];
    control.read_exact(&mut head).map_err(|e| e.to_string())?;
    if head[1] != 0 {
        return Err(format!("udp associate failed: {head:?}"));
    }
    let mut bnd_addr = [0u8, 0, 0, 0];
    control
        .read_exact(&mut bnd_addr)
        .map_err(|e| e.to_string())?;
    let mut bnd_port = [0u8; 2];
    control
        .read_exact(&mut bnd_port)
        .map_err(|e| e.to_string())?;
    let relay = SocketAddr::from((bnd_addr, u16::from_be_bytes(bnd_port)));

    // SOCKS UDP request header: RSV(2) FRAG(1) ATYP(1) IPv4(4) PORT(2) + payload.
    let mut packet = vec![0u8, 0, 0, 1];
    packet.extend_from_slice(&[127, 0, 0, 1]);
    packet.extend_from_slice(&echo_port.to_be_bytes());
    packet.extend_from_slice(b"ping");

    let client = StdUdp::bind("127.0.0.1:0").map_err(|e| e.to_string())?;
    client.set_read_timeout(Some(Duration::from_secs(5))).ok();
    client.send_to(&packet, relay).map_err(|e| e.to_string())?;

    let mut recv = [0u8; 4096];
    let (n, _) = client.recv_from(&mut recv).map_err(|e| e.to_string())?;
    // Reply header: RSV(2) FRAG(1) ATYP(1); IPv4 => 4 + 2 address bytes, then payload.
    if n < 10 {
        return Err(format!("short udp reply: {n}"));
    }
    let text = String::from_utf8_lossy(&recv[10..n]).into_owned();
    Ok(text)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shadowsocks_udp_loop_through_real_inbound() {
    let (echo_port, echo_task) = udp_echo().await;
    let ss_in = free_port();
    let socks_port = free_port();
    let cfg = config(socks_port, ss_in);
    let config = Config::parse_str(&cfg).expect("config parses");
    config.validate().expect("config validates");
    let runtime = Runtime::start(&config).await.expect("runtime starts");

    let result = tokio::task::spawn_blocking(move || socks_udp_roundtrip(socks_port, echo_port))
        .await
        .expect("blocking task");
    assert_eq!(
        result.ok().as_deref(),
        Some("ping-echo"),
        "ss udp roundtrip failed"
    );

    runtime.shutdown();
    runtime.wait().await;
    echo_task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shadowsocks_udp_codec_roundtrip() {
    use anovex_common::addr::SocksAddr;
    use anovex_protocol::shadow::{decode_udp_datagram, encode_udp_datagram, SsKey, SsMethod};

    let key = SsKey::new("codec-password", SsMethod::Aes256Gcm);
    let target = SocksAddr::Domain("example.com".into(), 8443);
    let datagram = encode_udp_datagram(&key, &target, b"hello-udp").unwrap();
    let (decoded_target, decoded_payload) = decode_udp_datagram(&key, &datagram).unwrap();
    assert_eq!(decoded_target, target);
    assert_eq!(&decoded_payload, b"hello-udp");

    // A wrong key must fail authentication.
    let wrong = SsKey::new("wrong-password", SsMethod::Aes256Gcm);
    assert!(decode_udp_datagram(&wrong, &datagram).is_err());
}
