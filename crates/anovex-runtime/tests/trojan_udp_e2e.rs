//! End-to-end Trojan UDP-over-TCP test:
//! SOCKS UDP ASSOCIATE → trojan-out(CMD_UDP) → trojan-in(CMD_UDP) → direct UDP → echo server.

use std::net::{Ipv4Addr, SocketAddr, UdpSocket as StdUdp};
use std::time::Duration;

use anovex_option::Config;
use anovex_runtime::Runtime;
use tokio::net::UdpSocket;

fn free_port() -> u16 {
    // The trojan inbound binds TCP *and* UDP on the same port. Windows keeps exclusions that
    // differ per protocol (e.g. Hyper-V/WSL dynamic ranges), so a port that is free for UDP may
    // still be denied for TCP (WSAEACCES). Probe both protocols and retry.
    for _ in 0..64 {
        let udp = StdUdp::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = udp.local_addr().unwrap().port();
        if let Ok(tcp) = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, port)) {
            drop(tcp);
            drop(udp);
            return port;
        }
    }
    panic!("could not find a free TCP+UDP port");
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
            data.extend_from_slice(b"-trojan");
            let _ = socket.send_to(&data, from).await;
        }
    });
    (port, task)
}

fn config(socks_port: u16, trojan_in: u16) -> String {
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
tag = "trojan-in"
type = "trojan"
listen = "127.0.0.1"
listen_port = {trojan_in}
password = "test-pass"
tls.enabled = true
tls.certificate_path = "tests/data/cert.pem"
tls.key_path = "tests/data/key.pem"

[[outbounds]]
tag = "direct"
type = "direct"

[[outbounds]]
tag = "trojan-out"
type = "trojan"
server = "127.0.0.1"
server_port = {trojan_in}
password = "test-pass"
tls.enabled = true
tls.server_name = "trojan.test"
tls.insecure = true

[route]
final = "direct"

[[route.rules]]
inbound = ["socks-in"]
outbound = "trojan-out"
"#
    )
}

fn socks_udp_roundtrip(socks_port: u16, echo_port: u16) -> Result<String, String> {
    use std::io::{Read, Write};
    use std::net::TcpStream as StdTcp;

    let mut control = StdTcp::connect(("127.0.0.1", socks_port)).map_err(|e| e.to_string())?;
    control.set_read_timeout(Some(Duration::from_secs(6))).ok();
    control.write_all(&[5, 1, 0]).map_err(|e| e.to_string())?;
    let mut reply = [0u8; 2];
    control.read_exact(&mut reply).map_err(|e| e.to_string())?;

    let req = vec![5u8, 3, 0, 1, 0, 0, 0, 0, 0, 0];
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

    let client = StdUdp::bind("127.0.0.1:0").map_err(|e| e.to_string())?;
    client.set_read_timeout(Some(Duration::from_secs(6))).ok();
    client.send_to(&packet, relay).map_err(|e| e.to_string())?;
    let mut recv = [0u8; 4096];
    let (n, _) = client.recv_from(&mut recv).map_err(|e| e.to_string())?;
    if n < 10 {
        return Err(format!("short udp reply: {n}"));
    }
    Ok(String::from_utf8_lossy(&recv[10..n]).into_owned())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn trojan_udp_loop_through_real_inbound() {
    let (echo_port, echo_task) = udp_echo().await;
    let trojan_in = free_port();
    let socks_port = free_port();
    let cfg = config(socks_port, trojan_in);
    let config = Config::parse_str(&cfg).expect("config parses");
    config.validate().expect("config validates");
    let runtime = Runtime::start(&config).await.expect("runtime starts");

    let result = tokio::task::spawn_blocking(move || socks_udp_roundtrip(socks_port, echo_port))
        .await
        .expect("blocking task");
    assert_eq!(
        result.ok().as_deref(),
        Some("ping-trojan"),
        "trojan udp roundtrip failed"
    );

    runtime.shutdown();
    runtime.wait().await;
    echo_task.abort();
}

#[test]
fn trojan_udp_packet_codec() {
    use anovex_common::addr::SocksAddr;
    use anovex_protocol::trojan::{decode_udp_packet, encode_udp_packet};

    for target in [
        SocksAddr::Ip("127.0.0.1".parse().unwrap(), 5353),
        SocksAddr::Domain("example.com".into(), 8443),
    ] {
        let packet = encode_udp_packet(&target, b"hello");
        let (decoded, payload) = decode_udp_packet(&packet).unwrap();
        assert_eq!(decoded, target);
        assert_eq!(payload, b"hello");
    }
}
