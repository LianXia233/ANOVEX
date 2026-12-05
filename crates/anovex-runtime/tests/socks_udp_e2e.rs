//! End-to-end SOCKS5 outbound UDP ASSOCIATE test.
//!
//! Two real runtimes are chained: the client talks SOCKS5 UDP to runtime A, A routes the flow to
//! its `socks` outbound, which opens one UDP association to runtime B's `socks` inbound, and B
//! relays the datagram to a plain UDP echo server. This is the shape sing-box uses when a SOCKS
//! server is chained behind another proxy, and it exercises:
//!
//! - RFC 1928 §7 request framing (RSV/FRAG/ATYP/ADDR/PORT) in both directions,
//! - per-datagram destination handling inside a single association (two targets, one socket),
//! - the TCP control connection that must stay open for the association to remain valid.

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

async fn udp_echo(suffix: &'static str) -> (u16, tokio::task::JoinHandle<()>) {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = socket.local_addr().unwrap().port();
    let task = tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        loop {
            let Ok((n, from)) = socket.recv_from(&mut buf).await else {
                break;
            };
            let mut data = buf[..n].to_vec();
            data.extend_from_slice(suffix.as_bytes());
            let _ = socket.send_to(&data, from).await;
        }
    });
    (port, task)
}

/// Runtime A: SOCKS inbound for the test client, SOCKS outbound towards runtime B.
fn client_config(socks_port: u16, upstream_port: u16) -> String {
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
tag = "socks-up"
type = "socks"
server = "127.0.0.1"
server_port = {upstream_port}

[route]
final = "direct"

[[route.rules]]
inbound = ["socks-in"]
outbound = "socks-up"
"#
    )
}

/// Runtime B: the upstream SOCKS5 server (its inbound implements UDP ASSOCIATE server-side).
fn upstream_config(upstream_port: u16) -> String {
    format!(
        r#"
[log]
level = "warn"

[[inbounds]]
tag = "socks-up-in"
type = "socks"
listen = "127.0.0.1"
listen_port = {upstream_port}

[[outbounds]]
tag = "direct"
type = "direct"

[route]
final = "direct"
"#
    )
}

/// Speaks SOCKS5 UDP ASSOCIATE and sends datagrams to one or more targets over one association.
/// Targets that never answer produce `None` instead of failing the whole run, so a test can prove
/// the association survives an unreachable destination.
fn socks_udp_multi_target(
    socks_port: u16,
    targets: Vec<u16>,
) -> Result<Vec<Option<String>>, String> {
    use std::io::{Read, Write};
    use std::net::TcpStream as StdTcp;

    let mut control = StdTcp::connect(("127.0.0.1", socks_port)).map_err(|e| e.to_string())?;
    control.set_read_timeout(Some(Duration::from_secs(5))).ok();
    control.write_all(&[5, 1, 0]).map_err(|e| e.to_string())?;
    let mut reply = [0u8; 2];
    control.read_exact(&mut reply).map_err(|e| e.to_string())?;
    if reply[1] != 0 {
        return Err(format!("socks method rejected: {reply:?}"));
    }

    // UDP ASSOCIATE (CMD=3) with an unspecified client endpoint.
    control
        .write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0])
        .map_err(|e| e.to_string())?;
    let mut head = [0u8; 4];
    control.read_exact(&mut head).map_err(|e| e.to_string())?;
    if head[1] != 0 {
        return Err(format!("udp associate failed: {head:?}"));
    }
    if head[3] != 1 {
        return Err(format!("expected IPv4 relay, got atyp {}", head[3]));
    }
    let mut body = [0u8; 6];
    control.read_exact(&mut body).map_err(|e| e.to_string())?;
    let relay = SocketAddr::from((
        Ipv4Addr::new(body[0], body[1], body[2], body[3]),
        u16::from_be_bytes([body[4], body[5]]),
    ));
    if relay.port() == 0 {
        return Err("relay port is zero".into());
    }

    let client = StdUdp::bind("127.0.0.1:0").map_err(|e| e.to_string())?;
    client.set_read_timeout(Some(Duration::from_secs(2))).ok();

    let mut results = Vec::new();
    for port in targets {
        let mut packet = vec![0u8, 0, 0, 1];
        packet.extend_from_slice(&[127, 0, 0, 1]);
        packet.extend_from_slice(&port.to_be_bytes());
        packet.extend_from_slice(b"ping");
        client.send_to(&packet, relay).map_err(|e| e.to_string())?;

        let mut recv = [0u8; 4096];
        match client.recv_from(&mut recv) {
            Ok((n, _)) if n >= 10 => {
                // Reply header: RSV(2) FRAG(1) ATYP(1) IPv4(4) PORT(2).
                results.push(Some(String::from_utf8_lossy(&recv[10..n]).into_owned()));
            }
            // A short body or a read timeout means this destination did not answer.
            Ok(_) => results.push(None),
            Err(_) => results.push(None),
        }
    }
    // Keep the control connection open until the end: closing it would tear the association down.
    drop(control);
    Ok(results)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn socks_outbound_udp_associate_carries_datagrams() {
    let (echo_a, task_a) = udp_echo("-a").await;
    let (echo_b, task_b) = udp_echo("-b").await;

    let upstream_port = free_port();
    let socks_port = free_port();

    let upstream_cfg = Config::parse_str(&upstream_config(upstream_port)).expect("parse");
    upstream_cfg.validate().expect("validate");
    let upstream = Runtime::start(&upstream_cfg).await.expect("start upstream");

    let client_cfg = Config::parse_str(&client_config(socks_port, upstream_port)).expect("parse");
    client_cfg.validate().expect("validate");
    let client = Runtime::start(&client_cfg).await.expect("start client");

    let result = tokio::task::spawn_blocking(move || {
        socks_udp_multi_target(socks_port, vec![echo_a, echo_b])
    })
    .await
    .expect("blocking task");

    assert_eq!(
        result.ok(),
        Some(vec![Some("ping-a".to_string()), Some("ping-b".to_string())]),
        "socks udp association must reach both targets over one association"
    );

    client.shutdown();
    client.wait().await;
    upstream.shutdown();
    upstream.wait().await;
    task_a.abort();
    task_b.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn socks_outbound_udp_association_survives_unknown_target() {
    // A closed port must not kill the association: the second datagram still succeeds.
    let (echo, task) = udp_echo("-ok").await;
    let upstream_port = free_port();
    let socks_port = free_port();

    let upstream_cfg = Config::parse_str(&upstream_config(upstream_port)).expect("parse");
    upstream_cfg.validate().expect("validate");
    let upstream = Runtime::start(&upstream_cfg).await.expect("start upstream");
    let client_cfg = Config::parse_str(&client_config(socks_port, upstream_port)).expect("parse");
    client_cfg.validate().expect("validate");
    let client = Runtime::start(&client_cfg).await.expect("start client");

    let dead_port = free_port();
    let result = tokio::task::spawn_blocking(move || {
        socks_udp_multi_target(socks_port, vec![dead_port, echo])
    })
    .await
    .expect("blocking task");

    // The first datagram goes nowhere; the second must still arrive because the association and
    // its session are intact.
    assert_eq!(
        result.expect("association must stay usable"),
        vec![None, Some("ping-ok".to_string())],
        "an unreachable destination must not tear down the association"
    );

    client.shutdown();
    client.wait().await;
    upstream.shutdown();
    upstream.wait().await;
    task.abort();
}
