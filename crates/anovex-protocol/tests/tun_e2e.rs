//! E2E: userspace tun2socks data plane over an in-memory TUN device.
//!
//! Injects a real IPv4/TCP SYN from a simulated local app, verifies the bridge replies with a
//! valid SYN-ACK, completes the handshake with an ACK, sends HTTP-like payload, and confirms the
//! payload is relayed through the mock outbound and the response is wrapped back into IPv4/TCP
//! segments. No kernel TUN device or CAP_NET_ADMIN is needed.

use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::time::Duration;

use anovex_platform::tun::MemoryTunDevice;
use anovex_protocol::tun::{TunBridge, TunBridgeConfig};
use anovex_route::outbound::{
    Outbound, OutboundError, OutboundKind, OutboundStream, OutboundTarget,
};
use async_trait::async_trait;
use smoltcp::phy::ChecksumCapabilities;
use smoltcp::wire::{
    IpAddress, IpProtocol, Ipv4Packet, Ipv6Address, Ipv6Packet, Ipv6Repr, TcpPacket, TcpRepr,
    TcpSeqNumber,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_util::sync::CancellationToken;

/// Mock outbound: captures the connect target and echoes bytes with a fixed prefix.
struct EchoOutbound {
    target: Arc<std::sync::Mutex<Option<String>>>,
}

#[async_trait]
impl Outbound for EchoOutbound {
    fn tag(&self) -> &str {
        "echo"
    }
    fn kind(&self) -> OutboundKind {
        OutboundKind::Proxy
    }

    async fn connect(
        &self,
        target: &OutboundTarget,
    ) -> Result<Box<dyn OutboundStream>, OutboundError> {
        *self.target.lock().unwrap() = Some(target.display());
        let (client, mut server) = tokio::io::duplex(64 * 1024);
        tokio::spawn(async move {
            let mut buf = vec![0u8; 8192];
            loop {
                let n = match server.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => n,
                };
                let mut out = b"ECHO:".to_vec();
                out.extend_from_slice(&buf[..n]);
                if server.write_all(&out).await.is_err() {
                    break;
                }
            }
        });
        Ok(Box::new(client))
    }
}

fn build_syn(src: Ipv4Addr, dst: Ipv4Addr, sport: u16, dport: u16, seq: i32) -> Vec<u8> {
    build_tcp(
        src,
        dst,
        sport,
        dport,
        smoltcp::wire::TcpControl::Syn,
        TcpSeqNumber(seq),
        None,
        b"",
    )
}

fn build_ack(src: Ipv4Addr, dst: Ipv4Addr, sport: u16, dport: u16, seq: i32, ack: i32) -> Vec<u8> {
    build_tcp(
        src,
        dst,
        sport,
        dport,
        smoltcp::wire::TcpControl::None,
        TcpSeqNumber(seq),
        Some(TcpSeqNumber(ack)),
        b"",
    )
}

fn build_psh(
    src: Ipv4Addr,
    dst: Ipv4Addr,
    sport: u16,
    dport: u16,
    seq: i32,
    ack: i32,
    payload: &[u8],
) -> Vec<u8> {
    build_tcp(
        src,
        dst,
        sport,
        dport,
        smoltcp::wire::TcpControl::Psh,
        TcpSeqNumber(seq),
        Some(TcpSeqNumber(ack)),
        payload,
    )
}

#[allow(clippy::too_many_arguments)]
fn build_tcp(
    src: Ipv4Addr,
    dst: Ipv4Addr,
    sport: u16,
    dport: u16,
    control: smoltcp::wire::TcpControl,
    seq: TcpSeqNumber,
    ack: Option<TcpSeqNumber>,
    payload: &[u8],
) -> Vec<u8> {
    use smoltcp::wire::{Ipv4Address, Ipv4Repr, TcpPacket};
    let caps = ChecksumCapabilities::default();
    let tcp_repr = TcpRepr {
        src_port: sport,
        dst_port: dport,
        control,
        seq_number: seq,
        ack_number: ack,
        window_len: 65535,
        window_scale: None,
        max_seg_size: Some(1460),
        sack_permitted: false,
        sack_ranges: [None, None, None],
        payload,
    };
    let tcp_len = tcp_repr.buffer_len();
    let ip_repr = Ipv4Repr {
        src_addr: Ipv4Address::from(src),
        dst_addr: Ipv4Address::from(dst),
        next_header: IpProtocol::Tcp,
        payload_len: tcp_len,
        hop_limit: 64,
    };
    let mut buf = vec![0u8; ip_repr.buffer_len() + tcp_len];
    {
        let mut ip = Ipv4Packet::new_unchecked(&mut buf[..ip_repr.buffer_len()]);
        ip_repr.emit(&mut ip, &caps);
    }
    {
        let mut tcp = TcpPacket::new_unchecked(&mut buf[ip_repr.buffer_len()..]);
        tcp_repr.emit(
            &mut tcp,
            &IpAddress::Ipv4(Ipv4Address::from(src)),
            &IpAddress::Ipv4(Ipv4Address::from(dst)),
            &caps,
        );
    }
    buf
}

#[derive(Debug)]
struct TcpInfo {
    control: smoltcp::wire::TcpControl,
    seq: i32,
    ack: Option<i32>,
    payload: Vec<u8>,
}

fn parse_tcp(pkt: &[u8]) -> (Ipv4Addr, Ipv4Addr, TcpInfo) {
    let ip = Ipv4Packet::new_checked(pkt).expect("bad ipv4 header");
    let caps = ChecksumCapabilities::default();
    assert!(ip.verify_checksum());
    let r = TcpRepr::parse(
        &TcpPacket::new_checked(ip.payload()).expect("bad tcp header"),
        &IpAddress::Ipv4(ip.src_addr()),
        &IpAddress::Ipv4(ip.dst_addr()),
        &caps,
    )
    .expect("bad tcp repr");
    (
        Ipv4Addr::from(ip.src_addr()),
        Ipv4Addr::from(ip.dst_addr()),
        TcpInfo {
            control: r.control,
            seq: r.seq_number.0,
            ack: r.ack_number.map(|a| a.0),
            payload: r.payload.to_vec(),
        },
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tun2socks_handshake_and_relay() {
    let dev = MemoryTunDevice::new(1500);
    let captured = Arc::new(std::sync::Mutex::new(None));
    let outbound = Arc::new(EchoOutbound {
        target: captured.clone(),
    });
    let bridge = TunBridge::new(TunBridgeConfig::default(), outbound, dev.clone());
    let shutdown = CancellationToken::new();
    let task = {
        let s = shutdown.clone();
        tokio::spawn(async move { bridge.run(s).await })
    };

    let app = Ipv4Addr::new(10, 0, 0, 2);
    let remote = Ipv4Addr::new(93, 184, 216, 34);
    let sport = 50000u16;
    let dport = 80u16;

    // 1. SYN -> expect SYN-ACK.
    dev.inject(build_syn(app, remote, sport, dport, 1000));
    let synack = loop {
        tokio::time::sleep(Duration::from_millis(5)).await;
        let out = dev.drain_outbound();
        if let Some(p) = out.into_iter().find(|p| {
            if p.len() < 20 || p[0] >> 4 != 4 {
                return false;
            }
            let (_, _, r) = parse_tcp(p);
            matches!(r.control, smoltcp::wire::TcpControl::Syn) && r.ack.is_some()
        }) {
            break p;
        }
    };
    let (sip, dip, synack_repr) = parse_tcp(&synack);
    assert_eq!(sip, remote);
    assert_eq!(dip, app);
    assert!(matches!(
        synack_repr.control,
        smoltcp::wire::TcpControl::Syn
    ));
    let our_isn = synack_repr.seq;
    let client_ack = synack_repr.ack.unwrap(); // should be 1001

    // 2. ACK to establish.
    dev.inject(build_ack(
        app,
        remote,
        sport,
        dport,
        client_ack,
        our_isn.wrapping_add(1),
    ));
    tokio::time::sleep(Duration::from_millis(10)).await;

    // 3. PSH with payload -> outbound should receive it and target should be recorded.
    dev.inject(build_psh(
        app,
        remote,
        sport,
        dport,
        client_ack,
        our_isn.wrapping_add(1),
        b"GET /\r\n",
    ));
    let echo = loop {
        tokio::time::sleep(Duration::from_millis(5)).await;
        let out = dev.drain_outbound();
        if let Some(p) = out.into_iter().find(|p| {
            if p.len() < 20 || p[0] >> 4 != 4 {
                return false;
            }
            let tl = u16::from_be_bytes([p[2], p[3]]) as usize;
            if tl > p.len() || tl < 20 {
                return false;
            }
            let (_, _, r) = parse_tcp(p);
            !r.payload.is_empty() && r.payload.starts_with(b"ECHO:")
        }) {
            break p;
        }
    };
    let (_, _, echo_repr) = parse_tcp(&echo);
    assert_eq!(echo_repr.payload, b"ECHO:GET /\r\n");

    let target = captured.lock().unwrap().clone().unwrap();
    assert_eq!(target, "93.184.216.34:80", "unexpected outbound target");

    shutdown.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
}

#[allow(clippy::too_many_arguments)]
fn build_tcp6(
    src: Ipv6Addr,
    dst: Ipv6Addr,
    sport: u16,
    dport: u16,
    control: smoltcp::wire::TcpControl,
    seq: TcpSeqNumber,
    ack: Option<TcpSeqNumber>,
    payload: &[u8],
) -> Vec<u8> {
    let caps = ChecksumCapabilities::default();
    let tcp_repr = TcpRepr {
        src_port: sport,
        dst_port: dport,
        control,
        seq_number: seq,
        ack_number: ack,
        window_len: 65535,
        window_scale: None,
        max_seg_size: Some(1460),
        sack_permitted: false,
        sack_ranges: [None, None, None],
        payload,
    };
    let tcp_len = tcp_repr.buffer_len();
    let ip_repr = Ipv6Repr {
        src_addr: Ipv6Address::from(src),
        dst_addr: Ipv6Address::from(dst),
        next_header: IpProtocol::Tcp,
        payload_len: tcp_len,
        hop_limit: 64,
    };
    let mut buf = vec![0u8; ip_repr.buffer_len() + tcp_len];
    {
        let mut ip = Ipv6Packet::new_unchecked(&mut buf[..ip_repr.buffer_len()]);
        ip_repr.emit(&mut ip);
    }
    {
        let mut tcp = TcpPacket::new_unchecked(&mut buf[ip_repr.buffer_len()..]);
        tcp_repr.emit(
            &mut tcp,
            &IpAddress::Ipv6(Ipv6Address::from(src)),
            &IpAddress::Ipv6(Ipv6Address::from(dst)),
            &caps,
        );
    }
    buf
}

fn parse_tcp6(pkt: &[u8]) -> (Ipv6Addr, Ipv6Addr, TcpInfo) {
    let ip = Ipv6Packet::new_checked(pkt).expect("bad ipv6 header");
    let caps = ChecksumCapabilities::default();
    let r = TcpRepr::parse(
        &TcpPacket::new_checked(ip.payload()).expect("bad tcp header"),
        &IpAddress::Ipv6(ip.src_addr()),
        &IpAddress::Ipv6(ip.dst_addr()),
        &caps,
    )
    .expect("bad tcp repr");
    (
        Ipv6Addr::from(ip.src_addr()),
        Ipv6Addr::from(ip.dst_addr()),
        TcpInfo {
            control: r.control,
            seq: r.seq_number.0,
            ack: r.ack_number.map(|a| a.0),
            payload: r.payload.to_vec(),
        },
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tun2socks_ipv6_handshake_and_relay() {
    let dev = MemoryTunDevice::new(1500);
    let captured = Arc::new(std::sync::Mutex::new(None));
    let outbound = Arc::new(EchoOutbound {
        target: captured.clone(),
    });
    let bridge = TunBridge::new(TunBridgeConfig::default(), outbound, dev.clone());
    let shutdown = CancellationToken::new();
    let task = {
        let s = shutdown.clone();
        tokio::spawn(async move { bridge.run(s).await })
    };

    let app = Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 2);
    let remote = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x34);
    let sport = 50010u16;
    let dport = 443u16;

    dev.inject(build_tcp6(
        app,
        remote,
        sport,
        dport,
        smoltcp::wire::TcpControl::Syn,
        TcpSeqNumber(2000),
        None,
        b"",
    ));
    let synack = loop {
        tokio::time::sleep(Duration::from_millis(5)).await;
        let out = dev.drain_outbound();
        if let Some(p) = out.into_iter().find(|p| {
            if p.len() < 40 || p[0] >> 4 != 6 {
                return false;
            }
            let (_, _, r) = parse_tcp6(p);
            matches!(r.control, smoltcp::wire::TcpControl::Syn) && r.ack.is_some()
        }) {
            break p;
        }
    };
    let (sip, dip, synack_repr) = parse_tcp6(&synack);
    assert_eq!(sip, remote);
    assert_eq!(dip, app);
    let our_isn = synack_repr.seq;
    let client_ack = synack_repr.ack.unwrap();

    dev.inject(build_tcp6(
        app,
        remote,
        sport,
        dport,
        smoltcp::wire::TcpControl::None,
        TcpSeqNumber(client_ack),
        Some(TcpSeqNumber(our_isn.wrapping_add(1))),
        b"",
    ));
    tokio::time::sleep(Duration::from_millis(10)).await;

    dev.inject(build_tcp6(
        app,
        remote,
        sport,
        dport,
        smoltcp::wire::TcpControl::Psh,
        TcpSeqNumber(client_ack),
        Some(TcpSeqNumber(our_isn.wrapping_add(1))),
        b"PING6",
    ));
    let echo = loop {
        tokio::time::sleep(Duration::from_millis(5)).await;
        let out = dev.drain_outbound();
        if let Some(p) = out.into_iter().find(|p| {
            if p.len() < 40 || p[0] >> 4 != 6 {
                return false;
            }
            let (_, _, r) = parse_tcp6(p);
            !r.payload.is_empty() && r.payload.starts_with(b"ECHO:")
        }) {
            break p;
        }
    };
    let (_, _, echo_repr) = parse_tcp6(&echo);
    assert_eq!(echo_repr.payload, b"ECHO:PING6");

    let target = captured.lock().unwrap().clone().unwrap();
    assert_eq!(target, "[2001:db8::34]:443");

    shutdown.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
}
