//! E2E: userspace tun2socks UDP relay over an in-memory TUN device.
//!
//! Injects a real IPv4/UDP datagram from a simulated local socket, verifies the bridge creates an
//! outbound UDP session, forwards the datagram to its original destination, and wraps the reply
//! back into a valid IPv4/UDP packet addressed to the local socket. No kernel TUN device needed.

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use anovex_common::addr::SocksAddr;
use anovex_platform::tun::MemoryTunDevice;
use anovex_protocol::tun::{TunBridge, TunBridgeConfig};
use anovex_route::outbound::{
    Outbound, OutboundError, OutboundKind, OutboundStream, OutboundTarget, OutboundUdp,
};
use async_trait::async_trait;
use smoltcp::phy::ChecksumCapabilities;
use std::net::Ipv6Addr;

use smoltcp::wire::{
    IpAddress, IpProtocol, Ipv4Address, Ipv4Packet, Ipv4Repr, Ipv6Address, Ipv6Packet, Ipv6Repr,
    UdpPacket, UdpRepr,
};
use tokio::sync::{mpsc, Mutex};
use tokio_util::sync::CancellationToken;

/// Mock UDP session: echoes every datagram back to its sender with an `UP:` prefix.
struct EchoUdpSession {
    out: mpsc::Sender<(SocksAddr, Vec<u8>)>,
    incoming: Mutex<mpsc::Receiver<(SocksAddr, Vec<u8>)>>,
    captured: Arc<std::sync::Mutex<Option<String>>>,
}

#[async_trait]
impl OutboundUdp for EchoUdpSession {
    async fn send_to(&self, data: &[u8], target: &SocksAddr) -> Result<(), OutboundError> {
        if let SocksAddr::Ip(ip, port) = target {
            *self.captured.lock().unwrap() = Some(SocketAddr::new(*ip, *port).to_string());
        }
        self.out
            .send((target.clone(), data.to_vec()))
            .await
            .map_err(|e| OutboundError::Io(std::io::Error::other(e.to_string())))
    }

    async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, SocksAddr), OutboundError> {
        let mut rx = self.incoming.lock().await;
        match rx.recv().await {
            Some((addr, payload)) => {
                let n = payload.len().min(buf.len());
                buf[..n].copy_from_slice(&payload[..n]);
                Ok((n, addr))
            }
            None => Err(OutboundError::Io(std::io::Error::other("session closed"))),
        }
    }
}

/// Mock outbound that only supports UDP sessions.
struct UdpEchoOutbound {
    captured: Arc<std::sync::Mutex<Option<String>>>,
}

#[async_trait]
impl Outbound for UdpEchoOutbound {
    fn tag(&self) -> &str {
        "udp-echo"
    }
    fn kind(&self) -> OutboundKind {
        OutboundKind::Proxy
    }

    async fn connect(
        &self,
        _target: &OutboundTarget,
    ) -> Result<Box<dyn OutboundStream>, OutboundError> {
        Err(OutboundError::NotSupported("tcp unused".into()))
    }

    async fn connect_udp_session(&self) -> Result<Box<dyn OutboundUdp>, OutboundError> {
        let (out_tx, mut out_rx) = mpsc::channel::<(SocksAddr, Vec<u8>)>(16);
        let (in_tx, in_rx) = mpsc::channel::<(SocksAddr, Vec<u8>)>(16);
        tokio::spawn(async move {
            while let Some((addr, data)) = out_rx.recv().await {
                let mut reply = b"UP:".to_vec();
                reply.extend_from_slice(&data);
                if in_tx.send((addr, reply)).await.is_err() {
                    break;
                }
            }
        });
        Ok(Box::new(EchoUdpSession {
            out: out_tx,
            incoming: Mutex::new(in_rx),
            captured: self.captured.clone(),
        }))
    }
}

fn build_udp(src: Ipv4Addr, dst: Ipv4Addr, sport: u16, dport: u16, payload: &[u8]) -> Vec<u8> {
    let caps = ChecksumCapabilities::default();
    let udp_repr = UdpRepr {
        src_port: sport,
        dst_port: dport,
    };
    let udp_len = udp_repr.header_len() + payload.len();
    let ip_repr = Ipv4Repr {
        src_addr: Ipv4Address::from(src),
        dst_addr: Ipv4Address::from(dst),
        next_header: IpProtocol::Udp,
        payload_len: udp_len,
        hop_limit: 64,
    };
    let mut buf = vec![0u8; ip_repr.buffer_len() + udp_len];
    {
        let mut ip = Ipv4Packet::new_unchecked(&mut buf[..ip_repr.buffer_len()]);
        ip_repr.emit(&mut ip, &caps);
    }
    {
        let mut udp = UdpPacket::new_unchecked(&mut buf[ip_repr.buffer_len()..]);
        udp_repr.emit(
            &mut udp,
            &IpAddress::Ipv4(Ipv4Address::from(src)),
            &IpAddress::Ipv4(Ipv4Address::from(dst)),
            payload.len(),
            |p| p.copy_from_slice(payload),
            &caps,
        );
    }
    buf
}

fn parse_udp(pkt: &[u8]) -> (Ipv4Addr, Ipv4Addr, u16, u16, Vec<u8>) {
    let ip = Ipv4Packet::new_checked(pkt).expect("bad ipv4 header");
    assert!(ip.verify_checksum(), "invalid IPv4 checksum");
    let udp = UdpPacket::new_checked(ip.payload()).expect("bad udp header");
    assert!(
        udp.verify_checksum(
            &IpAddress::Ipv4(ip.src_addr()),
            &IpAddress::Ipv4(ip.dst_addr())
        ),
        "invalid UDP checksum"
    );
    (
        Ipv4Addr::from(ip.src_addr()),
        Ipv4Addr::from(ip.dst_addr()),
        udp.src_port(),
        udp.dst_port(),
        udp.payload().to_vec(),
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tun2socks_udp_relay_roundtrip() {
    let dev = MemoryTunDevice::new(1500);
    let captured = Arc::new(std::sync::Mutex::new(None));
    let outbound = Arc::new(UdpEchoOutbound {
        captured: captured.clone(),
    });
    let bridge = TunBridge::new(TunBridgeConfig::default(), outbound, dev.clone());
    let shutdown = CancellationToken::new();
    let task = {
        let s = shutdown.clone();
        tokio::spawn(async move { bridge.run(s).await })
    };

    let app = Ipv4Addr::new(10, 0, 0, 2);
    let remote = Ipv4Addr::new(8, 8, 8, 8);
    let sport = 53000u16;
    let dport = 53u16;

    dev.inject(build_udp(app, remote, sport, dport, b"PING"));

    let reply = loop {
        tokio::time::sleep(Duration::from_millis(5)).await;
        let out = dev.drain_outbound();
        if let Some(p) = out.into_iter().find(|p| {
            if p.len() < 20 || p[0] >> 4 != 4 {
                return false;
            }
            let ip = Ipv4Packet::new_checked(p).expect("valid ipv4");
            ip.next_header() == IpProtocol::Udp && ip.payload().len() >= 8
        }) {
            break p;
        }
    };

    let (sip, dip, sports, dports, payload) = parse_udp(&reply);
    assert_eq!(sip, remote);
    assert_eq!(dip, app);
    assert_eq!(sports, dport);
    assert_eq!(dports, sport);
    assert_eq!(payload, b"UP:PING");

    let target = captured.lock().unwrap().clone().unwrap();
    assert_eq!(target, "8.8.8.8:53", "unexpected outbound UDP target");

    shutdown.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
}

#[test]
fn udp_packet_builder_produces_valid_checksums() {
    let pkt = build_udp(
        Ipv4Addr::new(10, 0, 0, 2),
        Ipv4Addr::new(1, 1, 1, 1),
        40000,
        53,
        b"hello",
    );
    let (src, dst, sport, dport, payload) = parse_udp(&pkt);
    assert_eq!(src, Ipv4Addr::new(10, 0, 0, 2));
    assert_eq!(dst, Ipv4Addr::new(1, 1, 1, 1));
    assert_eq!((sport, dport), (40000, 53));
    assert_eq!(payload, b"hello");
}

fn build_udp6(src: Ipv6Addr, dst: Ipv6Addr, sport: u16, dport: u16, payload: &[u8]) -> Vec<u8> {
    let caps = ChecksumCapabilities::default();
    let udp_repr = UdpRepr {
        src_port: sport,
        dst_port: dport,
    };
    let udp_len = udp_repr.header_len() + payload.len();
    let ip_repr = Ipv6Repr {
        src_addr: Ipv6Address::from(src),
        dst_addr: Ipv6Address::from(dst),
        next_header: IpProtocol::Udp,
        payload_len: udp_len,
        hop_limit: 64,
    };
    let mut buf = vec![0u8; ip_repr.buffer_len() + udp_len];
    {
        let mut ip = Ipv6Packet::new_unchecked(&mut buf[..ip_repr.buffer_len()]);
        ip_repr.emit(&mut ip);
    }
    {
        let mut udp = UdpPacket::new_unchecked(&mut buf[ip_repr.buffer_len()..]);
        udp_repr.emit(
            &mut udp,
            &IpAddress::Ipv6(Ipv6Address::from(src)),
            &IpAddress::Ipv6(Ipv6Address::from(dst)),
            payload.len(),
            |p| p.copy_from_slice(payload),
            &caps,
        );
    }
    buf
}

fn parse_udp6(pkt: &[u8]) -> (Ipv6Addr, Ipv6Addr, u16, u16, Vec<u8>) {
    let ip = Ipv6Packet::new_checked(pkt).expect("bad ipv6 header");
    let caps = ChecksumCapabilities::default();
    let udp = UdpPacket::new_checked(ip.payload()).expect("bad udp header");
    assert!(
        udp.verify_checksum(
            &IpAddress::Ipv6(ip.src_addr()),
            &IpAddress::Ipv6(ip.dst_addr())
        ),
        "invalid UDP checksum"
    );
    let _ = caps;
    (
        Ipv6Addr::from(ip.src_addr()),
        Ipv6Addr::from(ip.dst_addr()),
        udp.src_port(),
        udp.dst_port(),
        udp.payload().to_vec(),
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tun2socks_udp_relay_ipv6_roundtrip() {
    let dev = MemoryTunDevice::new(1500);
    let captured = Arc::new(std::sync::Mutex::new(None));
    let outbound = Arc::new(UdpEchoOutbound {
        captured: captured.clone(),
    });
    let bridge = TunBridge::new(TunBridgeConfig::default(), outbound, dev.clone());
    let shutdown = CancellationToken::new();
    let task = {
        let s = shutdown.clone();
        tokio::spawn(async move { bridge.run(s).await })
    };

    let app = Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 2);
    let remote = Ipv6Addr::new(0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x8888);
    let sport = 53001u16;
    let dport = 53u16;

    dev.inject(build_udp6(app, remote, sport, dport, b"PING6"));

    let reply = loop {
        tokio::time::sleep(Duration::from_millis(5)).await;
        let out = dev.drain_outbound();
        if let Some(p) = out.into_iter().find(|p| {
            if p.len() < 40 || p[0] >> 4 != 6 {
                return false;
            }
            let ip = Ipv6Packet::new_checked(p).expect("valid ipv6");
            ip.next_header() == IpProtocol::Udp && ip.payload().len() >= 8
        }) {
            break p;
        }
    };

    let (sip, dip, sports, dports, payload) = parse_udp6(&reply);
    assert_eq!(sip, remote);
    assert_eq!(dip, app);
    assert_eq!((sports, dports), (dport, sport));
    assert_eq!(payload, b"UP:PING6");

    let target = captured.lock().unwrap().clone().unwrap();
    assert_eq!(target, "[2001:4860:4860::8888]:53");

    shutdown.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
}
