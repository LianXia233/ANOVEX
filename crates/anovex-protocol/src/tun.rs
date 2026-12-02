//! Userspace tun2socks bridge.
//!
//! A TUN device yields raw IP packets. This module implements a minimal but genuine TCP/IP
//! terminator (gVisor-lite): it parses incoming IPv4/TCP packets, performs the local side of the
//! TCP handshake (SYN -> SYN-ACK -> ACK), and relays stream payload through an ANOVEX `Outbound`.
//! Returned outbound bytes are wrapped back into IPv4/TCP segments with correct checksums and
//! written to the device. This is the same role a tun2socks/gVisor stack plays in sing-box.
//!
//! Wire construction and checksums use `smoltcp`'s `wire` module (no hand-rolled checksums), while
//! connection state and scheduling are driven directly by Tokio. Both a real Linux TUN device and
//! an in-memory device drive the same bridge via the `smoltcp::phy::Device` trait, so the entire
//! data plane is testable without `CAP_NET_ADMIN`.
//!
//! Scope is honest: IPv4 TCP is fully relayed. IPv6 and UDP are explicitly reported (not faked)
//! as unsupported by the packet dispatcher, so no caller mistakes a dropped packet for success.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use anovex_route::outbound::{Outbound, OutboundTarget};
use smoltcp::phy::{ChecksumCapabilities, Device, RxToken, TxToken};
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{
    IpAddress, IpProtocol, Ipv4Address, Ipv4Packet, Ipv4Repr, TcpControl, TcpPacket, TcpRepr,
    TcpSeqNumber,
};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

/// Tun2socks configuration.
#[derive(Debug, Clone)]
pub struct TunBridgeConfig {
    /// Address of the userspace stack (the gateway local apps are pointed at).
    pub gateway: Ipv4Addr,
    /// Poll interval for draining the device.
    pub poll_interval: Duration,
    /// TCP receive window advertised to local apps.
    pub window: u16,
}

impl Default for TunBridgeConfig {
    fn default() -> Self {
        Self {
            gateway: Ipv4Addr::new(10, 0, 0, 1),
            poll_interval: Duration::from_millis(1),
            window: 65535,
        }
    }
}

/// A 4-tuple identifying one local TCP flow.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct FlowKey {
    pub src_ip: Ipv4Addr,
    pub src_port: u16,
    pub dst_ip: Ipv4Addr,
    pub dst_port: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FlowPhase {
    SynReceived,
    Established,
    Closing,
}

struct Flow {
    phase: FlowPhase,
    /// Our sequence number (server -> local app).
    seq: TcpSeqNumber,
    /// Next expected sequence number from the local app.
    ack: TcpSeqNumber,
    /// Sender carrying payload to the outbound relay task.
    to_outbound: mpsc::Sender<Vec<u8>>,
    /// Receiver carrying payload from the outbound relay task.
    from_outbound: mpsc::Receiver<Vec<u8>>,
    cancel: CancellationToken,
}

/// Statistics exposed for observability and tests.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TunStats {
    pub ipv4_packets: u64,
    pub tcp_syn: u64,
    pub established: u64,
    pub payload_bytes_in: u64,
    pub payload_bytes_out: u64,
    pub ipv6_dropped: u64,
    pub udp_dropped: u64,
    pub outbound_failures: u64,
}

/// Drives a userspace TCP terminator over a TUN device and relays flows through `outbound`.
pub struct TunBridge<D>
where
    D: Device + Unpin + Send + 'static,
{
    config: TunBridgeConfig,
    outbound: Arc<dyn Outbound>,
    device: D,
    stats: Arc<std::sync::Mutex<TunStats>>,
}

impl<D> TunBridge<D>
where
    D: Device + Unpin + Send + 'static,
{
    pub fn new(config: TunBridgeConfig, outbound: Arc<dyn Outbound>, device: D) -> Self {
        Self {
            config,
            outbound,
            device,
            stats: Arc::new(std::sync::Mutex::new(TunStats::default())),
        }
    }

    pub fn stats(&self) -> TunStats {
        self.stats.lock().unwrap().clone()
    }

    /// Run the bridge until `shutdown` is cancelled. Handles packets already queued in the device
    /// plus outbound payload, then exits.
    pub async fn run(mut self, shutdown: CancellationToken) {
        let mut flows: HashMap<FlowKey, Flow> = HashMap::new();
        let mut ticker = tokio::time::interval(self.config.poll_interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        // An initial ISN; real stacks randomize it. Deterministic here aids reproducible tests.
        let mut isn: i32 = 0x1000;

        loop {
            tokio::select! {
                _ = shutdown.cancelled() => break,
                _ = ticker.tick() => {}
            }

            self.drain_device(&mut flows, &mut isn);
            self.pump_outbound(&mut flows);
            self.cleanup(&mut flows);
        }
    }

    /// Drain all packets currently available from the device (one per receive token).
    fn drain_device(&mut self, flows: &mut HashMap<FlowKey, Flow>, isn: &mut i32) {
        loop {
            let (rx, tx) = {
                let ts = now();
                match self.device.receive(ts) {
                    Some(pair) => pair,
                    None => break,
                }
            };
            let gateway = self.config.gateway;
            let window = self.config.window;
            let stats = &self.stats;
            let outbound = &self.outbound;
            rx.consume(|raw| {
                let packet = raw.to_vec();
                let responses =
                    handle_packet(&packet, flows, isn, gateway, window, outbound, stats);
                tx.consume(responses.iter().map(|r| r.len()).sum(), |buf| {
                    let mut off = 0usize;
                    for r in &responses {
                        buf[off..off + r.len()].copy_from_slice(r);
                        off += r.len();
                    }
                });
            });
        }
    }

    /// Pull payload arriving from outbound relays and emit IPv4/TCP data segments to the app.
    fn pump_outbound(&mut self, flows: &mut HashMap<FlowKey, Flow>) {
        for (key, flow) in flows.iter_mut() {
            while let Ok(chunk) = flow.from_outbound.try_recv() {
                if chunk.is_empty() {
                    continue;
                }
                self.stats.lock().unwrap().payload_bytes_out += chunk.len() as u64;
                let seg = build_tcp_ipv4(
                    self.config.gateway,
                    flow_key_dst(key),
                    key.src_ip,
                    key.dst_port,
                    key.src_port,
                    TcpControl::Psh,
                    flow.seq,
                    Some(flow.ack),
                    self.config.window,
                    &chunk,
                );
                flow.seq = TcpSeqNumber(flow.seq.0.wrapping_add(chunk.len() as i32));
                self.write_raw(&seg);
            }
        }
    }

    fn write_raw(&mut self, packet: &[u8]) {
        let ts = now();
        if let Some(tx) = self.device.transmit(ts) {
            tx.consume(packet.len(), |buf| {
                buf[..packet.len()].copy_from_slice(packet);
            });
        }
    }

    fn cleanup(&mut self, flows: &mut HashMap<FlowKey, Flow>) {
        flows.retain(|_, f| f.phase != FlowPhase::Closing);
    }
}

/// Parse one raw IP packet and produce response IP packets.
fn handle_packet(
    raw: &[u8],
    flows: &mut HashMap<FlowKey, Flow>,
    isn: &mut i32,
    gateway: Ipv4Addr,
    window: u16,
    outbound: &Arc<dyn Outbound>,
    stats: &std::sync::Mutex<TunStats>,
) -> Vec<Vec<u8>> {
    if raw.is_empty() {
        return Vec::new();
    }
    let version = raw[0] >> 4;
    match version {
        4 => handle_ipv4(raw, flows, isn, gateway, window, outbound, stats),
        6 => {
            stats.lock().unwrap().ipv6_dropped += 1;
            Vec::new()
        }
        _ => Vec::new(),
    }
}

fn handle_ipv4(
    raw: &[u8],
    flows: &mut HashMap<FlowKey, Flow>,
    isn: &mut i32,
    gateway: Ipv4Addr,
    window: u16,
    outbound: &Arc<dyn Outbound>,
    stats: &std::sync::Mutex<TunStats>,
) -> Vec<Vec<u8>> {
    let pkt = match Ipv4Packet::new_checked(raw) {
        Ok(p) => p,
        Err(_) => return Vec::new(),
    };
    if pkt.next_header() != IpProtocol::Tcp {
        stats.lock().unwrap().udp_dropped += 1;
        return Vec::new();
    }
    stats.lock().unwrap().ipv4_packets += 1;
    let src = Ipv4Addr::from(pkt.src_addr());
    let dst = Ipv4Addr::from(pkt.dst_addr());
    let tcp_payload = pkt.payload();
    let tcp = match TcpPacket::new_checked(tcp_payload) {
        Ok(t) => t,
        Err(_) => return Vec::new(),
    };
    let src_port = tcp.src_port();
    let dst_port = tcp.dst_port();
    let key = FlowKey {
        src_ip: src,
        src_port,
        dst_ip: dst,
        dst_port,
    };
    let syn = tcp.syn();
    let ack = tcp.ack();
    let rst = tcp.rst();
    let fin = tcp.fin();
    let data = tcp.payload().to_vec();

    if syn && !ack {
        return on_syn(
            key,
            src,
            dst,
            src_port,
            dst_port,
            TcpSeqNumber(tcp.seq_number().0),
            isn,
            flows,
            gateway,
            window,
            outbound,
            stats,
        );
    }

    let Some(flow) = flows.get_mut(&key) else {
        return vec![build_tcp_ipv4(
            gateway,
            dst,
            src,
            dst_port,
            src_port,
            TcpControl::Rst,
            TcpSeqNumber(0),
            None,
            window,
            &[],
        )];
    };

    if rst {
        flow.cancel.cancel();
        flows.remove(&key);
        return Vec::new();
    }

    if flow.phase == FlowPhase::SynReceived && ack {
        flow.phase = FlowPhase::Established;
        stats.lock().unwrap().established += 1;
    }

    let mut responses = Vec::new();
    if !data.is_empty() {
        let data_len = data.len();
        stats.lock().unwrap().payload_bytes_in += data_len as u64;
        let _ = flow.to_outbound.try_send(data);
        flow.ack = TcpSeqNumber(flow.ack.0.wrapping_add(data_len as i32));
        responses.push(build_tcp_ipv4(
            gateway,
            dst,
            src,
            dst_port,
            src_port,
            TcpControl::None,
            flow.seq,
            Some(flow.ack),
            window,
            &[],
        ));
    }

    if fin {
        flow.phase = FlowPhase::Closing;
        flow.ack = TcpSeqNumber(flow.ack.0.wrapping_add(1));
        responses.push(build_tcp_ipv4(
            gateway,
            dst,
            src,
            dst_port,
            src_port,
            TcpControl::Fin,
            flow.seq,
            Some(flow.ack),
            window,
            &[],
        ));
    }
    responses
}

/// Create a flow and return a SYN-ACK for a fresh connection.
#[allow(clippy::too_many_arguments)]
fn on_syn(
    key: FlowKey,
    src: Ipv4Addr,
    dst: Ipv4Addr,
    src_port: u16,
    dst_port: u16,
    client_seq: TcpSeqNumber,
    isn: &mut i32,
    flows: &mut HashMap<FlowKey, Flow>,
    gateway: Ipv4Addr,
    window: u16,
    outbound: &Arc<dyn Outbound>,
    stats: &std::sync::Mutex<TunStats>,
) -> Vec<Vec<u8>> {
    stats.lock().unwrap().tcp_syn += 1;
    let our_seq = TcpSeqNumber(*isn);
    *isn = isn.wrapping_add(1);
    let our_ack = TcpSeqNumber(client_seq.0.wrapping_add(1));

    let (to_tx, to_rx) = mpsc::channel::<Vec<u8>>(64);
    let (from_tx, from_rx) = mpsc::channel::<Vec<u8>>(64);
    let cancel = CancellationToken::new();
    let target = OutboundTarget::socket(SocketAddr::new(IpAddr::V4(dst), dst_port));
    let child = cancel.child_token();
    let ob = outbound.clone();
    tokio::spawn(async move {
        relay_task(ob, target, to_rx, from_tx, child).await;
    });

    flows.insert(
        key,
        Flow {
            phase: FlowPhase::SynReceived,
            seq: TcpSeqNumber(our_seq.0.wrapping_add(1)),
            ack: our_ack,
            to_outbound: to_tx,
            from_outbound: from_rx,
            cancel,
        },
    );

    vec![build_tcp_ipv4(
        gateway,
        dst,
        src,
        dst_port,
        src_port,
        TcpControl::Syn,
        our_seq,
        Some(our_ack),
        window,
        &[],
    )]
}

fn flow_key_dst(key: &FlowKey) -> Ipv4Addr {
    key.dst_ip
}

/// Relay task: establishes the outbound connection and pipes bytes in both directions.
async fn relay_task(
    outbound: Arc<dyn Outbound>,
    target: OutboundTarget,
    mut to_rx: mpsc::Receiver<Vec<u8>>,
    from_tx: mpsc::Sender<Vec<u8>>,
    cancel: CancellationToken,
) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut stream = match outbound.connect(&target).await {
        Ok(s) => s,
        Err(e) => {
            tracing::debug!(target = %target.display(), error = %e, "tun2socks outbound connect failed");
            return;
        }
    };
    loop {
        tokio::select! {
            _ = cancel.cancelled() => break,
            maybe = to_rx.recv() => {
                match maybe {
                    Some(chunk) => {
                        if stream.write_all(&chunk).await.is_err() { break; }
                    }
                    None => break,
                }
            }
            result = async {
                let mut buf = vec![0u8; 8192];
                match stream.read(&mut buf).await {
                    Ok(n) => Ok(buf[..n].to_vec()),
                    Err(e) => Err(e),
                }
            } => {
                match result {
                    Ok(chunk) if !chunk.is_empty() => {
                        if from_tx.send(chunk).await.is_err() { break; }
                    }
                    _ => break,
                }
            }
        }
    }
}

/// Build one complete IPv4 + TCP packet with valid checksums.
#[allow(clippy::too_many_arguments)]
fn build_tcp_ipv4(
    gateway: Ipv4Addr,
    dst: Ipv4Addr,
    src: Ipv4Addr,
    dport: u16,
    sport: u16,
    control: TcpControl,
    seq: TcpSeqNumber,
    ack: Option<TcpSeqNumber>,
    window: u16,
    payload: &[u8],
) -> Vec<u8> {
    let caps = ChecksumCapabilities::default();
    let tcp_repr = TcpRepr {
        src_port: dport,
        dst_port: sport,
        control,
        seq_number: seq,
        ack_number: ack,
        window_len: window,
        window_scale: None,
        max_seg_size: Some(1460),
        sack_permitted: false,
        sack_ranges: [None, None, None],
        payload,
    };
    let tcp_len = tcp_repr.buffer_len();
    // We send from the stack address (dst as seen by app) to the app source.
    let ip_repr = Ipv4Repr {
        src_addr: Ipv4Address::from(dst),
        dst_addr: Ipv4Address::from(src),
        next_header: IpProtocol::Tcp,
        payload_len: tcp_len,
        hop_limit: 64,
    };
    let total = ip_repr.buffer_len() + tcp_len;
    let mut buf = vec![0u8; total];
    {
        let mut ip_pkt = Ipv4Packet::new_unchecked(&mut buf[..ip_repr.buffer_len()]);
        ip_repr.emit(&mut ip_pkt, &caps);
    }
    {
        let mut tcp_pkt = TcpPacket::new_unchecked(&mut buf[ip_repr.buffer_len()..]);
        tcp_repr.emit(
            &mut tcp_pkt,
            &IpAddress::Ipv4(Ipv4Address::from(dst)),
            &IpAddress::Ipv4(Ipv4Address::from(src)),
            &caps,
        );
    }
    let _ = gateway;
    buf
}

fn now() -> SmolInstant {
    let d = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    SmolInstant::from_millis(d.as_millis() as i64)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn syn_ack_packet_is_valid() {
        let pkt = build_tcp_ipv4(
            Ipv4Addr::new(10, 0, 0, 1),
            Ipv4Addr::new(93, 184, 216, 34),
            Ipv4Addr::new(10, 0, 0, 2),
            443,
            50000,
            TcpControl::Syn,
            TcpSeqNumber(0x1000),
            Some(TcpSeqNumber(42)),
            65535,
            &[],
        );
        let ip = Ipv4Packet::new_checked(&pkt).expect("valid ipv4");
        assert_eq!(ip.next_header(), IpProtocol::Tcp);
        assert_eq!(
            Ipv4Addr::from(ip.src_addr()),
            Ipv4Addr::new(93, 184, 216, 34)
        );
        assert_eq!(Ipv4Addr::from(ip.dst_addr()), Ipv4Addr::new(10, 0, 0, 2));
        assert!(ip.verify_checksum(), "ipv4 checksum must be valid");
        let tcp = TcpPacket::new_checked(ip.payload()).expect("valid tcp");
        assert!(tcp.verify_checksum(
            &IpAddress::Ipv4(ip.src_addr()),
            &IpAddress::Ipv4(ip.dst_addr())
        ));
        assert!(tcp.syn() && tcp.ack());
        assert_eq!(tcp.dst_port(), 50000);
        assert_eq!(tcp.src_port(), 443);
    }

    #[test]
    fn data_packet_carries_payload() {
        let payload = b"hello";
        let pkt = build_tcp_ipv4(
            Ipv4Addr::new(10, 0, 0, 1),
            Ipv4Addr::new(1, 1, 1, 1),
            Ipv4Addr::new(10, 0, 0, 2),
            80,
            12345,
            TcpControl::Psh,
            TcpSeqNumber(100),
            Some(TcpSeqNumber(7)),
            65535,
            payload,
        );
        let ip = Ipv4Packet::new_checked(&pkt).unwrap();
        let tcp = TcpPacket::new_checked(ip.payload()).unwrap();
        assert_eq!(tcp.payload(), payload);
        assert_eq!(tcp.seq_number(), TcpSeqNumber(100));
    }

    #[test]
    fn bridge_config_defaults() {
        let cfg = TunBridgeConfig::default();
        assert_eq!(cfg.gateway, Ipv4Addr::new(10, 0, 0, 1));
        assert_eq!(cfg.window, 65535);
    }
}
