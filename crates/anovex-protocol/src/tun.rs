//! Userspace tun2socks bridge.
//!
//! A TUN device yields raw IP packets. This module implements a minimal but genuine TCP/IP
//! terminator (gVisor-lite): it parses incoming IPv4/IPv6 TCP and UDP packets, performs the local
//! side of the TCP handshake (SYN -> SYN-ACK -> ACK), and relays stream payload through an ANOVEX
//! `Outbound`. UDP datagrams are relayed through an `OutboundUdp` session keyed by the local
//! socket, with each datagram carrying its own absolute destination. Returned outbound bytes are
//! wrapped back into IPv4/IPv6 TCP segments or UDP datagrams with correct checksums and written
//! to the device. This is the same role a tun2socks/gVisor stack plays in sing-box.
//!
//! Wire construction and checksums use `smoltcp`'s `wire` module (no hand-rolled checksums), while
//! connection state and scheduling are driven directly by Tokio. Both a real Linux TUN device and
//! an in-memory device drive the same bridge via the `smoltcp::phy::Device` trait, so the entire
//! data plane is testable without `CAP_NET_ADMIN`.
//!
//! Scope is honest: TCP and UDP over both IPv4 and IPv6 are relayed; unsupported IP protocols are
//! counted and dropped, never treated as success.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use anovex_common::addr::SocksAddr;
use anovex_route::outbound::{Outbound, OutboundTarget, OutboundUdp};
use smoltcp::phy::{ChecksumCapabilities, Device, RxToken, TxToken};
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{
    IpAddress, IpProtocol, Ipv4Address, Ipv4Packet, Ipv4Repr, Ipv6Address, Ipv6Packet, Ipv6Repr,
    TcpControl, TcpPacket, TcpRepr, TcpSeqNumber, UdpPacket, UdpRepr,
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
    /// Interface MTU; MSS and UDP payload caps are derived from it.
    pub mtu: usize,
}

impl Default for TunBridgeConfig {
    fn default() -> Self {
        Self {
            gateway: Ipv4Addr::new(10, 0, 0, 1),
            poll_interval: Duration::from_millis(1),
            window: 65535,
            mtu: 1500,
        }
    }
}

/// A 4-tuple identifying one local TCP flow.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct FlowKey {
    pub src_ip: IpAddr,
    pub src_port: u16,
    pub dst_ip: IpAddr,
    pub dst_port: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FlowPhase {
    SynReceived,
    Established,
    Closing,
}

/// Hard cap on tracked TCP flows. Without it a SYN flood (every SYN spawns a relay task and
/// inserts an entry) grows tasks, upstream sockets and memory at packet rate.
const MAX_TCP_FLOWS: usize = 4096;

/// Hard cap on tracked UDP socket associations (oldest idle association is evicted first).
const MAX_UDP_FLOWS: usize = 2048;

/// Half-open TCP flows (SYN seen, handshake never completed) are dropped after this.
const SYN_TIMEOUT: Duration = Duration::from_secs(10);

/// Established TCP flows with no traffic in either direction are dropped after this.
const TCP_IDLE_TIMEOUT: Duration = Duration::from_secs(300);

/// UDP associations with no datagram in either direction are dropped after this.
const UDP_IDLE_TIMEOUT: Duration = Duration::from_secs(60);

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
    /// Last packet/byte activity, used by the idle/half-open aging sweep.
    last_active: std::time::Instant,
}

/// Statistics exposed for observability and tests.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TunStats {
    pub ipv4_packets: u64,
    pub tcp_syn: u64,
    pub established: u64,
    pub payload_bytes_in: u64,
    pub payload_bytes_out: u64,
    pub udp_packets: u64,
    pub udp_payload_bytes_in: u64,
    pub udp_payload_bytes_out: u64,
    pub ipv6_packets: u64,
    pub udp_dropped: u64,
    pub outbound_failures: u64,
}

/// A UDP "association" from one local socket. The remote address is carried per datagram, so a
/// single session (and a single outbound association) serves all peers of that socket.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct UdpFlowKey {
    src_ip: IpAddr,
    src_port: u16,
}

struct UdpFlow {
    to_outbound: mpsc::Sender<(SocketAddr, Vec<u8>)>,
    from_outbound: mpsc::Receiver<(SocketAddr, Vec<u8>)>,
    cancel: CancellationToken,
    last_active: std::time::Instant,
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
        let mut udp_flows: HashMap<UdpFlowKey, UdpFlow> = HashMap::new();
        let mut ticker = tokio::time::interval(self.config.poll_interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        // An initial ISN; real stacks randomize it. Deterministic here aids reproducible tests.
        let mut isn: i32 = 0x1000;

        loop {
            tokio::select! {
                _ = shutdown.cancelled() => break,
                _ = ticker.tick() => {}
            }

            self.drain_device(&mut flows, &mut udp_flows, &mut isn);
            self.pump_outbound(&mut flows);
            self.pump_udp(&mut udp_flows);
            self.cleanup(&mut flows, &mut udp_flows);
        }
    }

    /// Drain packets currently available from the device (one per receive token).
    ///
    /// The batch is bounded so `pump_outbound` / `pump_udp` still get a turn under sustained
    /// load; an unbounded loop starves the response path whenever packets keep arriving.
    fn drain_device(
        &mut self,
        flows: &mut HashMap<FlowKey, Flow>,
        udp_flows: &mut HashMap<UdpFlowKey, UdpFlow>,
        isn: &mut i32,
    ) {
        const MAX_PACKETS_PER_TICK: usize = 256;
        let mut budget = MAX_PACKETS_PER_TICK;
        loop {
            if budget == 0 {
                break;
            }
            // One `write()` per frame: a TUN device treats every write as exactly one packet, so
            // concatenating several responses into a single write produces a malformed frame that
            // the kernel silently drops. sing-tun follows the same rule in `BatchWrite`.
            let responses = {
                let (rx, _tx) = {
                    let ts = now();
                    match self.device.receive(ts) {
                        Some(pair) => pair,
                        None => break,
                    }
                };
                let window = self.config.window;
                let stats = &self.stats;
                let outbound = &self.outbound;
                rx.consume(|raw| {
                    handle_packet(
                        raw,
                        flows,
                        udp_flows,
                        isn,
                        window,
                        self.config.mtu,
                        outbound,
                        stats,
                    )
                })
            };
            budget -= 1;
            for response in &responses {
                self.write_raw(response);
            }
        }
    }

    /// Pull payload arriving from outbound relays and emit TCP segments to the app.
    fn pump_outbound(&mut self, flows: &mut HashMap<FlowKey, Flow>) {
        for (key, flow) in flows.iter_mut() {
            while let Ok(chunk) = flow.from_outbound.try_recv() {
                if chunk.is_empty() {
                    continue;
                }
                flow.last_active = std::time::Instant::now();
                self.stats.lock().unwrap().payload_bytes_out += chunk.len() as u64;
                // Segment to the MSS advertised in our SYN-ACK. A single oversized frame carries the
                // DF bit, so the kernel drops it on any path with a smaller MTU (the LAN is 1500
                // while the tunnel is 9000) and the client never sees the payload.
                let mss = tcp_mss(flow_key_dst(key), self.config.mtu) as usize;
                for segment in chunk.chunks(mss) {
                    let seg = build_tcp_ip(
                        flow_key_dst(key),
                        key.src_ip,
                        key.dst_port,
                        key.src_port,
                        TcpControl::Psh,
                        flow.seq,
                        Some(flow.ack),
                        self.config.window,
                        segment,
                        None,
                    );
                    flow.seq = TcpSeqNumber(flow.seq.0.wrapping_add(segment.len() as i32));
                    self.write_raw(&seg);
                }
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

    /// Pull datagrams arriving from outbound UDP sessions and emit them to the local socket.
    fn pump_udp(&mut self, udp_flows: &mut HashMap<UdpFlowKey, UdpFlow>) {
        for (key, flow) in udp_flows.iter_mut() {
            while let Ok((remote, payload)) = flow.from_outbound.try_recv() {
                if payload.is_empty() {
                    continue;
                }
                flow.last_active = std::time::Instant::now();
                if payload.len() > udp_max_payload(remote.ip(), self.config.mtu) {
                    tracing::debug!(
                        len = payload.len(),
                        "tun2socks dropping oversized UDP reply"
                    );
                    continue;
                }
                self.stats.lock().unwrap().udp_payload_bytes_out += payload.len() as u64;
                let seg = build_udp_ip(key.src_ip, key.src_port, remote, &payload);
                self.write_raw(&seg);
            }
        }
    }

    fn cleanup(
        &mut self,
        flows: &mut HashMap<FlowKey, Flow>,
        udp_flows: &mut HashMap<UdpFlowKey, UdpFlow>,
    ) {
        age_flows(
            flows,
            udp_flows,
            std::time::Instant::now(),
            SYN_TIMEOUT,
            TCP_IDLE_TIMEOUT,
            UDP_IDLE_TIMEOUT,
        );
    }
}

/// Drops closed, dead and idle flows from both tables. Returns nothing; callers only care
/// about the table shrinking.
fn age_flows(
    flows: &mut HashMap<FlowKey, Flow>,
    udp_flows: &mut HashMap<UdpFlowKey, UdpFlow>,
    now: std::time::Instant,
    syn_timeout: Duration,
    tcp_idle_timeout: Duration,
    udp_idle_timeout: Duration,
) {
    flows.retain(|_, flow| {
        let expired = match flow.phase {
            FlowPhase::Closing => true,
            FlowPhase::SynReceived => {
                now.saturating_duration_since(flow.last_active) >= syn_timeout
            }
            FlowPhase::Established => {
                now.saturating_duration_since(flow.last_active) >= tcp_idle_timeout
            }
        } || flow.to_outbound.is_closed();
        if expired {
            flow.cancel.cancel();
        }
        !expired
    });
    udp_flows.retain(|_, flow| {
        let expired = flow.cancel.is_cancelled()
            || flow.to_outbound.is_closed()
            || now.saturating_duration_since(flow.last_active) >= udp_idle_timeout;
        if expired {
            flow.cancel.cancel();
        }
        !expired
    });
}

/// Parse one raw IP packet and produce response IP packets.
#[allow(clippy::too_many_arguments)]
fn handle_packet(
    raw: &[u8],
    flows: &mut HashMap<FlowKey, Flow>,
    udp_flows: &mut HashMap<UdpFlowKey, UdpFlow>,
    isn: &mut i32,
    window: u16,
    mtu: usize,
    outbound: &Arc<dyn Outbound>,
    stats: &std::sync::Mutex<TunStats>,
) -> Vec<Vec<u8>> {
    if raw.is_empty() {
        return Vec::new();
    }
    match raw[0] >> 4 {
        4 => handle_ipv4(raw, flows, udp_flows, isn, window, mtu, outbound, stats),
        6 => handle_ipv6(raw, flows, udp_flows, isn, window, mtu, outbound, stats),
        _ => Vec::new(),
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_ipv4(
    raw: &[u8],
    flows: &mut HashMap<FlowKey, Flow>,
    udp_flows: &mut HashMap<UdpFlowKey, UdpFlow>,
    isn: &mut i32,
    window: u16,
    mtu: usize,
    outbound: &Arc<dyn Outbound>,
    stats: &std::sync::Mutex<TunStats>,
) -> Vec<Vec<u8>> {
    let pkt = match Ipv4Packet::new_checked(raw) {
        Ok(p) => p,
        Err(_) => return Vec::new(),
    };
    let src = IpAddr::V4(Ipv4Addr::from(pkt.src_addr()));
    let dst = IpAddr::V4(Ipv4Addr::from(pkt.dst_addr()));
    let proto = pkt.next_header();
    stats.lock().unwrap().ipv4_packets += 1;
    dispatch_transport(
        pkt.payload(),
        proto,
        src,
        dst,
        flows,
        udp_flows,
        isn,
        window,
        mtu,
        outbound,
        stats,
    )
}

#[allow(clippy::too_many_arguments)]
fn handle_ipv6(
    raw: &[u8],
    flows: &mut HashMap<FlowKey, Flow>,
    udp_flows: &mut HashMap<UdpFlowKey, UdpFlow>,
    isn: &mut i32,
    window: u16,
    mtu: usize,
    outbound: &Arc<dyn Outbound>,
    stats: &std::sync::Mutex<TunStats>,
) -> Vec<Vec<u8>> {
    let pkt = match Ipv6Packet::new_checked(raw) {
        Ok(p) => p,
        Err(_) => return Vec::new(),
    };
    let src = IpAddr::V6(Ipv6Addr::from(pkt.src_addr()));
    let dst = IpAddr::V6(Ipv6Addr::from(pkt.dst_addr()));
    let proto = pkt.next_header();
    stats.lock().unwrap().ipv6_packets += 1;
    dispatch_transport(
        pkt.payload(),
        proto,
        src,
        dst,
        flows,
        udp_flows,
        isn,
        window,
        mtu,
        outbound,
        stats,
    )
}

#[allow(clippy::too_many_arguments)]
fn dispatch_transport(
    payload: &[u8],
    proto: IpProtocol,
    src: IpAddr,
    dst: IpAddr,
    flows: &mut HashMap<FlowKey, Flow>,
    udp_flows: &mut HashMap<UdpFlowKey, UdpFlow>,
    isn: &mut i32,
    window: u16,
    mtu: usize,
    outbound: &Arc<dyn Outbound>,
    stats: &std::sync::Mutex<TunStats>,
) -> Vec<Vec<u8>> {
    match proto {
        IpProtocol::Tcp => handle_tcp(payload, src, dst, flows, isn, window, mtu, outbound, stats),
        IpProtocol::Udp => handle_udp(payload, src, dst, udp_flows, outbound, stats),
        _ => {
            stats.lock().unwrap().udp_dropped += 1;
            Vec::new()
        }
    }
}

/// Handle one TCP segment (the transport payload already stripped of its IP header).
#[allow(clippy::too_many_arguments)]
fn handle_tcp(
    tcp_payload: &[u8],
    src: IpAddr,
    dst: IpAddr,
    flows: &mut HashMap<FlowKey, Flow>,
    isn: &mut i32,
    window: u16,
    mtu: usize,
    outbound: &Arc<dyn Outbound>,
    stats: &std::sync::Mutex<TunStats>,
) -> Vec<Vec<u8>> {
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
            window,
            mtu,
            outbound,
            stats,
        );
    }

    let Some(flow) = flows.get_mut(&key) else {
        return vec![build_tcp_ip(
            dst,
            src,
            dst_port,
            src_port,
            TcpControl::Rst,
            TcpSeqNumber(0),
            None,
            window,
            &[],
            None,
        )];
    };

    flow.last_active = std::time::Instant::now();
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
        let seq = tcp.seq_number().0;
        let expected = flow.ack.0;
        let diff = seq.wrapping_sub(expected);
        // Only in-order, not-yet-acknowledged payload is delivered. Retransmissions (diff < 0)
        // and future segments (diff > 0) are acknowledged with the current ack so the peer
        // retransmits instead of having duplicate/gap bytes written into the outbound stream.
        let mut accepted = false;
        if diff == 0 {
            match flow.to_outbound.try_send(data) {
                Ok(()) => accepted = true,
                // Backpressure: do NOT advance ack, otherwise the bytes are lost forever.
                Err(mpsc::error::TrySendError::Full(_)) => {}
                Err(mpsc::error::TrySendError::Closed(_)) => {}
            }
        }
        if accepted {
            flow.ack = TcpSeqNumber(expected.wrapping_add(data_len as i32));
        }
        responses.push(build_tcp_ip(
            dst,
            src,
            dst_port,
            src_port,
            TcpControl::None,
            flow.seq,
            Some(flow.ack),
            window,
            &[],
            None,
        ));
    }

    if fin {
        flow.phase = FlowPhase::Closing;
        flow.ack = TcpSeqNumber(flow.ack.0.wrapping_add(1));
        responses.push(build_tcp_ip(
            dst,
            src,
            dst_port,
            src_port,
            TcpControl::Fin,
            flow.seq,
            Some(flow.ack),
            window,
            &[],
            None,
        ));
    }
    responses
}

/// Create a flow and return a SYN-ACK for a fresh connection.
#[allow(clippy::too_many_arguments)]
fn on_syn(
    key: FlowKey,
    src: IpAddr,
    dst: IpAddr,
    src_port: u16,
    dst_port: u16,
    client_seq: TcpSeqNumber,
    isn: &mut i32,
    flows: &mut HashMap<FlowKey, Flow>,
    window: u16,
    mtu: usize,
    outbound: &Arc<dyn Outbound>,
    stats: &std::sync::Mutex<TunStats>,
) -> Vec<Vec<u8>> {
    stats.lock().unwrap().tcp_syn += 1;
    // A retransmitted SYN replaces its predecessor; cancel the old relay explicitly so it does
    // not linger as an orphan task.
    if let Some(old) = flows.remove(&key) {
        old.cancel.cancel();
    }
    if flows.len() >= MAX_TCP_FLOWS {
        stats.lock().unwrap().outbound_failures += 1;
        return Vec::new();
    }
    let our_seq = TcpSeqNumber(*isn);
    *isn = isn.wrapping_add(1);
    let our_ack = TcpSeqNumber(client_seq.0.wrapping_add(1));

    let (to_tx, to_rx) = mpsc::channel::<Vec<u8>>(64);
    let (from_tx, from_rx) = mpsc::channel::<Vec<u8>>(64);
    let cancel = CancellationToken::new();
    let target = OutboundTarget::socket(SocketAddr::new(dst, dst_port));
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
            last_active: std::time::Instant::now(),
        },
    );

    vec![build_tcp_ip(
        dst,
        src,
        dst_port,
        src_port,
        TcpControl::Syn,
        our_seq,
        Some(our_ack),
        window,
        &[],
        Some(tcp_mss(dst, mtu)),
    )]
}

fn flow_key_dst(key: &FlowKey) -> IpAddr {
    key.dst_ip
}

/// Parse one IPv4/UDP datagram and hand it to the per-local-socket outbound session. UDP has no
/// handshake, so no response packet is produced here; replies arrive asynchronously via
/// `pump_udp`.
fn handle_udp(
    payload: &[u8],
    src: IpAddr,
    dst: IpAddr,
    udp_flows: &mut HashMap<UdpFlowKey, UdpFlow>,
    outbound: &Arc<dyn Outbound>,
    stats: &std::sync::Mutex<TunStats>,
) -> Vec<Vec<u8>> {
    let udp = match UdpPacket::new_checked(payload) {
        Ok(u) => u,
        Err(_) => return Vec::new(),
    };
    let src_port = udp.src_port();
    let dst_port = udp.dst_port();
    if src_port == 0 || dst_port == 0 {
        return Vec::new();
    }
    let data = udp.payload();
    {
        let mut s = stats.lock().unwrap();
        s.udp_packets += 1;
        s.udp_payload_bytes_in += data.len() as u64;
    }

    let key = UdpFlowKey {
        src_ip: src,
        src_port,
    };
    let now = std::time::Instant::now();
    if !udp_flows.contains_key(&key) {
        if udp_flows.len() >= MAX_UDP_FLOWS {
            // Evict the least recently active association instead of letting the table grow
            // without bound.
            if let Some(oldest) = udp_flows
                .iter()
                .min_by_key(|(_, flow)| flow.last_active)
                .map(|(key, _)| key.clone())
            {
                if let Some(flow) = udp_flows.remove(&oldest) {
                    flow.cancel.cancel();
                }
            }
        }
        let (to_tx, to_rx) = mpsc::channel::<(SocketAddr, Vec<u8>)>(64);
        let (from_tx, from_rx) = mpsc::channel::<(SocketAddr, Vec<u8>)>(64);
        let cancel = CancellationToken::new();
        let child = cancel.child_token();
        let ob = Arc::clone(outbound);
        tokio::spawn(async move {
            udp_relay_task(ob, to_rx, from_tx, child).await;
        });
        udp_flows.insert(
            key.clone(),
            UdpFlow {
                to_outbound: to_tx,
                from_outbound: from_rx,
                cancel,
                last_active: now,
            },
        );
    }

    let target = SocketAddr::new(dst, dst_port);
    let sent = match udp_flows.get_mut(&key) {
        Some(flow) => {
            flow.last_active = now;
            match flow.to_outbound.try_send((target, data.to_vec())) {
                Ok(()) => true,
                Err(mpsc::error::TrySendError::Full(_)) => {
                    // Queue full: drop this datagram (UDP semantics) but keep the association.
                    true
                }
                Err(mpsc::error::TrySendError::Closed(_)) => false,
            }
        }
        None => false,
    };
    if !sent {
        // The relay task is gone (outbound refused/finished) — drop the association so the next
        // datagram recreates it instead of being silently blackholed forever.
        if let Some(flow) = udp_flows.remove(&key) {
            flow.cancel.cancel();
        }
    }
    Vec::new()
}

/// Relay task for one local UDP socket: forwards datagrams to the outbound session and returns
/// replies with their original remote address.
async fn udp_relay_task(
    outbound: Arc<dyn Outbound>,
    mut to_rx: mpsc::Receiver<(SocketAddr, Vec<u8>)>,
    from_tx: mpsc::Sender<(SocketAddr, Vec<u8>)>,
    cancel: CancellationToken,
) {
    let session: Box<dyn OutboundUdp> = match outbound.connect_udp_session().await {
        Ok(s) => s,
        Err(e) => {
            tracing::debug!(error = %e, "tun2socks outbound UDP session failed");
            return;
        }
    };
    let mut buf = vec![0u8; 65_535];
    loop {
        tokio::select! {
            _ = cancel.cancelled() => break,
            maybe = to_rx.recv() => {
                match maybe {
                    Some((dst, data)) => {
                        let target = SocksAddr::new_ip(dst.ip(), dst.port());
                        if session.send_to(&data, &target).await.is_err() {
                            break;
                        }
                    }
                    None => break,
                }
            }
            result = session.recv_from(&mut buf) => {
                match result {
                    Ok((n, from)) => {
                        let remote = match from {
                            SocksAddr::Ip(ip, port) => SocketAddr::new(ip, port),
                            SocksAddr::Domain(_, port) => {
                                // A domain source cannot be written into an IP header; the
                                // association is still usable for socket-style targets.
                                tracing::debug!(port, "tun2socks dropping UDP reply with domain source");
                                continue;
                            }
                        };
                        if from_tx.send((remote, buf[..n].to_vec())).await.is_err() {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
        }
    }
}

/// Build one complete UDP/IP datagram (IPv4 or IPv6) with valid checksums. `remote` is the
/// original peer and `local_ip`/`local_port` is the local socket the reply is addressed to.
fn build_udp_ip(local_ip: IpAddr, local_port: u16, remote: SocketAddr, payload: &[u8]) -> Vec<u8> {
    let caps = ChecksumCapabilities::default();
    let udp_repr = UdpRepr {
        src_port: remote.port(),
        dst_port: local_port,
    };
    let udp_len = udp_repr.header_len() + payload.len();
    match (remote.ip(), local_ip) {
        (IpAddr::V4(remote_v4), IpAddr::V4(local_v4)) => {
            let ip_repr = Ipv4Repr {
                src_addr: Ipv4Address::from(remote_v4),
                dst_addr: Ipv4Address::from(local_v4),
                next_header: IpProtocol::Udp,
                payload_len: udp_len,
                hop_limit: 64,
            };
            let mut buf = vec![0u8; ip_repr.buffer_len() + udp_len];
            {
                let mut ip_pkt = Ipv4Packet::new_unchecked(&mut buf[..ip_repr.buffer_len()]);
                ip_repr.emit(&mut ip_pkt, &caps);
            }
            {
                let mut udp_pkt = UdpPacket::new_unchecked(&mut buf[ip_repr.buffer_len()..]);
                udp_repr.emit(
                    &mut udp_pkt,
                    &IpAddress::Ipv4(Ipv4Address::from(remote_v4)),
                    &IpAddress::Ipv4(Ipv4Address::from(local_v4)),
                    payload.len(),
                    |p| p.copy_from_slice(payload),
                    &caps,
                );
            }
            buf
        }
        (IpAddr::V6(remote_v6), IpAddr::V6(local_v6)) => {
            let ip_repr = Ipv6Repr {
                src_addr: Ipv6Address::from(remote_v6),
                dst_addr: Ipv6Address::from(local_v6),
                next_header: IpProtocol::Udp,
                payload_len: udp_len,
                hop_limit: 64,
            };
            let mut buf = vec![0u8; ip_repr.buffer_len() + udp_len];
            {
                let mut ip_pkt = Ipv6Packet::new_unchecked(&mut buf[..ip_repr.buffer_len()]);
                ip_repr.emit(&mut ip_pkt);
            }
            {
                let mut udp_pkt = UdpPacket::new_unchecked(&mut buf[ip_repr.buffer_len()..]);
                udp_repr.emit(
                    &mut udp_pkt,
                    &IpAddress::Ipv6(Ipv6Address::from(remote_v6)),
                    &IpAddress::Ipv6(Ipv6Address::from(local_v6)),
                    payload.len(),
                    |p| p.copy_from_slice(payload),
                    &caps,
                );
            }
            buf
        }
        _ => Vec::new(),
    }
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
    // Allocate the read buffer once per connection instead of once per loop iteration.
    // The `read` future is cancelled by `select!` when the write side wins, but the
    // backing buffer is borrowed (not moved) and remains valid across iterations.
    let mut read_buf = vec![0u8; 8192];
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
                match stream.read(&mut read_buf).await {
                    Ok(n) => Ok(n),
                    Err(e) => Err(e),
                }
            } => {
                match result {
                    Ok(n) if n > 0 => {
                        // Copy only the bytes actually read into the channel payload.
                        if from_tx.send(read_buf[..n].to_vec()).await.is_err() { break; }
                    }
                    _ => break,
                }
            }
        }
    }
}

fn tcp_mss(remote: IpAddr, mtu: usize) -> u16 {
    // IPv4 header 20 + TCP header 20; IPv6 header 40 + TCP header 20.
    let overhead = if remote.is_ipv6() { 60 } else { 40 };
    mtu.saturating_sub(overhead).clamp(536, 65535) as u16
}

fn udp_max_payload(remote: IpAddr, mtu: usize) -> usize {
    // IPv4 20 + UDP 8; IPv6 40 + UDP 8.
    let overhead = if remote.is_ipv6() { 48 } else { 28 };
    mtu.saturating_sub(overhead).max(1)
}

/// Build one complete TCP/IP packet (IPv4 or IPv6) with valid checksums. `remote` is the peer and
/// `local` the local application address the reply is addressed to.
#[allow(clippy::too_many_arguments)]
fn build_tcp_ip(
    remote: IpAddr,
    local: IpAddr,
    remote_port: u16,
    local_port: u16,
    control: TcpControl,
    seq: TcpSeqNumber,
    ack: Option<TcpSeqNumber>,
    window: u16,
    payload: &[u8],
    mss: Option<u16>,
) -> Vec<u8> {
    let caps = ChecksumCapabilities::default();
    // MSS is a SYN-only option. smoltcp emits `max_seg_size` on *every* segment when it is set, which
    // inflates data frames to 1504 bytes; with DF set the kernel drops them on a 1500-byte LAN path
    // and the client never receives the payload.
    let max_seg_size = if matches!(&control, TcpControl::Syn) {
        mss
    } else {
        None
    };
    let tcp_repr = TcpRepr {
        src_port: remote_port,
        dst_port: local_port,
        control,
        seq_number: seq,
        ack_number: ack,
        window_len: window,
        window_scale: None,
        max_seg_size,
        sack_permitted: false,
        sack_ranges: [None, None, None],
        payload,
    };
    let tcp_len = tcp_repr.buffer_len();
    match (remote, local) {
        (IpAddr::V4(remote_v4), IpAddr::V4(local_v4)) => {
            let ip_repr = Ipv4Repr {
                src_addr: Ipv4Address::from(remote_v4),
                dst_addr: Ipv4Address::from(local_v4),
                next_header: IpProtocol::Tcp,
                payload_len: tcp_len,
                hop_limit: 64,
            };
            let mut buf = vec![0u8; ip_repr.buffer_len() + tcp_len];
            {
                let mut ip_pkt = Ipv4Packet::new_unchecked(&mut buf[..ip_repr.buffer_len()]);
                ip_repr.emit(&mut ip_pkt, &caps);
            }
            {
                let mut tcp_pkt = TcpPacket::new_unchecked(&mut buf[ip_repr.buffer_len()..]);
                tcp_repr.emit(
                    &mut tcp_pkt,
                    &IpAddress::Ipv4(Ipv4Address::from(remote_v4)),
                    &IpAddress::Ipv4(Ipv4Address::from(local_v4)),
                    &caps,
                );
            }
            buf
        }
        (IpAddr::V6(remote_v6), IpAddr::V6(local_v6)) => {
            let ip_repr = Ipv6Repr {
                src_addr: Ipv6Address::from(remote_v6),
                dst_addr: Ipv6Address::from(local_v6),
                next_header: IpProtocol::Tcp,
                payload_len: tcp_len,
                hop_limit: 64,
            };
            let mut buf = vec![0u8; ip_repr.buffer_len() + tcp_len];
            {
                let mut ip_pkt = Ipv6Packet::new_unchecked(&mut buf[..ip_repr.buffer_len()]);
                ip_repr.emit(&mut ip_pkt);
            }
            {
                let mut tcp_pkt = TcpPacket::new_unchecked(&mut buf[ip_repr.buffer_len()..]);
                tcp_repr.emit(
                    &mut tcp_pkt,
                    &IpAddress::Ipv6(Ipv6Address::from(remote_v6)),
                    &IpAddress::Ipv6(Ipv6Address::from(local_v6)),
                    &caps,
                );
            }
            buf
        }
        _ => Vec::new(),
    }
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
        let pkt = build_tcp_ip(
            IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            443,
            50000,
            TcpControl::Syn,
            TcpSeqNumber(0x1000),
            Some(TcpSeqNumber(42)),
            65535,
            &[],
            None,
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
        let pkt = build_tcp_ip(
            IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            80,
            12345,
            TcpControl::Psh,
            TcpSeqNumber(100),
            Some(TcpSeqNumber(7)),
            65535,
            payload,
            None,
        );
        let ip = Ipv4Packet::new_checked(&pkt).unwrap();
        let tcp = TcpPacket::new_checked(ip.payload()).unwrap();
        assert_eq!(tcp.payload(), payload);
        assert_eq!(tcp.seq_number(), TcpSeqNumber(100));
    }

    #[test]
    fn ipv6_tcp_packet_is_valid() {
        let remote = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x34);
        let local = Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 2);
        let pkt = build_tcp_ip(
            IpAddr::V6(remote),
            IpAddr::V6(local),
            443,
            50000,
            TcpControl::Syn,
            TcpSeqNumber(0x1000),
            Some(TcpSeqNumber(42)),
            65535,
            b"",
            None,
        );
        let ip = Ipv6Packet::new_checked(&pkt).expect("valid ipv6");
        assert_eq!(ip.next_header(), IpProtocol::Tcp);
        assert_eq!(Ipv6Addr::from(ip.src_addr()), remote);
        assert_eq!(Ipv6Addr::from(ip.dst_addr()), local);
        let tcp = TcpPacket::new_checked(ip.payload()).expect("valid tcp");
        assert!(tcp.verify_checksum(
            &IpAddress::Ipv6(ip.src_addr()),
            &IpAddress::Ipv6(ip.dst_addr())
        ));
        assert!(tcp.syn() && tcp.ack());
    }

    #[test]
    fn ipv4_udp_packet_is_valid() {
        let local = Ipv4Addr::new(10, 0, 0, 2);
        let remote = SocketAddr::from(([8, 8, 8, 8], 53));
        let pkt = build_udp_ip(IpAddr::V4(local), 53000, remote, b"dns");
        let ip = Ipv4Packet::new_checked(&pkt).expect("valid ipv4");
        assert_eq!(ip.next_header(), IpProtocol::Udp);
        assert_eq!(Ipv4Addr::from(ip.src_addr()), Ipv4Addr::new(8, 8, 8, 8));
        assert_eq!(Ipv4Addr::from(ip.dst_addr()), local);
        let udp = UdpPacket::new_checked(ip.payload()).expect("valid udp");
        assert!(udp.verify_checksum(
            &IpAddress::Ipv4(ip.src_addr()),
            &IpAddress::Ipv4(ip.dst_addr())
        ));
        assert_eq!((udp.src_port(), udp.dst_port()), (53, 53000));
        assert_eq!(udp.payload(), b"dns");
    }

    #[test]
    fn bridge_config_defaults() {
        let cfg = TunBridgeConfig::default();
        assert_eq!(cfg.gateway, Ipv4Addr::new(10, 0, 0, 1));
        assert_eq!(cfg.window, 65535);
    }

    #[test]
    fn age_flows_drops_half_open_idle_and_dead_entries() {
        use std::time::{Duration, Instant};
        let now = Instant::now();
        let key = |port: u16| FlowKey {
            src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            src_port: port,
            dst_ip: IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
            dst_port: 443,
        };
        // Keep every channel endpoint alive for the duration of the test; flows whose
        // `to_outbound` sender is closed are considered dead by the sweeper.
        let mut keep_alive: Vec<Box<dyn std::any::Any>> = Vec::new();
        let mut make_flow = |phase: FlowPhase, last_active: Instant, dead: bool| {
            let cancel = CancellationToken::new();
            let (to_tx, to_rx) = mpsc::channel::<Vec<u8>>(1);
            if dead {
                drop(to_rx);
            } else {
                keep_alive.push(Box::new(to_rx));
            }
            let (from_tx, from_rx) = mpsc::channel::<Vec<u8>>(1);
            keep_alive.push(Box::new(from_tx));
            (
                Flow {
                    phase,
                    seq: TcpSeqNumber(0),
                    ack: TcpSeqNumber(0),
                    to_outbound: to_tx,
                    from_outbound: from_rx,
                    cancel: cancel.clone(),
                    last_active,
                },
                cancel,
            )
        };
        let mut flows = HashMap::new();
        let (stale_syn, stale_syn_cancel) =
            make_flow(FlowPhase::SynReceived, now - Duration::from_secs(11), false);
        let (fresh_syn, _) = make_flow(FlowPhase::SynReceived, now - Duration::from_secs(5), false);
        let (idle_est, idle_est_cancel) = make_flow(
            FlowPhase::Established,
            now - Duration::from_secs(400),
            false,
        );
        let (active_est, _) = make_flow(
            FlowPhase::Established,
            now - Duration::from_secs(100),
            false,
        );
        let (closing, _) = make_flow(FlowPhase::Closing, now, false);
        let (dead_est, _) = make_flow(FlowPhase::Established, now, true);
        flows.insert(key(1), stale_syn);
        flows.insert(key(2), fresh_syn);
        flows.insert(key(3), idle_est);
        flows.insert(key(4), active_est);
        flows.insert(key(5), closing);
        flows.insert(key(6), dead_est);

        let mut udp_flows = HashMap::new();
        let mut make_udp = |last_active: Instant| {
            let cancel = CancellationToken::new();
            let (to_tx, to_rx) = mpsc::channel::<(SocketAddr, Vec<u8>)>(1);
            let (from_tx, from_rx) = mpsc::channel::<(SocketAddr, Vec<u8>)>(1);
            keep_alive.push(Box::new(to_rx));
            keep_alive.push(Box::new(from_tx));
            (
                UdpFlow {
                    to_outbound: to_tx,
                    from_outbound: from_rx,
                    cancel: cancel.clone(),
                    last_active,
                },
                cancel,
            )
        };
        let (idle_udp, idle_udp_cancel) = make_udp(now - Duration::from_secs(61));
        let (active_udp, _) = make_udp(now - Duration::from_secs(10));
        udp_flows.insert(
            UdpFlowKey {
                src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
                src_port: 1000,
            },
            idle_udp,
        );
        udp_flows.insert(
            UdpFlowKey {
                src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
                src_port: 1001,
            },
            active_udp,
        );

        age_flows(
            &mut flows,
            &mut udp_flows,
            now,
            Duration::from_secs(10),
            Duration::from_secs(300),
            Duration::from_secs(60),
        );
        let remaining: Vec<u16> = {
            let mut ports: Vec<u16> = flows.keys().map(|k| k.src_port).collect();
            ports.sort_unstable();
            ports
        };
        assert_eq!(
            remaining,
            vec![2, 4],
            "only the fresh SYN and active flow remain"
        );
        assert!(stale_syn_cancel.is_cancelled());
        assert!(idle_est_cancel.is_cancelled());
        assert_eq!(udp_flows.len(), 1);
        assert!(idle_udp_cancel.is_cancelled());
        assert!(udp_flows.contains_key(&UdpFlowKey {
            src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            src_port: 1001,
        }));
        drop(keep_alive);
    }
}
