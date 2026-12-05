//! Hysteria2: QUIC-based TCP/UDP proxy with HTTP/3 authentication.
//!
//! Wire protocol (Hysteria 2.x, `PROTOCOL.md`):
//! - QUIC + TLS, ALPN `hysteria` (configurable). Unreliable datagram extension required for UDP.
//! - Authentication: HTTP/3 `POST https://hysteria/auth` with `Hysteria-Auth`,
//!   `Hysteria-CC-RX` and `Hysteria-Padding` headers. Success is HTTP status **233** with
//!   a `Hysteria-UDP: true|false` response header.
//! - TCP: each connection opens a fresh bidirectional QUIC stream carrying a TCPRequest
//!   `[varint 0x401][varint addrLen][addr "host:port"][varint padLen][padding]`; the server
//!   replies with TCPResponse `[u8 status][varint msgLen][msg][varint padLen][padding]`
//!   (status 0 = ok) before bidirectional forwarding begins.
//! - UDP: unreliable QUIC datagrams carrying UDPMessage
//!   `[u32 sessionID][u16 packetID][u8 fragID][u8 fragCount][varint addrLen][addr][payload]`.

use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use anovex_common::addr::SocksAddr;
use anovex_dns::tls_client::{self, TlsClientOptions};
use anovex_route::outbound::{
    Outbound, OutboundError, OutboundKind, OutboundStream, OutboundTarget, OutboundUdp,
};
use async_trait::async_trait;
use blake2::{Blake2b256, Digest};
use bytes::{Buf, BufMut, Bytes};
use futures::future;
use h3::client::SendRequest;
use h3_quinn::OpenStreams;
use parking_lot::Mutex as SyncMutex;
use quinn::udp::{RecvMeta, Transmit};
use quinn::{
    AsyncUdpSocket, ClientConfig, Connection, Endpoint, EndpointConfig, RecvStream, Runtime,
    SendStream, TokioRuntime, UdpPoller,
};
use rand::RngCore;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};
use tokio::sync::{mpsc, Mutex};

pub(crate) const HYSTERIA_ALPN: &str = "hysteria";
pub(crate) const FRAME_TYPE_TCP_REQUEST: u64 = 0x401;
pub(crate) const AUTH_STATUS: u16 = 233;
pub(crate) const MAX_ADDR_LEN: u64 = 2048;
const MAX_MESSAGE_LEN: u64 = 2048;
pub(crate) const MAX_PADDING_LEN: u64 = 4096;
pub(crate) const BYTES_PER_MBPS: u64 = 125_000;

// ---------------------------------------------------------------------------
// QUIC varint (RFC 9000 §16) helpers
// ---------------------------------------------------------------------------

pub(crate) fn put_varint(buf: &mut Vec<u8>, v: u64) {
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

pub(crate) async fn read_varint<R: AsyncRead + Unpin>(r: &mut R) -> io::Result<u64> {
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

pub(crate) fn take_varint(buf: &mut &[u8]) -> io::Result<u64> {
    let b = *buf
        .first()
        .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "varint prefix"))?;
    *buf = &buf[1..];
    match b >> 6 {
        0 => Ok((b & 0x3f) as u64),
        1 => {
            let rest = take_bytes(buf, 1)?;
            Ok((((b & 0x3f) as u64) << 8) | rest[0] as u64)
        }
        2 => {
            let rest = take_bytes(buf, 3)?;
            Ok((((b & 0x3f) as u64) << 24)
                | ((rest[0] as u64) << 16)
                | ((rest[1] as u64) << 8)
                | rest[2] as u64)
        }
        _ => {
            let rest = take_bytes(buf, 7)?;
            let mut v = (b & 0x3f) as u64;
            for &x in rest {
                v = (v << 8) | x as u64;
            }
            Ok(v)
        }
    }
}

pub(crate) fn take_bytes<'a>(buf: &mut &'a [u8], n: usize) -> io::Result<&'a [u8]> {
    if buf.len() < n {
        return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "short varint"));
    }
    let (head, tail) = buf.split_at(n);
    *buf = tail;
    Ok(head)
}

pub(crate) fn random_padding(len: usize) -> String {
    const ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    let mut bytes = vec![0u8; len];
    rand::thread_rng().fill_bytes(&mut bytes);
    bytes
        .iter()
        .map(|b| ALPHABET[(*b as usize) % ALPHABET.len()] as char)
        .collect()
}

// ---------------------------------------------------------------------------
// A QUIC bidirectional stream exposed as a single AsyncRead+AsyncWrite object
// ---------------------------------------------------------------------------

pub(crate) struct HysteriaStream {
    pub(crate) recv: RecvStream,
    pub(crate) send: SendStream,
}

impl AsyncRead for HysteriaStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        AsyncRead::poll_read(Pin::new(&mut self.recv), cx, buf)
    }
}

impl AsyncWrite for HysteriaStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        AsyncWrite::poll_write(Pin::new(&mut self.send), cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        AsyncWrite::poll_flush(Pin::new(&mut self.send), cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        AsyncWrite::poll_shutdown(Pin::new(&mut self.send), cx)
    }
}

// ---------------------------------------------------------------------------
// A live, authenticated Hysteria2 QUIC connection
// ---------------------------------------------------------------------------

struct HysteriaSession {
    conn: Connection,
    /// Kept alive so h3 does not close the shared QUIC connection when the auth
    /// request's sender would otherwise be dropped.
    _sender: SendRequest<OpenStreams, Bytes>,
    udp: bool,
    /// One datagram reader per QUIC connection, demultiplexed by Hysteria2 session id.
    udp_demux: Arc<HysteriaUdpDemux>,
}

type UdpDatagram = (SocksAddr, Vec<u8>);

struct UdpFragment {
    parts: Vec<Option<Vec<u8>>>,
    seen: usize,
    updated: std::time::Instant,
}

/// Single reader for the QUIC connection's unreliable datagrams. Every UDP association shares
/// the connection; letting each session call `read_datagram()` made them steal and discard each
/// other's packets.
struct HysteriaUdpDemux {
    conn: Connection,
    routes: SyncMutex<HashMap<u32, mpsc::Sender<UdpDatagram>>>,
    fragments: SyncMutex<HashMap<(u32, u16), UdpFragment>>,
}

impl HysteriaUdpDemux {
    fn start(conn: Connection) -> Arc<Self> {
        let demux = Arc::new(Self {
            conn: conn.clone(),
            routes: SyncMutex::new(HashMap::new()),
            fragments: SyncMutex::new(HashMap::new()),
        });
        let task = Arc::clone(&demux);
        tokio::spawn(async move { task.run().await });
        demux
    }

    async fn run(&self) {
        loop {
            let datagram = tokio::select! {
                d = self.conn.read_datagram() => d,
                _ = self.conn.closed() => break,
            };
            let Ok(datagram) = datagram else { break };
            self.dispatch(&datagram);
            // Opportunistically expire incomplete fragment sets.
            let now = std::time::Instant::now();
            self.fragments
                .lock()
                .retain(|_, f| now.duration_since(f.updated) < Duration::from_secs(30));
        }
    }

    fn dispatch(&self, datagram: &[u8]) {
        let mut cursor = datagram;
        if cursor.len() < 8 {
            return;
        }
        let session_id = cursor.get_u32();
        let packet_id = cursor.get_u16();
        let frag_id = cursor.get_u8();
        let frag_count = cursor.get_u8();
        let Ok(addr_len) = take_varint(&mut cursor) else {
            return;
        };
        if addr_len > MAX_ADDR_LEN {
            return;
        }
        let Ok(addr_bytes) = take_bytes(&mut cursor, addr_len as usize) else {
            return;
        };
        let Ok(addr) = std::str::from_utf8(addr_bytes) else {
            return;
        };
        let Ok(source) = parse_udp_addr(addr) else {
            return;
        };
        let payload = cursor.to_vec();

        let complete = if frag_count <= 1 {
            Some(payload)
        } else {
            if frag_id >= frag_count {
                return;
            }
            let mut fragments = self.fragments.lock();
            if fragments.len() > 1024 {
                fragments.clear();
            }
            let entry = fragments
                .entry((session_id, packet_id))
                .or_insert_with(|| UdpFragment {
                    parts: vec![None; frag_count as usize],
                    seen: 0,
                    updated: std::time::Instant::now(),
                });
            if entry.parts.len() != frag_count as usize {
                entry.parts = vec![None; frag_count as usize];
                entry.seen = 0;
            }
            if entry.parts[frag_id as usize].is_none() {
                entry.parts[frag_id as usize] = Some(payload);
                entry.seen += 1;
            }
            entry.updated = std::time::Instant::now();
            if entry.seen == entry.parts.len() {
                let entry = fragments.remove(&(session_id, packet_id)).unwrap();
                let mut joined = Vec::new();
                for part in entry.parts.into_iter().flatten() {
                    joined.extend_from_slice(&part);
                }
                Some(joined)
            } else {
                None
            }
        };
        if let Some(payload) = complete {
            if let Some(tx) = self.routes.lock().get(&session_id) {
                let _ = tx.try_send((source, payload));
            }
        }
    }

    fn register(&self, id: u32, tx: mpsc::Sender<UdpDatagram>) -> bool {
        let mut routes = self.routes.lock();
        if routes.contains_key(&id) {
            return false;
        }
        routes.insert(id, tx);
        true
    }

    fn unregister(&self, id: u32) {
        self.routes.lock().remove(&id);
    }
}

// ---------------------------------------------------------------------------
// Salamander packet obfuscation (Hysteria2 `obfs.type = "salamander"`)
// ---------------------------------------------------------------------------

const SALAMANDER_SALT_LEN: usize = 8;
const SALAMANDER_KEY_LEN: usize = 32;
const SALAMANDER_MIN_PSK: usize = 4;

/// BLAKE2b-256(PSK || salt), matching hysteria's `salamanderObfuscator.keyLocked`.
fn salamander_key(psk: &[u8], salt: &[u8]) -> [u8; SALAMANDER_KEY_LEN] {
    let mut hasher = Blake2b256::new();
    hasher.update(psk);
    hasher.update(salt);
    hasher.finalize().into()
}

/// Wire format `[8-byte random salt][payload XOR BLAKE2b-256(PSK || salt)]`.
fn salamander_obfuscate(psk: &[u8], payload: &[u8]) -> Vec<u8> {
    let mut salt = [0u8; SALAMANDER_SALT_LEN];
    rand::thread_rng().fill_bytes(&mut salt);
    salamander_obfuscate_with_salt(psk, &salt, payload)
}

fn salamander_obfuscate_with_salt(psk: &[u8], salt: &[u8], payload: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; payload.len() + SALAMANDER_SALT_LEN];
    out[..SALAMANDER_SALT_LEN].copy_from_slice(salt);
    let key = salamander_key(psk, salt);
    for (i, byte) in payload.iter().enumerate() {
        out[SALAMANDER_SALT_LEN + i] = byte ^ key[i % SALAMANDER_KEY_LEN];
    }
    out
}

/// Reverses [`salamander_obfuscate`] in place. Returns `false` for a packet too short to carry
/// the salt plus at least one payload byte (such a datagram is discarded by the caller).
fn salamander_deobfuscate(psk: &[u8], packet: &mut [u8]) -> bool {
    if packet.len() <= SALAMANDER_SALT_LEN {
        return false;
    }
    let key = salamander_key(psk, &packet[..SALAMANDER_SALT_LEN]);
    for i in SALAMANDER_SALT_LEN..packet.len() {
        packet[i] ^= key[(i - SALAMANDER_SALT_LEN) % SALAMANDER_KEY_LEN];
    }
    true
}

/// A quinn UDP socket that applies Salamander obfuscation to every datagram in both directions.
/// GSO/GRO are disabled because each wire datagram carries its own salt.
#[derive(Debug)]
struct SalamanderSocket {
    inner: Arc<dyn AsyncUdpSocket>,
    psk: Arc<Vec<u8>>,
}

impl AsyncUdpSocket for SalamanderSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        self.inner.clone().create_io_poller()
    }

    fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        // `max_transmit_segments` is 1, so quinn never batches datagrams here.
        let obfuscated = salamander_obfuscate(&self.psk, transmit.contents);
        self.inner.try_send(&Transmit {
            destination: transmit.destination,
            ecn: transmit.ecn,
            contents: &obfuscated,
            segment_size: None,
            src_ip: transmit.src_ip,
        })
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [std::io::IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let count = match self.inner.poll_recv(cx, bufs, meta) {
            Poll::Ready(Ok(count)) => count,
            Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
            Poll::Pending => return Poll::Pending,
        };
        for i in 0..count.min(meta.len()).min(bufs.len()) {
            let len = meta[i].len;
            let buf = &mut bufs[i];
            if len <= SALAMANDER_SALT_LEN {
                // Malformed/keepalive datagram: discard it instead of handing QUIC garbage.
                meta[i].len = 0;
                continue;
            }
            if !salamander_deobfuscate(&self.psk, &mut buf[..len]) {
                meta[i].len = 0;
                continue;
            }
            // Drop the salt prefix by shifting the payload to the start of the buffer.
            buf.copy_within(SALAMANDER_SALT_LEN..len, 0);
            meta[i].len = len - SALAMANDER_SALT_LEN;
        }
        Poll::Ready(Ok(count))
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }

    fn max_transmit_segments(&self) -> usize {
        1
    }

    fn max_receive_segments(&self) -> usize {
        1
    }

    fn may_fragment(&self) -> bool {
        self.inner.may_fragment()
    }
}

// ---------------------------------------------------------------------------
// Outbound
// ---------------------------------------------------------------------------

pub struct Hysteria2Outbound {
    tag: String,
    server: SocksAddr,
    server_name: String,
    password: String,
    down_bytes_per_sec: u64,
    /// Salamander obfuscation PSK (`Hysteria2 obfs = "..."`). Packets on the wire are prefixed
    /// with an 8-byte random salt and XORed with BLAKE2b-256(PSK || salt).
    obfs: Option<Vec<u8>>,
    port_ranges: Vec<(u16, u16)>,
    hop_interval: Duration,
    last_hop: Mutex<std::time::Instant>,
    timeout: Duration,
    client_config: ClientConfig,
    endpoint: Mutex<Option<Endpoint>>,
    session: Mutex<Option<Arc<HysteriaSession>>>,
    /// Proxy-server nameserver (`dns.proxy_server_nameserver`); resolves node domains only.
    resolver: Option<Arc<dyn anovex_common::dial::DomainResolver>>,
}

impl std::fmt::Debug for Hysteria2Outbound {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Hysteria2Outbound")
            .field("tag", &self.tag)
            .field("server", &self.server)
            .field("server_name", &self.server_name)
            .finish()
    }
}

impl Hysteria2Outbound {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        tag: impl Into<String>,
        server: SocksAddr,
        server_name: impl Into<String>,
        password: String,
        alpn: Vec<String>,
        insecure: bool,
        down_mbps: u32,
        timeout: Duration,
    ) -> Result<Self, String> {
        let alpn = if alpn.is_empty() {
            vec![HYSTERIA_ALPN.to_string()]
        } else {
            alpn
        };
        let rustls_config = tls_client::client_config(&TlsClientOptions {
            alpn,
            insecure,
            min_version: Some("1.3".into()),
            max_version: Some("1.3".into()),
            ..Default::default()
        })
        .map_err(|e| format!("hysteria2 TLS setup: {e}"))?;
        let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(Arc::clone(&rustls_config))
            .map_err(|e| format!("hysteria2 QUIC crypto setup: {e}"))?;
        let mut client_config = ClientConfig::new(Arc::new(crypto));
        // Enable the unreliable datagram extension needed for UDP relay.
        let mut transport = quinn::TransportConfig::default();
        transport.datagram_receive_buffer_size(Some(65536));
        client_config.transport_config(Arc::new(transport));
        Ok(Self {
            tag: tag.into(),
            server,
            server_name: server_name.into(),
            password,
            down_bytes_per_sec: u64::from(down_mbps) * BYTES_PER_MBPS,
            obfs: None,
            port_ranges: Vec::new(),
            hop_interval: Duration::from_secs(30),
            last_hop: Mutex::new(std::time::Instant::now()),
            timeout,
            client_config,
            endpoint: Mutex::new(None),
            session: Mutex::new(None),
            resolver: None,
        })
    }

    /// Scopes node-domain resolution to the proxy-server nameserver (`dns.proxy_server_nameserver`).
    pub fn with_resolver(
        mut self,
        resolver: Option<Arc<dyn anovex_common::dial::DomainResolver>>,
    ) -> Self {
        self.resolver = resolver;
        self
    }

    /// Enables Salamander packet obfuscation. An empty `None`/empty PSK disables it; a PSK
    /// shorter than 4 bytes is rejected (same lower bound as the reference implementation).
    pub fn with_obfs(mut self, psk: Option<String>) -> Result<Self, String> {
        match psk {
            None => self.obfs = None,
            Some(psk) if psk.is_empty() => {
                return Err("hysteria2 obfs password must not be empty".to_string())
            }
            Some(psk) if psk.len() < SALAMANDER_MIN_PSK => {
                return Err(format!(
                    "hysteria2 obfs password must be at least {SALAMANDER_MIN_PSK} bytes"
                ))
            }
            Some(psk) => self.obfs = Some(psk.into_bytes()),
        }
        Ok(self)
    }

    /// Configures Hysteria2 UDP port hopping over the given inclusive port ranges.
    pub fn with_port_hopping(mut self, ranges: Vec<(u16, u16)>, hop_interval: Duration) -> Self {
        self.port_ranges = ranges;
        if !hop_interval.is_zero() {
            self.hop_interval = hop_interval;
        }
        self
    }

    fn pick_port(&self) -> u16 {
        if self.port_ranges.is_empty() {
            return self.server.port();
        }
        use rand::Rng;
        let mut rng = rand::thread_rng();
        let (start, end) = self.port_ranges[rng.gen_range(0..self.port_ranges.len())];
        rng.gen_range(start..=end)
    }

    async fn endpoint(&self) -> Result<Endpoint, OutboundError> {
        let mut guard = self.endpoint.lock().await;
        if let Some(endpoint) = guard.as_ref() {
            return Ok(endpoint.clone());
        }
        let bind: SocketAddr = "0.0.0.0:0"
            .parse()
            .expect("literal wildcard address is valid");
        let std_socket = std::net::UdpSocket::bind(bind).map_err(|e| {
            OutboundError::Io(io::Error::other(format!("hysteria2 bind {bind}: {e}")))
        })?;
        std_socket.set_nonblocking(true).map_err(|e| {
            OutboundError::Io(io::Error::other(format!("hysteria2 nonblocking: {e}")))
        })?;
        let runtime = Arc::new(TokioRuntime);
        let socket: Arc<dyn AsyncUdpSocket> = match &self.obfs {
            Some(psk) => {
                let inner = runtime.wrap_udp_socket(std_socket).map_err(|e| {
                    OutboundError::Io(io::Error::other(format!("hysteria2 socket: {e}")))
                })?;
                Arc::new(SalamanderSocket {
                    inner,
                    psk: Arc::new(psk.clone()),
                })
            }
            None => runtime.wrap_udp_socket(std_socket).map_err(|e| {
                OutboundError::Io(io::Error::other(format!("hysteria2 socket: {e}")))
            })?,
        };
        let mut endpoint =
            Endpoint::new_with_abstract_socket(EndpointConfig::default(), None, socket, runtime)
                .map_err(|e| {
                    OutboundError::Io(io::Error::other(format!("hysteria2 endpoint: {e}")))
                })?;
        endpoint.set_default_client_config(self.client_config.clone());
        *guard = Some(endpoint.clone());
        Ok(endpoint)
    }

    async fn resolve_server(&self) -> Result<SocketAddr, OutboundError> {
        let port = self.pick_port();
        if let Some(mut addr) = self.server.as_socket_addr() {
            addr.set_port(port);
            return Ok(addr);
        }
        let host = self.server.host_string();
        if let Some(resolver) = &self.resolver {
            let addrs = resolver.resolve(&host, port).await.map_err(|e| {
                OutboundError::Resolve(format!("resolve hysteria2 server `{host}`: {e}"))
            })?;
            return addrs.into_iter().next().ok_or_else(|| {
                OutboundError::Resolve(format!("hysteria2 server `{host}` has no address"))
            });
        }
        // No profile nameserver: fail closed instead of leaking the node domain to the
        // system resolver (cross-profile leakage / possible proxy loop).
        Err(OutboundError::Resolve(format!(
            "refusing to resolve hysteria2 server `{host}` through the system resolver: \
             this profile has no proxy-server nameserver"
        )))
    }

    /// Establishes a fresh QUIC connection and completes the HTTP/3 authentication exchange.
    async fn establish(&self) -> Result<HysteriaSession, OutboundError> {
        let endpoint = self.endpoint().await?;
        let addr = self.resolve_server().await?;
        let connecting = endpoint
            .connect(addr, &self.server_name)
            .map_err(|e| OutboundError::Io(io::Error::other(format!("hysteria2 connect: {e}"))))?;
        let conn = connecting.await.map_err(|e| {
            OutboundError::Io(io::Error::other(format!("hysteria2 handshake: {e}")))
        })?;
        let raw = conn.clone();
        let h3_conn = h3_quinn::Connection::new(conn);
        let (mut driver, mut sender) = h3::client::new(h3_conn)
            .await
            .map_err(|e| OutboundError::Io(io::Error::other(format!("hysteria2 h3 setup: {e}"))))?;
        tokio::spawn(async move {
            let _ = future::poll_fn(|cx| driver.poll_close(cx)).await;
        });

        let auth_result = async {
            let request = http::Request::builder()
                .method(http::Method::POST)
                .uri("https://hysteria/auth")
                .header("hysteria-auth", &self.password)
                .header("hysteria-cc-rx", self.down_bytes_per_sec.to_string())
                .header("hysteria-padding", random_padding(32))
                .body(())
                .map_err(|e| io::Error::other(format!("build hysteria2 auth request: {e}")))?;
            let mut stream = sender
                .send_request(request)
                .await
                .map_err(|e| io::Error::other(format!("hysteria2 auth send_request: {e}")))?;
            stream
                .finish()
                .await
                .map_err(|e| io::Error::other(format!("hysteria2 auth finish: {e}")))?;
            let response = stream
                .recv_response()
                .await
                .map_err(|e| io::Error::other(format!("hysteria2 auth recv_response: {e}")))?;
            if response.status().as_u16() != AUTH_STATUS {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!("hysteria2 auth failed with status {}", response.status()),
                ));
            }
            let udp = response
                .headers()
                .get("hysteria-udp")
                .and_then(|v| v.to_str().ok())
                .is_some_and(|v| v.eq_ignore_ascii_case("true"));
            while let Some(mut chunk) = stream
                .recv_data()
                .await
                .map_err(|e| io::Error::other(format!("hysteria2 auth recv_data: {e}")))?
            {
                chunk.advance(chunk.remaining());
            }
            Ok(udp)
        };
        let udp = match tokio::time::timeout(self.timeout, auth_result).await {
            Ok(Ok(udp)) => udp,
            Ok(Err(e)) => return Err(OutboundError::Io(e)),
            Err(_) => {
                return Err(OutboundError::Io(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "hysteria2 auth timeout",
                )))
            }
        };
        Ok(HysteriaSession {
            udp_demux: HysteriaUdpDemux::start(raw.clone()),
            conn: raw,
            _sender: sender,
            udp,
        })
    }

    async fn session(&self) -> Result<Arc<HysteriaSession>, OutboundError> {
        let mut guard = self.session.lock().await;
        let hop_due = !self.port_ranges.is_empty()
            && self.last_hop.lock().await.elapsed() >= self.hop_interval;
        if !hop_due {
            if let Some(session) = guard.as_ref() {
                if session.conn.close_reason().is_none() {
                    return Ok(Arc::clone(session));
                }
            }
        }
        let session = Arc::new(self.establish().await?);
        if !self.port_ranges.is_empty() {
            *self.last_hop.lock().await = std::time::Instant::now();
        }
        *guard = Some(Arc::clone(&session));
        Ok(session)
    }

    fn invalidate(&self) {
        if let Ok(mut guard) = self.session.try_lock() {
            guard.take();
        }
    }

    async fn open_tunnel(
        &self,
        session: &HysteriaSession,
        target: &OutboundTarget,
    ) -> Result<HysteriaStream, OutboundError> {
        let addr = target_string(target)?;
        let (mut send, mut recv) =
            session.conn.open_bi().await.map_err(|e| {
                OutboundError::Io(io::Error::other(format!("hysteria2 open_bi: {e}")))
            })?;
        let mut request = Vec::with_capacity(addr.len() + 16);
        put_varint(&mut request, FRAME_TYPE_TCP_REQUEST);
        put_varint(&mut request, addr.len() as u64);
        request.extend_from_slice(addr.as_bytes());
        put_varint(&mut request, 0);
        send.write_all(&request).await.map_err(|e| {
            OutboundError::Io(io::Error::other(format!("hysteria2 TCPRequest: {e}")))
        })?;

        let mut status = [0u8; 1];
        recv.read_exact(&mut status).await.map_err(|e| {
            OutboundError::Io(io::Error::other(format!("hysteria2 TCPResponse: {e}")))
        })?;
        if status[0] != 0 {
            let msg_len = read_varint(&mut recv).await.map_err(|e| {
                OutboundError::Io(io::Error::other(format!("hysteria2 response msg len: {e}")))
            })?;
            let mut msg = vec![0u8; msg_len.min(MAX_MESSAGE_LEN) as usize];
            let _ = recv.read_exact(&mut msg).await;
            return Err(OutboundError::Io(io::Error::other(format!(
                "hysteria2 TCP tunnel rejected: {}",
                String::from_utf8_lossy(&msg)
            ))));
        }
        let msg_len = read_varint(&mut recv).await.map_err(|e| {
            OutboundError::Io(io::Error::other(format!("hysteria2 response msg len: {e}")))
        })?;
        if msg_len > MAX_MESSAGE_LEN {
            return Err(OutboundError::Invalid(
                "hysteria2 response msg too long".into(),
            ));
        }
        if msg_len > 0 {
            let mut msg = vec![0u8; msg_len as usize];
            recv.read_exact(&mut msg).await.map_err(|e| {
                OutboundError::Io(io::Error::other(format!("hysteria2 response msg: {e}")))
            })?;
        }
        let pad_len = read_varint(&mut recv).await.map_err(|e| {
            OutboundError::Io(io::Error::other(format!("hysteria2 response pad len: {e}")))
        })?;
        if pad_len > MAX_PADDING_LEN {
            return Err(OutboundError::Invalid(
                "hysteria2 response padding too long".into(),
            ));
        }
        if pad_len > 0 {
            let mut pad = vec![0u8; pad_len as usize];
            recv.read_exact(&mut pad).await.map_err(|e| {
                OutboundError::Io(io::Error::other(format!("hysteria2 response padding: {e}")))
            })?;
        }
        Ok(HysteriaStream { recv, send })
    }
}

fn target_string(target: &OutboundTarget) -> Result<String, OutboundError> {
    match (&target.domain, target.addr) {
        (Some(domain), _) => Ok(format!("{}:{}", domain, target.port)),
        (None, Some(addr)) => Ok(addr.to_string()),
        (None, None) => Err(OutboundError::Invalid(
            "hysteria2 needs a destination".into(),
        )),
    }
}

#[async_trait]
impl Outbound for Hysteria2Outbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn kind(&self) -> OutboundKind {
        OutboundKind::Proxy
    }

    async fn connect(
        &self,
        target: &OutboundTarget,
    ) -> Result<Box<dyn OutboundStream>, OutboundError> {
        for attempt in 0..2 {
            let session = match self.session().await {
                Ok(session) => session,
                Err(e) => {
                    self.invalidate();
                    if attempt == 1 {
                        return Err(e);
                    }
                    continue;
                }
            };
            match self.open_tunnel(&session, target).await {
                Ok(stream) => return Ok(Box::new(stream)),
                Err(e) => {
                    self.invalidate();
                    if attempt == 1 {
                        return Err(e);
                    }
                }
            }
        }
        Err(OutboundError::Io(io::Error::other(
            "hysteria2 connect failed",
        )))
    }

    async fn connect_udp_session(&self) -> Result<Box<dyn OutboundUdp>, OutboundError> {
        let session = self.session().await?;
        if !session.udp {
            return Err(OutboundError::NotSupported(
                "hysteria2 server does not support UDP relay".into(),
            ));
        }
        let demux = Arc::clone(&session.udp_demux);
        let (tx, rx) = mpsc::channel(256);
        let session_id = loop {
            let candidate = rand::random::<u32>();
            if demux.register(candidate, tx.clone()) {
                break candidate;
            }
        };
        Ok(Box::new(Hysteria2UdpSession {
            demux,
            session_id,
            packet_id: AtomicU16::new(0),
            rx: Mutex::new(rx),
        }))
    }
}

// ---------------------------------------------------------------------------
// UDP relay over QUIC unreliable datagrams
// ---------------------------------------------------------------------------

struct Hysteria2UdpSession {
    demux: Arc<HysteriaUdpDemux>,
    session_id: u32,
    packet_id: AtomicU16,
    rx: Mutex<mpsc::Receiver<UdpDatagram>>,
}

impl Drop for Hysteria2UdpSession {
    fn drop(&mut self) {
        self.demux.unregister(self.session_id);
    }
}

pub(crate) fn parse_udp_addr(s: &str) -> Result<SocksAddr, OutboundError> {
    if let Ok(addr) = s.parse::<SocketAddr>() {
        return Ok(SocksAddr::new_ip(addr.ip(), addr.port()));
    }
    let (host, port) = s
        .rsplit_once(':')
        .ok_or_else(|| OutboundError::Invalid(format!("invalid hysteria2 UDP address `{s}`")))?;
    let port: u16 = port
        .parse()
        .map_err(|_| OutboundError::Invalid(format!("invalid hysteria2 UDP port `{port}`")))?;
    Ok(SocksAddr::new_domain(host, port))
}

#[async_trait]
impl OutboundUdp for Hysteria2UdpSession {
    async fn send_to(&self, data: &[u8], target: &SocksAddr) -> Result<(), OutboundError> {
        let addr = format!("{}:{}", target.host_string(), target.port());
        let packet_id = self.packet_id.fetch_add(1, Ordering::Relaxed);
        // Hysteria2 fragments UDP payloads to fit the QUIC datagram limit; every fragment keeps
        // the same session/packet id and carries frag_id/frag_count.
        let max = self.demux.conn.max_datagram_size().unwrap_or(1200);
        // session(4)+packet(2)+frag(2)+varint addr len (<=8)+addr
        let overhead = 8 + 8 + addr.len();
        let chunk = max.saturating_sub(overhead).max(1);
        let count = if data.is_empty() {
            1
        } else {
            data.len().div_ceil(chunk)
        };
        if count > 255 {
            return Err(OutboundError::Invalid(
                "hysteria2 UDP payload too large to fragment".into(),
            ));
        }
        for frag_id in 0..count {
            let part: &[u8] = if data.is_empty() {
                &[]
            } else {
                let start = frag_id * chunk;
                let end = (start + chunk).min(data.len());
                &data[start..end]
            };
            let mut datagram = Vec::with_capacity(16 + addr.len() + part.len());
            datagram.put_u32(self.session_id);
            datagram.put_u16(packet_id);
            datagram.put_u8(frag_id as u8);
            datagram.put_u8(count as u8);
            put_varint(&mut datagram, addr.len() as u64);
            datagram.extend_from_slice(addr.as_bytes());
            datagram.extend_from_slice(part);
            self.demux
                .conn
                .send_datagram(Bytes::from(datagram))
                .map_err(|e| {
                    OutboundError::Io(io::Error::other(format!("hysteria2 send_datagram: {e}")))
                })?;
        }
        Ok(())
    }

    async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, SocksAddr), OutboundError> {
        let mut rx = self.rx.lock().await;
        let (source, payload) = rx
            .recv()
            .await
            .ok_or_else(|| OutboundError::Io(io::Error::other("hysteria2 UDP demux closed")))?;
        let n = payload.len().min(buf.len());
        buf[..n].copy_from_slice(&payload[..n]);
        Ok((n, source))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn varint_roundtrip() {
        for value in [0, 1, 63, 64, 16383, 16384, 0x401, 1_073_741_823, 1 << 40] {
            let mut buf = Vec::new();
            put_varint(&mut buf, value);
            let mut slice = &buf[..];
            assert_eq!(take_varint(&mut slice).unwrap(), value, "value {value}");
            assert!(slice.is_empty());
        }
    }

    #[test]
    fn varint_encoding_widths() {
        let mut buf = Vec::new();
        put_varint(&mut buf, 0x401);
        // QUIC varint: 2-byte form is 0x4000 | value = 0x4000 | 0x401 = 0x4401.
        assert_eq!(buf, vec![0x44, 0x01]);
        buf.clear();
        put_varint(&mut buf, 63);
        assert_eq!(buf, vec![0x3f]);
        buf.clear();
        put_varint(&mut buf, 16384);
        // 4-byte form: 0x80000000 | 16384 = 0x80004000.
        assert_eq!(buf, vec![0x80, 0x00, 0x40, 0x00]);
    }

    #[test]
    fn salamander_matches_reference_vector() {
        // Reference generated with hashlib.blake2b(psk + salt, digest_size=32) and XOR.
        let psk = b"test-psk";
        let salt: Vec<u8> = (0u8..8).collect();
        let wire = salamander_obfuscate_with_salt(psk, &salt, b"hello");
        assert_eq!(
            wire,
            hex_bytes("000102030405060794f40315ff"),
            "short-payload salamander vector"
        );

        let payload: Vec<u8> = (0u8..40).collect();
        let wire = salamander_obfuscate_with_salt(psk, &salt, &payload);
        assert_eq!(
            wire,
            hex_bytes(
                "0001020304050607fc906d7a94896bc47d7604cffd042cb8baaff0ff9e77a295\
                 153640cd6fdf1a75dcb04d5ab4a94be4"
            ),
            "key stream must repeat every 32 bytes"
        );
    }

    #[test]
    fn salamander_roundtrip_and_short_packet_rejection() {
        let psk = b"test-psk";
        let salt: Vec<u8> = (0u8..8).collect();
        let payload: Vec<u8> = (0u8..200).collect();
        let mut wire = salamander_obfuscate_with_salt(psk, &salt, &payload);
        assert!(salamander_deobfuscate(psk, &mut wire));
        assert_eq!(&wire[..SALAMANDER_SALT_LEN], &salt[..]);
        assert_eq!(&wire[SALAMANDER_SALT_LEN..], &payload[..]);

        let mut too_short = vec![0u8; SALAMANDER_SALT_LEN];
        assert!(!salamander_deobfuscate(psk, &mut too_short));
    }

    fn hex_bytes(text: &str) -> Vec<u8> {
        let cleaned: String = text.chars().filter(|c| !c.is_whitespace()).collect();
        cleaned
            .as_bytes()
            .chunks(2)
            .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
            .collect()
    }

    #[test]
    fn tcp_request_layout() {
        let addr = "example.com:443";
        let mut request = Vec::new();
        put_varint(&mut request, FRAME_TYPE_TCP_REQUEST);
        put_varint(&mut request, addr.len() as u64);
        request.extend_from_slice(addr.as_bytes());
        put_varint(&mut request, 0);
        assert_eq!(&request[..2], &[0x44, 0x01]);
        let mut cursor = &request[2..];
        let addr_len = take_varint(&mut cursor).unwrap() as usize;
        assert_eq!(take_bytes(&mut cursor, addr_len).unwrap(), addr.as_bytes());
        assert_eq!(take_varint(&mut cursor).unwrap(), 0);
    }
}
