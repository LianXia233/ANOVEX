//! TUIC v5: QUIC-based TCP/UDP proxy (tuic-protocol SPEC version `0x05`).
//!
//! Wire protocol (TUIC v5 SPEC, all integers big-endian unless noted):
//! - QUIC + TLS 1.3, ALPN `tuic-v5` (configurable). The unreliable datagram extension is
//!   required for UDP relay.
//! - Authentication: the client opens a **unidirectional** stream and sends
//!   `[0x05][0x00][UUID:16][TOKEN:32]`. `TOKEN` is derived with the TLS keying-material
//!   exporter (RFC 5705): `export_keying_material(out32, label=UUID_bytes, context=password)`.
//! - TCP relay: the client opens a **bidirectional** stream, writes `[0x05][0x01][ADDR]`
//!   once, then uses the stream transparently for bidirectional forwarding. The server
//!   never sends a command response.
//! - UDP relay (native mode): QUIC unreliable datagrams carrying
//!   `[0x05][0x02][ASSOC_ID:2][PKT_ID:2][FRAG_TOTAL:1][FRAG_ID:1][SIZE:2][ADDR][payload]`.
//!   A heartbeat is a datagram `[0x05][0x04]`.
//! - UDP relay (UoT / `udp_relay_mode=quic`): the same packet bytes are sent over one
//!   **unidirectional stream per packet** (client→server); server replies arrive as
//!   server-initiated unidirectional streams. Dissociate is a uni stream
//!   `[0x05][0x03][ASSOC_ID:2]`.
//! - `ADDR`: `[TYPE:1][ADDR:variable][PORT:2]`, TYPE ∈ {0x00 FQDN (len-prefixed),
//!   0x01 IPv4, 0x02 IPv6, 0xff None}.
//!
//! Fragment reassembly handles the common single-fragment case directly and supports
//! multi-fragment packets via a per-session defragmenter keyed by packet id.

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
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
use bytes::{Buf, BufMut, Bytes};
use parking_lot::Mutex as SyncMutex;
use quinn::{ClientConfig, Connection, Endpoint, RecvStream, SendStream};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::mpsc::error::TrySendError;
use tokio::sync::{mpsc, Mutex};

pub(crate) const TUIC_ALPN: &str = "tuic-v5";
pub(crate) const VERSION: u8 = 0x05;
pub(crate) const CMD_AUTHENTICATE: u8 = 0x00;
pub(crate) const CMD_CONNECT: u8 = 0x01;
pub(crate) const CMD_PACKET: u8 = 0x02;
pub(crate) const CMD_DISSOCIATE: u8 = 0x03;
pub(crate) const CMD_HEARTBEAT: u8 = 0x04;

pub(crate) const ATTR_NONE: u8 = 0xff;
pub(crate) const ATTR_FQDN: u8 = 0x00;
pub(crate) const ATTR_IPV4: u8 = 0x01;
pub(crate) const ATTR_IPV6: u8 = 0x02;

const MAX_FQDN_LEN: usize = 255;

// ---------------------------------------------------------------------------
// Address serialization (TUIC SPEC `Address`)
// ---------------------------------------------------------------------------

/// Encodes a socket address into the TUIC `ADDR` field.
fn encode_addr(buf: &mut Vec<u8>, host: &str, port: u16) -> Result<(), OutboundError> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        match ip {
            IpAddr::V4(v4) => {
                buf.put_u8(ATTR_IPV4);
                buf.extend_from_slice(&v4.octets());
            }
            IpAddr::V6(v6) => {
                buf.put_u8(ATTR_IPV6);
                buf.extend_from_slice(&v6.octets());
            }
        }
    } else {
        let bytes = host.as_bytes();
        if bytes.is_empty() || bytes.len() > MAX_FQDN_LEN {
            return Err(OutboundError::Invalid(format!(
                "tuic invalid domain `{host}`"
            )));
        }
        buf.put_u8(ATTR_FQDN);
        buf.put_u8(bytes.len() as u8);
        buf.extend_from_slice(bytes);
    }
    buf.put_u16(port);
    Ok(())
}

/// Decodes a TUIC `ADDR` field from a cursor, returning the parsed source address.
fn decode_addr(cursor: &mut &[u8]) -> Result<SocksAddr, OutboundError> {
    let attr = cursor
        .first()
        .copied()
        .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "tuic addr type"))?;
    *cursor = &cursor[1..];
    let host = match attr {
        ATTR_IPV4 => {
            let octets = take_bytes(cursor, 4)?;
            IpAddr::V4(Ipv4Addr::new(octets[0], octets[1], octets[2], octets[3]))
        }
        ATTR_IPV6 => {
            let octets = take_bytes(cursor, 16)?;
            let mut arr = [0u8; 16];
            arr.copy_from_slice(octets);
            IpAddr::V6(Ipv6Addr::from(arr))
        }
        ATTR_FQDN => {
            let len = cursor
                .first()
                .copied()
                .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "tuic fqdn len"))?
                as usize;
            *cursor = &cursor[1..];
            let bytes = take_bytes(cursor, len)?;
            let domain = std::str::from_utf8(bytes)
                .map_err(|_| OutboundError::Invalid("tuic fqdn not utf-8".into()))?;
            // Domain addresses are returned via a domain SocksAddr; port filled below.
            return Ok(SocksAddr::new_domain(domain, read_port(cursor)?));
        }
        ATTR_NONE => return Ok(SocksAddr::new_domain("", read_port(cursor)?)),
        other => {
            return Err(OutboundError::Invalid(format!(
                "tuic unknown address type 0x{other:02x}"
            )))
        }
    };
    Ok(SocksAddr::new_ip(host, read_port(cursor)?))
}

fn read_port(cursor: &mut &[u8]) -> Result<u16, OutboundError> {
    let bytes = take_bytes(cursor, 2)?;
    Ok(u16::from_be_bytes([bytes[0], bytes[1]]))
}

fn take_bytes<'a>(buf: &mut &'a [u8], n: usize) -> io::Result<&'a [u8]> {
    if buf.len() < n {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "tuic short field",
        ));
    }
    let (head, tail) = buf.split_at(n);
    *buf = tail;
    Ok(head)
}

// ---------------------------------------------------------------------------
// QUIC bidirectional stream exposed as AsyncRead + AsyncWrite
// ---------------------------------------------------------------------------

pub(crate) struct TuicStream {
    pub(crate) recv: RecvStream,
    pub(crate) send: SendStream,
}

impl AsyncRead for TuicStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        AsyncRead::poll_read(Pin::new(&mut self.recv), cx, buf)
    }
}

impl AsyncWrite for TuicStream {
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
// A live, authenticated TUIC QUIC connection
// ---------------------------------------------------------------------------

struct TuicSession {
    conn: Connection,
    /// UoT mode only: routes server-initiated unidirectional streams (each carrying one
    /// UDP packet) to the association that owns the matching ASSOC_ID.
    // Synchronous mutex: every critical section is a short map get/insert/remove with no
    // `.await`, and it must be cleared from `Drop` (which cannot await a tokio Mutex).
    udp_stream_dispatch: Arc<SyncMutex<HashMap<u16, mpsc::Sender<Bytes>>>>,
    /// Native mode: one datagram reader per QUIC connection, routed by ASSOC_ID. Multiple
    /// associations share the connection, so each calling `read_datagram()` would steal and
    /// drop the others' packets.
    udp_native_dispatch: Arc<SyncMutex<HashMap<u16, mpsc::Sender<Bytes>>>>,
}

// ---------------------------------------------------------------------------
// Outbound
// ---------------------------------------------------------------------------

pub struct TuicOutbound {
    tag: String,
    server: SocksAddr,
    server_name: String,
    uuid: [u8; 16],
    password: String,
    heartbeat: Duration,
    udp_relay_mode: String,
    zero_rtt: bool,
    timeout: Duration,
    client_config: ClientConfig,
    endpoint: Mutex<Option<Endpoint>>,
    session: Mutex<Option<Arc<TuicSession>>>,
    /// Proxy-server nameserver (`dns.proxy_server_nameserver`); resolves node domains only.
    resolver: Option<Arc<dyn anovex_common::dial::DomainResolver>>,
}

impl std::fmt::Debug for TuicOutbound {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TuicOutbound")
            .field("tag", &self.tag)
            .field("server", &self.server)
            .field("server_name", &self.server_name)
            .field("udp_relay_mode", &self.udp_relay_mode)
            .finish()
    }
}

impl TuicOutbound {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        tag: impl Into<String>,
        server: SocksAddr,
        server_name: impl Into<String>,
        uuid: [u8; 16],
        password: String,
        alpn: Vec<String>,
        insecure: bool,
        udp_relay_mode: String,
        congestion: Option<String>,
        heartbeat: Duration,
        timeout: Duration,
    ) -> Result<Self, String> {
        let alpn = if alpn.is_empty() {
            vec![TUIC_ALPN.to_string()]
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
        .map_err(|e| format!("tuic TLS setup: {e}"))?;
        let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(Arc::clone(&rustls_config))
            .map_err(|e| format!("tuic QUIC crypto setup: {e}"))?;
        let mut client_config = ClientConfig::new(Arc::new(crypto));
        let mut transport = quinn::TransportConfig::default();
        transport.datagram_receive_buffer_size(Some(65536));
        match congestion.as_deref() {
            Some("new_reno") => {
                transport.congestion_controller_factory(Arc::new(
                    quinn::congestion::NewRenoConfig::default(),
                ));
            }
            Some("bbr") => {
                transport.congestion_controller_factory(Arc::new(
                    quinn::congestion::BbrConfig::default(),
                ));
            }
            // `cubic` is quinn's default; None/unknown keeps it.
            _ => {}
        }
        client_config.transport_config(Arc::new(transport));
        Ok(Self {
            tag: tag.into(),
            server,
            server_name: server_name.into(),
            uuid,
            password,
            heartbeat,
            udp_relay_mode,
            zero_rtt: false,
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

    pub fn with_zero_rtt(mut self, enabled: bool) -> Self {
        self.zero_rtt = enabled;
        self
    }

    async fn endpoint(&self) -> Result<Endpoint, OutboundError> {
        let mut guard = self.endpoint.lock().await;
        if let Some(endpoint) = guard.as_ref() {
            return Ok(endpoint.clone());
        }
        let bind: SocketAddr = "0.0.0.0:0"
            .parse()
            .expect("literal wildcard address is valid");
        let mut endpoint = Endpoint::client(bind)
            .map_err(|e| OutboundError::Io(io::Error::other(format!("tuic endpoint: {e}"))))?;
        endpoint.set_default_client_config(self.client_config.clone());
        *guard = Some(endpoint.clone());
        Ok(endpoint)
    }

    async fn resolve_server(&self) -> Result<SocketAddr, OutboundError> {
        if let Some(addr) = self.server.as_socket_addr() {
            return Ok(addr);
        }
        let host = self.server.host_string();
        let port = self.server.port();
        if let Some(resolver) = &self.resolver {
            let addrs = resolver.resolve(&host, port).await.map_err(|e| {
                OutboundError::Resolve(format!("resolve tuic server `{host}`: {e}"))
            })?;
            return addrs.into_iter().next().ok_or_else(|| {
                OutboundError::Resolve(format!("tuic server `{host}` has no address"))
            });
        }
        // No profile nameserver: fail closed instead of leaking the node domain to the
        // system resolver (cross-profile leakage / possible proxy loop).
        Err(OutboundError::Resolve(format!(
            "refusing to resolve tuic server `{host}` through the system resolver: \
             this profile has no proxy-server nameserver"
        )))
    }

    /// Establishes a fresh QUIC connection and completes the TUIC authentication exchange.
    async fn establish(&self) -> Result<TuicSession, OutboundError> {
        let endpoint = self.endpoint().await?;
        let addr = self.resolve_server().await?;
        let connecting = endpoint
            .connect(addr, &self.server_name)
            .map_err(|e| OutboundError::Io(io::Error::other(format!("tuic connect: {e}"))))?;
        let (conn, zero_rtt_accepted) = if self.zero_rtt {
            match connecting.into_0rtt() {
                Ok((conn, accepted)) => (conn, Some(accepted)),
                Err(connecting) => {
                    let conn = tokio::time::timeout(self.timeout, connecting)
                        .await
                        .map_err(|_| {
                            OutboundError::Io(io::Error::new(
                                io::ErrorKind::TimedOut,
                                "tuic handshake timeout",
                            ))
                        })?
                        .map_err(|e| {
                            OutboundError::Io(io::Error::other(format!("tuic handshake: {e}")))
                        })?;
                    (conn, None)
                }
            }
        } else {
            let conn = tokio::time::timeout(self.timeout, connecting)
                .await
                .map_err(|_| {
                    OutboundError::Io(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "tuic handshake timeout",
                    ))
                })?
                .map_err(|e| OutboundError::Io(io::Error::other(format!("tuic handshake: {e}"))))?;
            (conn, None)
        };

        // Authentication over a unidirectional stream, parallel to other tasks.
        let auth_exchange = async {
            let mut token = [0u8; 32];
            if conn
                .export_keying_material(&mut token, &self.uuid, self.password.as_bytes())
                .is_err()
            {
                if let Some(accepted) = zero_rtt_accepted {
                    let _ = accepted.await;
                }
                conn.export_keying_material(&mut token, &self.uuid, self.password.as_bytes())
                    .map_err(|e| io::Error::other(format!("tuic export token: {e:?}")))?;
            }
            let mut auth_stream = conn
                .open_uni()
                .await
                .map_err(|e| io::Error::other(format!("tuic open auth stream: {e}")))?;
            let mut auth = Vec::with_capacity(2 + 16 + 32);
            auth.put_u8(VERSION);
            auth.put_u8(CMD_AUTHENTICATE);
            auth.extend_from_slice(&self.uuid);
            auth.extend_from_slice(&token);
            auth_stream
                .write_all(&auth)
                .await
                .map_err(|e| io::Error::other(format!("tuic send auth: {e}")))?;
            // FIN the unidirectional stream to signal the authentication message is complete.
            let _ = auth_stream.finish();
            Ok::<(), io::Error>(())
        };
        tokio::time::timeout(self.timeout, auth_exchange)
            .await
            .map_err(|_| {
                OutboundError::Io(io::Error::new(io::ErrorKind::TimedOut, "tuic auth timeout"))
            })?
            .map_err(OutboundError::Io)?;

        // Spawn the heartbeat driver while the connection is alive. It sends heartbeat
        // datagrams periodically and exits when the connection closes.
        let heartbeat = self.heartbeat;
        let hb_conn = conn.clone();
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(heartbeat);
            interval.tick().await; // consume the immediate first tick
            loop {
                tokio::select! {
                    _ = hb_conn.closed() => break,
                    _ = interval.tick() => {
                        if hb_conn.send_datagram(Bytes::from_static(&[VERSION, CMD_HEARTBEAT])).is_err() {
                            break;
                        }
                    }
                }
            }
        });

        // In UoT (`udp_relay_mode=quic`) the server delivers UDP packets over
        // server-initiated unidirectional streams instead of datagrams. Spawn a demultiplexer
        // that reads each such stream and routes the packet to the association by ASSOC_ID.
        let udp_stream_dispatch: Arc<SyncMutex<HashMap<u16, mpsc::Sender<Bytes>>>> =
            Arc::new(SyncMutex::new(HashMap::new()));
        if self.udp_relay_mode == "quic" {
            let uot_conn = conn.clone();
            let uot_dispatch = Arc::clone(&udp_stream_dispatch);
            tokio::spawn(async move {
                loop {
                    let mut recv = match uot_conn.accept_uni().await {
                        Ok(recv) => recv,
                        Err(_) => break, // connection closed
                    };
                    let dispatch = Arc::clone(&uot_dispatch);
                    tokio::spawn(async move {
                        // One UDP packet per server-initiated uni stream.
                        let bytes = match recv.read_to_end(64 * 1024).await {
                            Ok(bytes) => bytes,
                            Err(_) => return,
                        };
                        // Packet layout: [VER][CMD_PACKET][ASSOC_ID:2] ... — route by ASSOC_ID.
                        if bytes.len() < 4 || bytes[0] != VERSION || bytes[1] != CMD_PACKET {
                            return;
                        }
                        let assoc_id = u16::from_be_bytes([bytes[2], bytes[3]]);
                        let sender = {
                            let map = dispatch.lock();
                            map.get(&assoc_id).cloned()
                        };
                        if let Some(sender) = sender {
                            // Drop the newest datagram on a full queue instead of blocking
                            // the connection-wide demultiplexer or growing without bound.
                            match sender.try_send(Bytes::from(bytes)) {
                                Ok(()) | Err(TrySendError::Closed(_)) => {}
                                Err(TrySendError::Full(_)) => {
                                    tracing::debug!(
                                        assoc_id,
                                        "tuic UoT udp queue full, dropping datagram"
                                    );
                                }
                            }
                        }
                    });
                }
            });
        }

        let udp_native_dispatch: Arc<SyncMutex<HashMap<u16, mpsc::Sender<Bytes>>>> =
            Arc::new(SyncMutex::new(HashMap::new()));
        {
            let datagram_conn = conn.clone();
            let dispatch = Arc::clone(&udp_native_dispatch);
            tokio::spawn(async move {
                loop {
                    let datagram = tokio::select! {
                        d = datagram_conn.read_datagram() => d,
                        _ = datagram_conn.closed() => break,
                    };
                    let Ok(datagram) = datagram else { break };
                    if datagram.len() < 4 || datagram[0] != VERSION || datagram[1] != CMD_PACKET {
                        continue;
                    }
                    let assoc_id = u16::from_be_bytes([datagram[2], datagram[3]]);
                    let sender = dispatch.lock().get(&assoc_id).cloned();
                    if let Some(sender) = sender {
                        match sender.try_send(datagram) {
                            Ok(()) | Err(TrySendError::Closed(_)) => {}
                            Err(TrySendError::Full(_)) => {
                                tracing::debug!(assoc_id, "tuic native udp queue full")
                            }
                        }
                    }
                }
            });
        }

        Ok(TuicSession {
            conn,
            udp_stream_dispatch,
            udp_native_dispatch,
        })
    }

    async fn session(&self) -> Result<Arc<TuicSession>, OutboundError> {
        let mut guard = self.session.lock().await;
        if let Some(session) = guard.as_ref() {
            if session.conn.close_reason().is_none() {
                return Ok(Arc::clone(session));
            }
        }
        let session = Arc::new(self.establish().await?);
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
        session: &TuicSession,
        target: &OutboundTarget,
    ) -> Result<TuicStream, OutboundError> {
        let (host, port) = match (&target.domain, target.addr) {
            (Some(domain), _) => (domain.clone(), target.port),
            (None, Some(addr)) => (addr.ip().to_string(), addr.port()),
            (None, None) => {
                return Err(OutboundError::Invalid("tuic needs a destination".into()));
            }
        };
        let (mut send, recv) = session
            .conn
            .open_bi()
            .await
            .map_err(|e| OutboundError::Io(io::Error::other(format!("tuic open_bi: {e}"))))?;
        let mut request = Vec::with_capacity(64 + host.len());
        request.put_u8(VERSION);
        request.put_u8(CMD_CONNECT);
        encode_addr(&mut request, &host, port)?;
        send.write_all(&request)
            .await
            .map_err(|e| OutboundError::Io(io::Error::other(format!("tuic Connect: {e}"))))?;
        Ok(TuicStream { recv, send })
    }
}

#[async_trait]
impl Outbound for TuicOutbound {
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
        Err(OutboundError::Io(io::Error::other("tuic connect failed")))
    }

    async fn connect_udp_session(&self) -> Result<Box<dyn OutboundUdp>, OutboundError> {
        let session = self.session().await?;
        let assoc_id = rand::random::<u16>();
        if self.udp_relay_mode == "quic" {
            // Bounded queue: UDP datagrams are lossy by nature, so dropping the newest
            // packet under backpressure is preferable to unbounded memory growth when a
            // consumer stalls. Capacity 256 buffers bursts without a heap time bomb.
            let (tx, rx) = mpsc::channel::<Bytes>(256);
            session.udp_stream_dispatch.lock().insert(assoc_id, tx);
            return Ok(Box::new(TuicUdpStreamSession {
                conn: session.conn.clone(),
                assoc_id,
                packet_id: AtomicU16::new(0),
                rx: Mutex::new(rx),
                fragments: Mutex::new(HashMap::new()),
                dispatch: Arc::clone(&session.udp_stream_dispatch),
            }));
        }
        let (tx, rx) = mpsc::channel::<Bytes>(256);
        session.udp_native_dispatch.lock().insert(assoc_id, tx);
        Ok(Box::new(TuicUdpSession {
            conn: session.conn.clone(),
            assoc_id,
            packet_id: AtomicU16::new(0),
            fragments: Mutex::new(HashMap::new()),
            rx: Mutex::new(rx),
            dispatch: Arc::clone(&session.udp_native_dispatch),
        }))
    }
}

// ---------------------------------------------------------------------------
// UDP relay over QUIC unreliable datagrams (native mode)
// ---------------------------------------------------------------------------

/// A partially reassembled TUIC UDP packet, keyed by packet id.
pub(crate) struct Fragment {
    total: u8,
    parts: Vec<Option<Vec<u8>>>,
    source: Option<SocksAddr>,
    /// Buffered payload bytes across `parts` (avoids re-walking the vec on every datagram).
    bytes: usize,
    /// Last time a fragment of this packet arrived, used for staleness eviction.
    updated: std::time::Instant,
}

struct TuicUdpSession {
    conn: Connection,
    assoc_id: u16,
    packet_id: AtomicU16,
    fragments: Mutex<HashMap<u16, Fragment>>,
    rx: Mutex<mpsc::Receiver<Bytes>>,
    dispatch: Arc<SyncMutex<HashMap<u16, mpsc::Sender<Bytes>>>>,
}

impl Drop for TuicUdpSession {
    fn drop(&mut self) {
        self.dispatch.lock().remove(&self.assoc_id);
        // Notify the server to release this UDP association (TUIC Dissociate). quinn's
        // send_datagram is synchronous; failure (e.g. connection already closed) is benign.
        let mut msg = Vec::with_capacity(4);
        msg.put_u8(VERSION);
        msg.put_u8(CMD_DISSOCIATE);
        msg.put_u16(self.assoc_id);
        let _ = self.conn.send_datagram(Bytes::from(msg));
    }
}

/// Builds a native UDP relay datagram header + payload for a given association/packet id.
pub(crate) fn build_packet_bytes(
    assoc_id: u16,
    packet_id: u16,
    data: &[u8],
    target: &SocksAddr,
) -> Result<Bytes, OutboundError> {
    let mut addr = Vec::with_capacity(32);
    encode_addr(&mut addr, &target.host_string(), target.port())?;
    let mut packet = Vec::with_capacity(12 + addr.len() + data.len());
    packet.put_u8(VERSION);
    packet.put_u8(CMD_PACKET);
    packet.put_u16(assoc_id);
    packet.put_u16(packet_id);
    packet.put_u8(1); // fragment total: single fragment
    packet.put_u8(0); // fragment id
    packet.put_u16(data.len() as u16);
    packet.extend_from_slice(&addr);
    packet.extend_from_slice(data);
    Ok(Bytes::from(packet))
}

/// Builds one fragment of a native UDP datagram. TUIC payloads larger than the QUIC datagram
/// limit must be split, with the same packet id and `frag_total`/`frag_id` in each part.
pub(crate) fn build_packet_fragment(
    assoc_id: u16,
    packet_id: u16,
    frag_total: u8,
    frag_id: u8,
    data: &[u8],
    target: &SocksAddr,
) -> Result<Bytes, OutboundError> {
    let mut addr = Vec::with_capacity(32);
    encode_addr(&mut addr, &target.host_string(), target.port())?;
    let mut packet = Vec::with_capacity(12 + addr.len() + data.len());
    packet.put_u8(VERSION);
    packet.put_u8(CMD_PACKET);
    packet.put_u16(assoc_id);
    packet.put_u16(packet_id);
    packet.put_u8(frag_total);
    packet.put_u8(frag_id);
    packet.put_u16(data.len() as u16);
    packet.extend_from_slice(&addr);
    packet.extend_from_slice(data);
    Ok(Bytes::from(packet))
}

/// Parses a received UDP relay datagram. `fragments` holds multi-fragment reassembly state.
pub(crate) fn parse_packet_bytes(
    datagram: &[u8],
    assoc_id: u16,
    fragments: &mut HashMap<u16, Fragment>,
) -> Result<Option<(Vec<u8>, SocksAddr)>, OutboundError> {
    let mut cursor = datagram;
    if cursor.len() < 2 {
        return Ok(None);
    }
    let version = cursor.get_u8();
    let command = cursor.get_u8();
    if version != VERSION || command != CMD_PACKET {
        return Ok(None); // heartbeat or unknown command
    }
    let assoc = read_u16(&mut cursor)?;
    if assoc != assoc_id {
        return Ok(None);
    }
    let packet_id = read_u16(&mut cursor)?;
    let frag_total = cursor.get_u8();
    let frag_id = cursor.get_u8();
    let size = read_u16(&mut cursor)? as usize;
    let source = decode_addr(&mut cursor)?;
    let payload = cursor.to_vec();
    if payload.len() != size {
        return Err(OutboundError::Invalid("tuic UDP size mismatch".into()));
    }
    if frag_total <= 1 {
        return Ok(Some((payload, source)));
    }

    // Multi-fragment reassembly: buffer parts until all arrive.
    //
    // `packet_id`, `frag_total` and every payload length are chosen by the peer, and entries
    // were previously only ever removed when a set *completed* - so a peer could keep every set
    // incomplete and grow this table linearly with bytes sent. Cap the number of sets, the
    // buffered bytes per set and in total, and evict sets that stopped making progress.
    const MAX_FRAGMENT_SETS: usize = 1024;
    const MAX_FRAGMENT_BYTES_PER_SET: usize = 64 * 1024;
    const FRAGMENT_TTL: std::time::Duration = std::time::Duration::from_secs(30);
    let now = std::time::Instant::now();
    fragments.retain(|_, f| now.duration_since(f.updated) < FRAGMENT_TTL);
    if fragments.len() >= MAX_FRAGMENT_SETS {
        // Still full of live sets: make room the same blunt way the Hysteria2 path does.
        fragments.clear();
    }

    let entry = fragments.entry(packet_id).or_insert_with(|| Fragment {
        total: frag_total,
        parts: vec![None; frag_total as usize],
        source: None,
        bytes: 0,
        updated: now,
    });
    if entry.total != frag_total || frag_id as usize >= entry.parts.len() {
        return Ok(None);
    }
    // A reassembled TUIC packet can never legitimately exceed one large datagram; reject sets
    // that would grow past that instead of buffering them.
    let replace_len = entry.parts[frag_id as usize]
        .as_ref()
        .map_or(0, |v| v.len());
    if entry.bytes.saturating_sub(replace_len) + payload.len() > MAX_FRAGMENT_BYTES_PER_SET {
        fragments.remove(&packet_id);
        return Err(OutboundError::Invalid(
            "tuic UDP fragment set exceeds size budget".into(),
        ));
    }
    entry.bytes += payload.len() - replace_len;
    entry.parts[frag_id as usize] = Some(payload);
    entry.source = Some(source);
    entry.updated = now;
    if entry.parts.iter().all(|p| p.is_some()) {
        let mut assembled = Vec::with_capacity(entry.bytes);
        for bytes in entry.parts.iter().flatten() {
            assembled.extend_from_slice(bytes);
        }
        let source = entry.source.take().unwrap_or(SocksAddr::new_domain("", 0));
        fragments.remove(&packet_id);
        return Ok(Some((assembled, source)));
    }
    Ok(None)
}

fn read_u16(cursor: &mut &[u8]) -> Result<u16, OutboundError> {
    let bytes = take_bytes(cursor, 2)?;
    Ok(u16::from_be_bytes([bytes[0], bytes[1]]))
}

#[async_trait]
impl OutboundUdp for TuicUdpSession {
    async fn send_to(&self, data: &[u8], target: &SocksAddr) -> Result<(), OutboundError> {
        let packet_id = self.packet_id.fetch_add(1, Ordering::Relaxed);
        // Split to fit the QUIC datagram limit; every fragment repeats the association header.
        let mut addr = Vec::with_capacity(32);
        encode_addr(&mut addr, &target.host_string(), target.port())?;
        let max = self.conn.max_datagram_size().unwrap_or(1200);
        let overhead = 12 + addr.len();
        let chunk = max.saturating_sub(overhead).max(1);
        let count = if data.is_empty() {
            1
        } else {
            data.len().div_ceil(chunk)
        };
        if count > 255 {
            return Err(OutboundError::Invalid(
                "tuic UDP payload too large to fragment".into(),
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
            let packet = build_packet_fragment(
                self.assoc_id,
                packet_id,
                count as u8,
                frag_id as u8,
                part,
                target,
            )?;
            self.conn.send_datagram(packet).map_err(|e| {
                OutboundError::Io(io::Error::other(format!("tuic send_datagram: {e}")))
            })?;
        }
        Ok(())
    }

    async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, SocksAddr), OutboundError> {
        let mut rx = self.rx.lock().await;
        loop {
            let datagram = rx
                .recv()
                .await
                .ok_or_else(|| OutboundError::Io(io::Error::other("tuic udp demux closed")))?;
            let mut fragments = self.fragments.lock().await;
            if let Some((payload, source)) =
                parse_packet_bytes(&datagram, self.assoc_id, &mut fragments)?
            {
                let n = payload.len().min(buf.len());
                buf[..n].copy_from_slice(&payload[..n]);
                return Ok((n, source));
            }
        }
    }
}

// ---------------------------------------------------------------------------
// UDP relay over unidirectional streams (UoT / `udp_relay_mode=quic`)
// ---------------------------------------------------------------------------

/// UDP association that carries each packet over its own unidirectional QUIC stream.
/// The wire payload is byte-for-byte identical to the native datagram format
/// ([`build_packet_bytes`]), so fragmentation/reassembly is shared via
/// [`parse_packet_bytes`]. Replies are delivered by the session-level demultiplexer.
struct TuicUdpStreamSession {
    conn: Connection,
    assoc_id: u16,
    packet_id: AtomicU16,
    /// Per-association queue populated by the session's uni-stream demultiplexer.
    rx: Mutex<mpsc::Receiver<Bytes>>,
    fragments: Mutex<HashMap<u16, Fragment>>,
    dispatch: Arc<SyncMutex<HashMap<u16, mpsc::Sender<Bytes>>>>,
}

impl Drop for TuicUdpStreamSession {
    fn drop(&mut self) {
        // Deregister this association so late packets are dropped rather than queued forever.
        // A synchronous lock is used here (not `try_lock`) so a contended lock can never
        // silently skip the removal, which previously leaked the assoc id and let late
        // packets queue unboundedly on a sender with no consumer.
        self.dispatch.lock().remove(&self.assoc_id);
        // TUIC Dissociate must travel over a uni stream in UoT mode (not a datagram). fire-and-forget.
        let mut msg = Vec::with_capacity(4);
        msg.put_u8(VERSION);
        msg.put_u8(CMD_DISSOCIATE);
        msg.put_u16(self.assoc_id);
        let conn = self.conn.clone();
        tokio::spawn(async move {
            if let Ok(mut stream) = conn.open_uni().await {
                let _ = stream.write_all(&msg).await;
                let _ = stream.finish();
            }
        });
    }
}

#[async_trait]
impl OutboundUdp for TuicUdpStreamSession {
    async fn send_to(&self, data: &[u8], target: &SocksAddr) -> Result<(), OutboundError> {
        let packet_id = self.packet_id.fetch_add(1, Ordering::Relaxed);
        let packet = build_packet_bytes(self.assoc_id, packet_id, data, target)?;
        // One unidirectional stream per UDP packet; FIN terminates the message.
        let mut stream =
            self.conn.open_uni().await.map_err(|e| {
                OutboundError::Io(io::Error::other(format!("tuic UoT open_uni: {e}")))
            })?;
        stream
            .write_all(&packet)
            .await
            .map_err(|e| OutboundError::Io(io::Error::other(format!("tuic UoT send: {e}"))))?;
        let _ = stream.finish();
        Ok(())
    }

    async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, SocksAddr), OutboundError> {
        loop {
            let bytes = {
                let mut rx = self.rx.lock().await;
                rx.recv().await.ok_or_else(|| {
                    OutboundError::Io(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "tuic UoT stream closed",
                    ))
                })?
            };
            let mut fragments = self.fragments.lock().await;
            if let Some((payload, source)) =
                parse_packet_bytes(&bytes, self.assoc_id, &mut fragments)?
            {
                let n = payload.len().min(buf.len());
                buf[..n].copy_from_slice(&payload[..n]);
                return Ok((n, source));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn address_roundtrip_ipv4() {
        let mut buf = Vec::new();
        encode_addr(&mut buf, "1.2.3.4", 443).unwrap();
        assert_eq!(buf, vec![ATTR_IPV4, 1, 2, 3, 4, 0x01, 0xBB]);
        let mut cursor = &buf[..];
        let addr = decode_addr(&mut cursor).unwrap();
        assert_eq!(addr.host_string(), "1.2.3.4");
        assert_eq!(addr.port(), 443);
        assert!(cursor.is_empty());
    }

    #[test]
    fn address_roundtrip_domain() {
        let mut buf = Vec::new();
        encode_addr(&mut buf, "example.com", 80).unwrap();
        assert_eq!(buf[0], ATTR_FQDN);
        assert_eq!(buf[1], 11);
        let mut cursor = &buf[..];
        let addr = decode_addr(&mut cursor).unwrap();
        assert_eq!(addr.host_string(), "example.com");
        assert_eq!(addr.port(), 80);
    }

    #[test]
    fn address_roundtrip_ipv6() {
        let mut buf = Vec::new();
        encode_addr(&mut buf, "::1", 53).unwrap();
        assert_eq!(buf[0], ATTR_IPV6);
        let mut cursor = &buf[..];
        let addr = decode_addr(&mut cursor).unwrap();
        assert_eq!(addr.host_string(), "::1");
        assert_eq!(addr.port(), 53);
    }

    #[test]
    fn packet_layout() {
        // Verify the exact header bytes of a native UDP relay datagram.
        let target = SocksAddr::new_ip(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 53);
        let packet = build_packet_bytes(0x1234, 0, &[1, 2, 3], &target).unwrap();
        assert_eq!(&packet[..2], &[0x05, 0x02]);
        assert_eq!(&packet[2..4], &[0x12, 0x34]);
        // [VER][CMD][ASSOC:2][PKT:2][FRAG_TOTAL:1][FRAG_ID:1][SIZE:2] = 10 bytes
        assert_eq!(&packet[4..6], &[0x00, 0x00]);
        assert_eq!(packet[6], 1); // frag total
        assert_eq!(packet[7], 0); // frag id
        assert_eq!(&packet[8..10], &[0x00, 0x03]); // size = 3
        assert_eq!(packet[10], ATTR_IPV4);
        assert_eq!(&packet[11..15], &[8, 8, 8, 8]);
        assert_eq!(&packet[15..17], &[0x00, 0x35]); // port 53
        assert_eq!(&packet[17..], &[1, 2, 3]);
    }

    #[test]
    fn packet_parse_roundtrip() {
        let target = SocksAddr::new_domain("example.com", 443);
        let packet = build_packet_bytes(0xABCD, 7, b"hello", &target).unwrap();
        let mut fragments = HashMap::new();
        let (payload, source) = parse_packet_bytes(&packet, 0xABCD, &mut fragments)
            .unwrap()
            .unwrap();
        assert_eq!(payload, b"hello");
        assert_eq!(source.host_string(), "example.com");
        assert_eq!(source.port(), 443);
    }

    #[test]
    fn packet_wrong_assoc_ignored() {
        let target = SocksAddr::new_ip(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 80);
        let packet = build_packet_bytes(0x1111, 0, b"x", &target).unwrap();
        let mut fragments = HashMap::new();
        assert!(parse_packet_bytes(&packet, 0x2222, &mut fragments)
            .unwrap()
            .is_none());
    }
}
