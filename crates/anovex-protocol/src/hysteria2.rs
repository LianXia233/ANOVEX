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
use bytes::{Buf, BufMut, Bytes};
use futures::future;
use h3::client::SendRequest;
use h3_quinn::OpenStreams;
use quinn::{ClientConfig, Connection, Endpoint, RecvStream, SendStream};
use rand::RngCore;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};
use tokio::sync::Mutex;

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
        let mut endpoint = Endpoint::client(bind)
            .map_err(|e| OutboundError::Io(io::Error::other(format!("hysteria2 endpoint: {e}"))))?;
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
        Ok(Box::new(Hysteria2UdpSession {
            conn: session.conn.clone(),
            session_id: rand::random::<u32>(),
            packet_id: AtomicU16::new(0),
        }))
    }
}

// ---------------------------------------------------------------------------
// UDP relay over QUIC unreliable datagrams
// ---------------------------------------------------------------------------

struct Hysteria2UdpSession {
    conn: Connection,
    session_id: u32,
    packet_id: AtomicU16,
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
        let mut datagram = Vec::with_capacity(16 + addr.len() + data.len());
        datagram.put_u32(self.session_id);
        datagram.put_u16(self.packet_id.fetch_add(1, Ordering::Relaxed));
        datagram.put_u8(0); // fragment id
        datagram.put_u8(1); // fragment count (no fragmentation)
        put_varint(&mut datagram, addr.len() as u64);
        datagram.extend_from_slice(addr.as_bytes());
        datagram.extend_from_slice(data);
        self.conn.send_datagram(Bytes::from(datagram)).map_err(|e| {
            OutboundError::Io(io::Error::other(format!("hysteria2 send_datagram: {e}")))
        })
    }

    async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, SocksAddr), OutboundError> {
        loop {
            let datagram = self.conn.read_datagram().await.map_err(|e| {
                OutboundError::Io(io::Error::other(format!("hysteria2 recv_datagram: {e}")))
            })?;
            let mut cursor = &datagram[..];
            if cursor.len() < 8 {
                continue;
            }
            let session_id = cursor.get_u32();
            if session_id != self.session_id {
                continue;
            }
            let _packet_id = cursor.get_u16();
            let frag_id = cursor.get_u8();
            let frag_count = cursor.get_u8();
            if frag_count != 1 || frag_id != 0 {
                // Fragment reassembly is not supported for the common single-fragment case.
                continue;
            }
            let addr_len = take_varint(&mut cursor).map_err(|e| {
                OutboundError::Io(io::Error::other(format!("hysteria2 UDP addr len: {e}")))
            })?;
            if addr_len > MAX_ADDR_LEN {
                continue;
            }
            let addr_bytes = take_bytes(&mut cursor, addr_len as usize).map_err(|e| {
                OutboundError::Io(io::Error::other(format!("hysteria2 UDP addr: {e}")))
            })?;
            let addr_str = std::str::from_utf8(addr_bytes)
                .map_err(|_| OutboundError::Invalid("hysteria2 UDP address is not UTF-8".into()))?;
            let source = parse_udp_addr(addr_str)?;
            let n = cursor.len().min(buf.len());
            buf[..n].copy_from_slice(&cursor[..n]);
            return Ok((n, source));
        }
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
