//! VLESS outbound/inbound header codec and client, implemented natively.
//!
//! Request: `version(1)=0 uuid(16) addons_len(1)=0 cmd(1) port(2,BE) atyp(1) addr`
//! Response (non-vision): `version(1) addons_len(1) addons...`, sent before any payload.
//! Only the plain request/response envelope is implemented; `xtls-rprx-vision` needs TLS-in-TLS
//! tricks and is reported as unsupported at config validation time.

use std::io;
use std::sync::Arc;
use std::time::Duration;

use anovex_common::addr::SocksAddr;
use anovex_common::dial::{Dialer, DirectDialer, DomainResolver};
use anovex_dns::tls_client::TlsClientOptions;
use anovex_route::outbound::{
    Outbound, OutboundError, OutboundKind, OutboundStream, OutboundTarget,
};
use async_trait::async_trait;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

pub const CMD_CONNECT: u8 = 0x01;
pub const CMD_MUX: u8 = 0x02;
pub const CMD_UDP: u8 = 0x03;

pub fn parse_uuid(input: &str) -> io::Result<[u8; 16]> {
    uuid::Uuid::parse_str(input)
        .map(|u| *u.as_bytes())
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("invalid uuid: {e}")))
}

pub fn build_request_with_flow(
    uuid: &[u8; 16],
    cmd: u8,
    target: &SocksAddr,
    vision: bool,
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(64);
    buf.push(0); // version
    buf.extend_from_slice(uuid);
    if vision && cmd == CMD_CONNECT {
        const FLOW: &[u8] = b"xtls-rprx-vision";
        buf.push((2 + FLOW.len()) as u8);
        buf.push(0x0a); // protobuf field 1 (Flow), wire type 2
        buf.push(FLOW.len() as u8);
        buf.extend_from_slice(FLOW);
    } else {
        buf.push(0); // addons length
    }
    buf.push(cmd);
    if cmd != CMD_MUX {
        buf.extend_from_slice(&target.port().to_be_bytes());
        let encoded = crate::shadow::encode_target(target);
        // `encode_target` carries the port too; VLESS puts it before the address, so drop the tail.
        buf.extend_from_slice(&encoded[..encoded.len() - 2]);
    }
    buf
}

pub fn build_request(uuid: &[u8; 16], cmd: u8, target: &SocksAddr) -> Vec<u8> {
    build_request_with_flow(uuid, cmd, target, false)
}

/// Parses a request header from a prefix buffer. Returns `(uuid, cmd, target)`.
pub fn parse_request(buf: &[u8]) -> io::Result<([u8; 16], u8, SocksAddr)> {
    if buf.len() < 19 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "vless header too short",
        ));
    }
    let mut uuid = [0u8; 16];
    uuid.copy_from_slice(&buf[1..17]);
    let addons = buf[17] as usize;
    if buf.len() < 19 + addons {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "vless addons truncated",
        ));
    }
    let cmd = buf[18 + addons];
    let rest = &buf[19 + addons..];
    if buf[0] != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unsupported vless version",
        ));
    }
    if cmd != CMD_CONNECT && cmd != CMD_UDP {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("vless cmd {cmd}"),
        ));
    }
    if rest.len() < 3 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "vless address truncated",
        ));
    }
    let port = u16::from_be_bytes([rest[0], rest[1]]);
    let mut addr_bytes = rest[2..].to_vec();
    addr_bytes.extend_from_slice(&port.to_be_bytes());
    let target = crate::shadow::decode_target(&addr_bytes)?;
    let target = match target {
        SocksAddr::Domain(d, _) => SocksAddr::Domain(d, port),
        SocksAddr::Ip(ip, _) => SocksAddr::Ip(ip, port),
    };
    Ok((uuid, cmd, target))
}

/// Exact number of header bytes for a request whose prefix is known.
/// Returns a smaller value than the final length while more bytes are needed to decide.
pub fn header_length(prefix: &[u8]) -> io::Result<usize> {
    if prefix.len() < 18 {
        return Ok(18);
    }
    let addons = prefix[17] as usize;
    let cmd_idx = 18 + addons;
    if prefix.len() <= cmd_idx {
        return Ok(cmd_idx + 1);
    }
    let port_idx = cmd_idx + 1;
    if prefix.len() < port_idx + 2 {
        return Ok(port_idx + 2);
    }
    let atyp_idx = port_idx + 2;
    if prefix.len() <= atyp_idx {
        return Ok(atyp_idx + 1);
    }
    let atyp = prefix[atyp_idx];
    let (addr_len, head_extra) = match atyp {
        1 => (4usize, 0usize),
        4 => (16, 0),
        3 => {
            if prefix.len() <= atyp_idx + 1 {
                return Ok(atyp_idx + 2);
            }
            (prefix[atyp_idx + 1] as usize, 1)
        }
        other => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("vless address type {other}"),
            ))
        }
    };
    Ok(atyp_idx + 1 + head_extra + addr_len)
}

/// Encodes one VLESS UDP-over-TCP packet: `length(2,BE) + port(2,BE) + atyp + addr + payload`.
pub fn encode_udp_packet(target: &SocksAddr, payload: &[u8]) -> Vec<u8> {
    let addr = crate::shadow::encode_target(target); // atyp + addr + port(BE)
                                                     // VLESS puts the port before the address; drop the port tail from the encoded address.
    let atyp_addr = &addr[..addr.len() - 2];
    let mut body = Vec::with_capacity(2 + atyp_addr.len() + payload.len());
    body.extend_from_slice(&target.port().to_be_bytes());
    body.extend_from_slice(atyp_addr);
    body.extend_from_slice(payload);
    let mut out = Vec::with_capacity(2 + body.len());
    out.extend_from_slice(&(body.len() as u16).to_be_bytes());
    out.extend_from_slice(&body);
    out
}

/// Decodes one VLESS UDP-over-TCP packet from a length-prefixed buffer.
pub fn decode_udp_packet(buf: &[u8]) -> io::Result<(SocksAddr, &[u8])> {
    if buf.len() < 2 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "short vless udp packet",
        ));
    }
    let len = u16::from_be_bytes([buf[0], buf[1]]) as usize;
    if buf.len() < 2 + len || len < 3 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "truncated vless udp packet",
        ));
    }
    let body = &buf[2..2 + len];
    let port = u16::from_be_bytes([body[0], body[1]]);
    let atyp = body[2];
    // body = port(2) + atyp(1) + addr + payload
    let addr_len = match atyp {
        1 => 4,
        4 => 16,
        3 => {
            if body.len() < 4 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "short vless domain udp",
                ));
            }
            1 + body[3] as usize
        }
        other => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("vless udp address type {other}"),
            ))
        }
    };
    let addr_field_end = 3 + addr_len; // index just after atyp + addr
    if body.len() < addr_field_end {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "truncated vless udp address",
        ));
    }
    // Build a SOCKS-style atyp+addr+port buffer for decode_target.
    let mut encoded = Vec::with_capacity(addr_field_end + 2);
    encoded.extend_from_slice(&body[2..addr_field_end]);
    encoded.extend_from_slice(&port.to_be_bytes());
    let target = crate::shadow::decode_target(&encoded)?;
    Ok((target, &body[addr_field_end..]))
}

fn is_version_flow(flow: Option<&str>) -> Result<bool, &'static str> {
    match flow {
        None | Some("") => Ok(false),
        Some("xtls-rprx-vision") => Ok(true),
        Some(_) => Err("unknown vless flow"),
    }
}

#[derive(Debug, Clone)]
pub struct VlessRealityOptions {
    pub public_key: String,
    pub short_id: Option<String>,
    pub fingerprint: Option<String>,
}

pub struct VlessOutbound {
    tag: String,
    server: SocksAddr,
    uuid: [u8; 16],
    server_name: Option<String>,
    insecure: bool,
    alpn: Vec<String>,
    vision: bool,
    xudp: bool,
    reality: Option<VlessRealityOptions>,
    dialer: Arc<dyn Dialer>,
    timeout: Duration,
    ws: Option<crate::transport::WsConfig>,
    http_upgrade: Option<crate::transport::HttpUpgradeConfig>,
    http: Option<crate::transport::HttpConfig>,
    grpc: Option<crate::grpc::GrpcConfig>,
    http2: Option<crate::http2::Http2Config>,
    quic: Option<Arc<crate::quic::QuicClient>>,
}

impl VlessOutbound {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        tag: impl Into<String>,
        server: SocksAddr,
        uuid: [u8; 16],
        server_name: Option<String>,
        insecure: bool,
        alpn: Vec<String>,
        timeout: Duration,
        flow: Option<&str>,
    ) -> Result<Self, String> {
        let vision = is_version_flow(flow)?;
        Ok(Self {
            tag: tag.into(),
            server,
            uuid,
            server_name,
            insecure,
            alpn,
            vision,
            xudp: false,
            reality: None,
            dialer: DirectDialer::new("vless-out", timeout),
            timeout,
            ws: None,
            http_upgrade: None,
            http: None,
            grpc: None,
            http2: None,
            quic: None,
        })
    }

    pub fn with_reality(mut self, reality: Option<VlessRealityOptions>) -> Self {
        self.reality = reality;
        self
    }

    pub fn with_xudp(mut self, enabled: bool) -> Self {
        self.xudp = enabled;
        self
    }

    fn clear_transports(&mut self) {
        self.ws = None;
        self.http_upgrade = None;
        self.http = None;
        self.grpc = None;
        self.http2 = None;
        self.quic = None;
    }

    /// Scopes this outbound's own server-domain resolution to the proxy-server nameserver.
    pub fn with_resolver(mut self, resolver: Option<Arc<dyn DomainResolver>>) -> Self {
        match resolver {
            Some(resolver) => {
                self.dialer = DirectDialer::new_with_resolver("vless-out", self.timeout, resolver);
            }
            // No profile nameserver: fail closed instead of leaking the node domain to the
            // system resolver (cross-profile leakage / possible proxy loop).
            None => {
                self.dialer = DirectDialer::new_strict("vless-out", self.timeout);
            }
        }
        self
    }

    /// Enables the WebSocket transport (RFC 6455) layered on top of TLS.
    pub fn with_ws(mut self, config: crate::transport::WsConfig) -> Self {
        self.clear_transports();
        self.ws = Some(config);
        self
    }

    /// Enables the V2Ray HTTP Upgrade transport layered on top of TLS.
    pub fn with_http_upgrade(mut self, config: crate::transport::HttpUpgradeConfig) -> Self {
        self.clear_transports();
        self.http_upgrade = Some(config);
        self
    }

    /// Enables the V2Ray HTTP transport (HTTP/1.1 streaming) layered on top of TLS.
    pub fn with_http(mut self, config: crate::transport::HttpConfig) -> Self {
        self.clear_transports();
        self.http = Some(config);
        self
    }

    /// Enables the VLESS gRPC transport layered on top of HTTP/2 (TLS ALPN `h2`).
    pub fn with_grpc(mut self, config: crate::grpc::GrpcConfig) -> Self {
        self.clear_transports();
        self.grpc = Some(config);
        self
    }

    /// Enables the HTTP/2 CONNECT transport (TLS ALPN `h2`).
    pub fn with_http2(mut self, config: crate::http2::Http2Config) -> Self {
        self.clear_transports();
        self.http2 = Some(config);
        self
    }

    /// Enables the QUIC transport (sing-box `v2rayquic`). QUIC owns its UDP socket and TLS 1.3,
    /// so it replaces the TCP+TLS transport entirely.
    pub fn with_quic(mut self, client: Arc<crate::quic::QuicClient>) -> Self {
        self.clear_transports();
        self.quic = Some(client);
        self
    }
}

/// A VLESS UDP-over-TCP session: the CMD_UDP stream carries length-prefixed UDP packets.
struct VlessUdpSession {
    stream: tokio::sync::Mutex<Box<dyn OutboundStream>>,
}

#[async_trait]
impl anovex_route::outbound::OutboundUdp for VlessUdpSession {
    async fn send_to(&self, data: &[u8], target: &SocksAddr) -> Result<(), OutboundError> {
        let packet = encode_udp_packet(target, data);
        let mut s = self.stream.lock().await;
        s.write_all(&packet).await.map_err(OutboundError::Io)?;
        s.flush().await.map_err(OutboundError::Io)?;
        Ok(())
    }

    async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, SocksAddr), OutboundError> {
        let mut s = self.stream.lock().await;
        let mut len_bytes = [0u8; 2];
        s.read_exact(&mut len_bytes)
            .await
            .map_err(OutboundError::Io)?;
        let len = u16::from_be_bytes(len_bytes) as usize;
        if !(3..=64 * 1024).contains(&len) {
            return Err(OutboundError::Invalid(
                "invalid vless udp packet length".into(),
            ));
        }
        let mut body = vec![0u8; len];
        s.read_exact(&mut body).await.map_err(OutboundError::Io)?;
        let mut full = Vec::with_capacity(2 + len);
        full.extend_from_slice(&len_bytes);
        full.extend_from_slice(&body);
        let (target, payload) = decode_udp_packet(&full)
            .map_err(|e| OutboundError::Invalid(format!("vless udp decode: {e}")))?;
        let take = buf.len().min(payload.len());
        buf[..take].copy_from_slice(&payload[..take]);
        Ok((take, target))
    }
}

#[async_trait]
impl Outbound for VlessOutbound {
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
        let socks_target = match (&target.addr, &target.domain) {
            (_, Some(domain)) => SocksAddr::Domain(domain.clone(), target.port),
            (Some(addr), None) => SocksAddr::Ip(addr.ip(), target.port),
            (None, None) => return Err(OutboundError::Invalid("vless needs a destination".into())),
        };
        let mut stream = self.open_transport().await?;
        let req = build_request_with_flow(&self.uuid, CMD_CONNECT, &socks_target, self.vision);
        stream.write_all(&req).await.map_err(OutboundError::Io)?;
        stream.flush().await.map_err(OutboundError::Io)?;
        read_response_header(&mut stream).await?;
        if self.vision {
            return Ok(Box::new(VisionStream::new(stream, self.uuid)));
        }
        Ok(stream)
    }

    async fn connect_udp_session(
        &self,
    ) -> Result<Box<dyn anovex_route::outbound::OutboundUdp>, OutboundError> {
        let mut stream = self.open_transport().await?;
        let placeholder = SocksAddr::unspecified_v4(0);
        if self.xudp {
            let req = build_request_with_flow(&self.uuid, CMD_MUX, &placeholder, false);
            stream.write_all(&req).await.map_err(OutboundError::Io)?;
            stream.flush().await.map_err(OutboundError::Io)?;
            read_response_header(&mut stream).await?;
            return Ok(Box::new(VlessXudpSession::new(stream)));
        }
        // CMD_UDP carries an unspecified placeholder target; each datagram carries its own.
        exchange_header(&mut stream, &self.uuid, CMD_UDP, &placeholder).await?;
        Ok(Box::new(VlessUdpSession {
            stream: tokio::sync::Mutex::new(stream),
        }))
    }
}

impl VlessOutbound {
    /// Opens the transport beneath the VLESS header: QUIC stream when configured, otherwise
    /// TCP dial → TLS → optional HTTP-based upgrade transport.
    async fn open_transport(&self) -> Result<Box<dyn OutboundStream>, OutboundError> {
        if let Some(quic) = &self.quic {
            return quic.dial().await;
        }
        let stream = tokio::time::timeout(self.timeout, self.dialer.dial_tcp(&self.server))
            .await
            .map_err(|_| {
                OutboundError::Io(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "vless dial timeout",
                ))
            })?
            .map_err(OutboundError::Io)?;

        let name = self
            .server_name
            .clone()
            .unwrap_or_else(|| self.server.host_string());
        let alpn = if self.grpc.is_some() || self.http2.is_some() {
            vec!["h2".to_string()]
        } else {
            self.alpn.clone()
        };
        if let Some(reality) = &self.reality {
            let reality_stream = tokio::time::timeout(
                self.timeout,
                crate::reality::connect_xray_reality(
                    stream,
                    &name,
                    &reality.public_key,
                    reality.short_id.as_deref(),
                    reality.fingerprint.as_deref(),
                    alpn,
                ),
            )
            .await
            .map_err(|_| {
                OutboundError::Io(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "vless REALITY handshake timeout",
                ))
            })?
            .map_err(|e| OutboundError::Io(io::Error::other(format!("vless REALITY: {e}"))))?;
            return Ok(Box::new(reality_stream));
        }
        let config = anovex_dns::tls_client::client_config(&TlsClientOptions {
            alpn,
            insecure: self.insecure,
            ..Default::default()
        })
        .map_err(|e| OutboundError::Invalid(format!("vless TLS setup: {e}")))?;
        let connector = tokio_rustls::TlsConnector::from(config);
        let server_name = anovex_dns::tls_client::server_name(&name)
            .map_err(|e| OutboundError::Invalid(format!("vless SNI: {e}")))?;
        let tls = connector.connect(server_name, stream).await.map_err(|e| {
            OutboundError::Io(io::Error::other(format!("vless TLS handshake: {e}")))
        })?;

        if let Some(grpc) = &self.grpc {
            let service = if grpc.service_name.is_empty() {
                "GunService"
            } else {
                &grpc.service_name
            };
            let stream = crate::grpc::client_request(tls, service)
                .await
                .map_err(|e| OutboundError::Io(io::Error::other(format!("vless grpc: {e}"))))?;
            return Ok(stream);
        }
        if let Some(h2) = &self.http2 {
            let config = crate::http2::Http2Config {
                path: h2.normalized_path().to_string(),
                host: h2
                    .host
                    .clone()
                    .or_else(|| Some(host_from_server_addr(&self.server))),
            };
            let stream = crate::http2::client_request(tls, &config)
                .await
                .map_err(|e| OutboundError::Io(io::Error::other(format!("vless http2: {e}"))))?;
            return Ok(stream);
        }
        if let Some(http) = &self.http {
            let host = http
                .host
                .clone()
                .unwrap_or_else(|| host_from_server_addr(&self.server));
            let stream = crate::transport::http_client_handshake(
                tls,
                &http.path,
                &host,
                &http.headers,
                http.host.as_deref(),
                http.method.as_deref(),
            )
            .await
            .map_err(|e| {
                OutboundError::Io(io::Error::other(format!("vless http transport: {e}")))
            })?;
            return Ok(Box::new(stream));
        }
        if let Some(ws) = &self.ws {
            let host = ws
                .host
                .clone()
                .unwrap_or_else(|| host_from_server_addr(&self.server));
            let stream = crate::transport::client_handshake(tls, &ws.path, &host, &ws.headers)
                .await
                .map_err(|e| {
                    OutboundError::Io(io::Error::other(format!("vless WS handshake: {e}")))
                })?;
            return Ok(Box::new(stream));
        }
        if let Some(hu) = &self.http_upgrade {
            let host = hu
                .host
                .clone()
                .unwrap_or_else(|| host_from_server_addr(&self.server));
            let stream = crate::transport::httpupgrade_client_handshake(
                tls,
                &hu.path,
                &host,
                &hu.headers,
                hu.host.as_deref(),
            )
            .await
            .map_err(|e| {
                OutboundError::Io(io::Error::other(format!(
                    "vless httpupgrade handshake: {e}"
                )))
            })?;
            return Ok(Box::new(stream));
        }
        Ok(Box::new(tls))
    }
}

fn host_from_server_addr(server: &SocksAddr) -> String {
    match server {
        SocksAddr::Domain(domain, _) => domain.clone(),
        SocksAddr::Ip(ip, _) => ip.to_string(),
    }
}

/// Writes the VLESS request and validates the response envelope over an already established
/// (optionally WS-wrapped) stream.
async fn exchange_header<S>(
    stream: &mut S,
    uuid: &[u8; 16],
    cmd: u8,
    target: &SocksAddr,
) -> Result<(), OutboundError>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    stream
        .write_all(&build_request(uuid, cmd, target))
        .await
        .map_err(OutboundError::Io)?;
    stream.flush().await.map_err(OutboundError::Io)?;
    read_response_header(stream).await
}

/// Reads the VLESS response envelope `[version][addon_len][addons...]`.
///
/// Xray (and this project's inbound) writes this envelope for *every* command, including
/// CONNECT and MUX. Leaving it unread makes the first two payload bytes appear as `00 00`,
/// corrupting every tunnel.
async fn read_response_header<S>(stream: &mut S) -> Result<(), OutboundError>
where
    S: tokio::io::AsyncRead + Unpin,
{
    let mut response = [0u8; 2];
    tokio::time::timeout(Duration::from_secs(10), stream.read_exact(&mut response))
        .await
        .map_err(|_| OutboundError::Invalid("vless response header timed out".into()))?
        .map_err(OutboundError::Io)?;
    if response[0] != 0 {
        return Err(OutboundError::Invalid("vless version mismatch".into()));
    }
    if response[1] > 0 {
        let mut addons = vec![0u8; response[1] as usize];
        stream
            .read_exact(&mut addons)
            .await
            .map_err(OutboundError::Io)?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// XTLS-RPRX-Vision stream wrapper & XUDP multiplexing (CMD_MUX = 0x02)
// ---------------------------------------------------------------------------

const VISION_CONTINUE: u8 = 0x00;
const VISION_END: u8 = 0x01;
const VISION_DIRECT: u8 = 0x02;

struct VisionStream {
    inner: Box<dyn OutboundStream>,
    uuid: [u8; 16],
    read_direct: bool,
    read_resp_header: bool,
    read_uuid_seen: bool,
    write_direct: bool,
    write_uuid_sent: bool,
    in_buf: Vec<u8>,
    plain: Vec<u8>,
    pos: usize,
    out: Vec<u8>,
    write_pending: Option<usize>,
    pending_direct: bool,
}

impl VisionStream {
    fn new(inner: Box<dyn OutboundStream>, uuid: [u8; 16]) -> Self {
        Self {
            inner,
            uuid,
            read_direct: false,
            read_resp_header: false,
            read_uuid_seen: false,
            write_direct: false,
            write_uuid_sent: false,
            in_buf: Vec::new(),
            plain: Vec::new(),
            pos: 0,
            out: Vec::new(),
            write_pending: None,
            pending_direct: false,
        }
    }
}

impl tokio::io::AsyncRead for VisionStream {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        loop {
            if this.pos < this.plain.len() {
                let take = (this.plain.len() - this.pos).min(buf.remaining());
                buf.put_slice(&this.plain[this.pos..this.pos + take]);
                this.pos += take;
                if this.pos == this.plain.len() {
                    this.plain.clear();
                    this.pos = 0;
                }
                return std::task::Poll::Ready(Ok(()));
            }
            if this.read_direct {
                if !this.in_buf.is_empty() {
                    let take = this.in_buf.len().min(buf.remaining());
                    buf.put_slice(&this.in_buf[..take]);
                    this.in_buf.drain(..take);
                    return std::task::Poll::Ready(Ok(()));
                }
                return std::pin::Pin::new(&mut this.inner).poll_read(cx, buf);
            }
            if !this.read_resp_header && this.in_buf.len() >= 2 {
                let addons = this.in_buf[1] as usize;
                if this.in_buf.len() >= 2 + addons {
                    this.in_buf.drain(..2 + addons);
                    this.read_resp_header = true;
                }
            }
            if this.read_resp_header {
                let mut offset = 0;
                if !this.read_uuid_seen {
                    if this.in_buf.len() >= 16 {
                        offset = 16;
                    } else {
                        offset = usize::MAX;
                    }
                }
                if offset != usize::MAX && this.in_buf.len() >= offset + 5 {
                    let cmd = this.in_buf[offset];
                    let content_len =
                        u16::from_be_bytes([this.in_buf[offset + 1], this.in_buf[offset + 2]])
                            as usize;
                    let pad_len =
                        u16::from_be_bytes([this.in_buf[offset + 3], this.in_buf[offset + 4]])
                            as usize;
                    let total = offset + 5 + content_len + pad_len;
                    if this.in_buf.len() >= total {
                        this.read_uuid_seen = true;
                        let content = this.in_buf[offset + 5..offset + 5 + content_len].to_vec();
                        this.in_buf.drain(..total);
                        if cmd == VISION_DIRECT || cmd == VISION_END {
                            this.read_direct = true;
                        }
                        if !content.is_empty() {
                            this.plain = content;
                            this.pos = 0;
                            continue;
                        }
                        continue;
                    }
                }
            }
            let mut tmp = [0u8; 4096];
            let mut rb = tokio::io::ReadBuf::new(&mut tmp);
            match std::pin::Pin::new(&mut this.inner).poll_read(cx, &mut rb)? {
                std::task::Poll::Pending => return std::task::Poll::Pending,
                std::task::Poll::Ready(()) => {}
            }
            let n = rb.filled().len();
            if n == 0 {
                return std::task::Poll::Ready(Ok(()));
            }
            this.in_buf.extend_from_slice(&tmp[..n]);
        }
    }
}

impl tokio::io::AsyncWrite for VisionStream {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        let this = self.as_mut().get_mut();
        // Finish a frame left over from a previous Pending write before starting another.
        if !this.out.is_empty() {
            loop {
                match std::pin::Pin::new(&mut this.inner).poll_write(cx, &this.out) {
                    std::task::Poll::Pending => return std::task::Poll::Pending,
                    std::task::Poll::Ready(Err(e)) => return std::task::Poll::Ready(Err(e)),
                    std::task::Poll::Ready(Ok(0)) => {
                        return std::task::Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::WriteZero,
                            "vision stream closed",
                        )))
                    }
                    std::task::Poll::Ready(Ok(n)) => {
                        this.out.drain(..n);
                        if this.out.is_empty() {
                            if this.pending_direct {
                                this.write_direct = true;
                                this.pending_direct = false;
                            }
                            return std::task::Poll::Ready(Ok(this
                                .write_pending
                                .take()
                                .unwrap_or(0)));
                        }
                    }
                }
            }
        }
        if this.write_direct {
            return std::pin::Pin::new(&mut this.inner).poll_write(cx, buf);
        }
        let chunk = buf.len().min(u16::MAX as usize);
        let is_tls_appdata = chunk >= 5 && buf[0] == 0x17 && buf[1] == 0x03 && buf[2] == 0x03;
        let cmd = if is_tls_appdata {
            VISION_DIRECT
        } else {
            VISION_CONTINUE
        };
        if !this.write_uuid_sent {
            this.out.extend_from_slice(&this.uuid);
            this.write_uuid_sent = true;
        }
        this.out.push(cmd);
        this.out.extend_from_slice(&(chunk as u16).to_be_bytes());
        this.out.extend_from_slice(&0u16.to_be_bytes());
        this.out.extend_from_slice(&buf[..chunk]);
        this.write_pending = Some(chunk);
        this.pending_direct = is_tls_appdata;
        loop {
            match std::pin::Pin::new(&mut this.inner).poll_write(cx, &this.out) {
                std::task::Poll::Pending => return std::task::Poll::Pending,
                std::task::Poll::Ready(Err(e)) => return std::task::Poll::Ready(Err(e)),
                std::task::Poll::Ready(Ok(0)) => {
                    return std::task::Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "vision stream closed",
                    )))
                }
                std::task::Poll::Ready(Ok(n)) => {
                    this.out.drain(..n);
                    if this.out.is_empty() {
                        if this.pending_direct {
                            this.write_direct = true;
                            this.pending_direct = false;
                        }
                        this.write_pending = None;
                        return std::task::Poll::Ready(Ok(chunk));
                    }
                }
            }
        }
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

const MUX_STATUS_NEW: u8 = 0x01;
const MUX_STATUS_KEEP: u8 = 0x02;
const MUX_OPT_DATA: u8 = 0x01;
const MUX_NET_UDP: u8 = 0x02;

pub fn encode_xudp_frame(
    session_id: u16,
    is_new: bool,
    target: &SocksAddr,
    payload: &[u8],
) -> Vec<u8> {
    let mut meta = Vec::with_capacity(32);
    meta.extend_from_slice(&session_id.to_be_bytes());
    meta.push(if is_new {
        MUX_STATUS_NEW
    } else {
        MUX_STATUS_KEEP
    });
    meta.push(MUX_OPT_DATA);
    if is_new {
        meta.push(MUX_NET_UDP);
        meta.extend_from_slice(&target.port().to_be_bytes());
        let addr = crate::shadow::encode_target(target);
        meta.extend_from_slice(&addr[..addr.len() - 2]);
    }
    let mut out = Vec::with_capacity(2 + meta.len() + 2 + payload.len());
    out.extend_from_slice(&(meta.len() as u16).to_be_bytes());
    out.extend_from_slice(&meta);
    out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    out.extend_from_slice(payload);
    out
}

struct VlessXudpSession {
    stream: tokio::sync::Mutex<Box<dyn OutboundStream>>,
    sessions: tokio::sync::Mutex<std::collections::HashMap<SocksAddr, u16>>,
    id_to_target: tokio::sync::Mutex<std::collections::HashMap<u16, SocksAddr>>,
    next_id: std::sync::atomic::AtomicU16,
}

impl VlessXudpSession {
    fn new(stream: Box<dyn OutboundStream>) -> Self {
        Self {
            stream: tokio::sync::Mutex::new(stream),
            sessions: tokio::sync::Mutex::new(std::collections::HashMap::new()),
            id_to_target: tokio::sync::Mutex::new(std::collections::HashMap::new()),
            next_id: std::sync::atomic::AtomicU16::new(1),
        }
    }
}

#[async_trait]
impl anovex_route::outbound::OutboundUdp for VlessXudpSession {
    async fn send_to(&self, data: &[u8], target: &SocksAddr) -> Result<(), OutboundError> {
        let (sid, is_new) = {
            let mut map = self.sessions.lock().await;
            if let Some(&id) = map.get(target) {
                (id, false)
            } else {
                let id = self
                    .next_id
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                map.insert(target.clone(), id);
                self.id_to_target.lock().await.insert(id, target.clone());
                (id, true)
            }
        };
        let frame = encode_xudp_frame(sid, is_new, target, data);
        let mut s = self.stream.lock().await;
        s.write_all(&frame).await.map_err(OutboundError::Io)?;
        s.flush().await.map_err(OutboundError::Io)?;
        Ok(())
    }

    async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, SocksAddr), OutboundError> {
        let mut s = self.stream.lock().await;
        let mut len_buf = [0u8; 2];
        s.read_exact(&mut len_buf)
            .await
            .map_err(OutboundError::Io)?;
        let meta_len = u16::from_be_bytes(len_buf) as usize;
        let mut meta = vec![0u8; meta_len];
        s.read_exact(&mut meta).await.map_err(OutboundError::Io)?;
        if meta.len() < 4 {
            return Err(OutboundError::Invalid("xudp short metadata".into()));
        }
        let sid = u16::from_be_bytes([meta[0], meta[1]]);
        let opt = meta[3];
        let payload = if opt & MUX_OPT_DATA != 0 {
            let mut plen_buf = [0u8; 2];
            s.read_exact(&mut plen_buf)
                .await
                .map_err(OutboundError::Io)?;
            let plen = u16::from_be_bytes(plen_buf) as usize;
            let mut p = vec![0u8; plen];
            s.read_exact(&mut p).await.map_err(OutboundError::Io)?;
            p
        } else {
            Vec::new()
        };
        let target = self
            .id_to_target
            .lock()
            .await
            .get(&sid)
            .cloned()
            .unwrap_or_else(|| SocksAddr::unspecified_v4(0));
        let take = buf.len().min(payload.len());
        buf[..take].copy_from_slice(&payload[..take]);
        Ok((take, target))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uuid_parses_and_rejects_garbage() {
        let uuid = parse_uuid("00000000-0000-0000-0000-000000000000").unwrap();
        assert_eq!(uuid, [0u8; 16]);
        assert!(parse_uuid("nope").is_err());
    }

    #[test]
    fn request_round_trips() {
        let uuid = parse_uuid("9d1f6c1e-4a3b-4c2d-8e7f-1234567890ab").unwrap();
        let target = SocksAddr::Domain("example.com".into(), 8443);
        let buf = build_request(&uuid, CMD_CONNECT, &target);
        assert_eq!(buf.len(), header_length(&buf).unwrap());
        let (parsed_uuid, cmd, parsed) = parse_request(&buf).unwrap();
        assert_eq!(parsed_uuid, uuid);
        assert_eq!(cmd, CMD_CONNECT);
        assert_eq!(parsed, target);

        let ip = SocksAddr::Ip(std::net::Ipv6Addr::LOCALHOST.into(), 443);
        let buf = build_request(&uuid, CMD_CONNECT, &ip);
        assert_eq!(buf.len(), header_length(&buf).unwrap());
        assert_eq!(parse_request(&buf).unwrap().2, ip);
    }

    #[test]
    fn vision_flow_and_xudp_frame_encode() {
        assert_eq!(is_version_flow(Some("xtls-rprx-vision")), Ok(true));
        assert_eq!(is_version_flow(None), Ok(false));
        let target = SocksAddr::Domain("dns.google".into(), 53);
        let frame = encode_xudp_frame(1, true, &target, b"query");
        assert!(frame.len() > 10);
    }
}
