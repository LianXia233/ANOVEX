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
pub const CMD_UDP: u8 = 0x03;

pub fn parse_uuid(input: &str) -> io::Result<[u8; 16]> {
    uuid::Uuid::parse_str(input)
        .map(|u| *u.as_bytes())
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("invalid uuid: {e}")))
}

pub fn build_request(uuid: &[u8; 16], cmd: u8, target: &SocksAddr) -> Vec<u8> {
    let mut buf = Vec::with_capacity(32);
    buf.push(0); // version
    buf.extend_from_slice(uuid);
    buf.push(0); // addons length
    buf.push(cmd);
    buf.extend_from_slice(&target.port().to_be_bytes());
    let encoded = crate::shadow::encode_target(target);
    // `encode_target` carries the port too; VLESS puts it before the address, so drop the tail.
    buf.extend_from_slice(&encoded[..encoded.len() - 2]);
    buf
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

fn is_version_flow(flow: Option<&str>) -> Result<(), &'static str> {
    match flow {
        None | Some("") => Ok(()),
        Some("xtls-rprx-vision") => {
            Err("flow `xtls-rprx-vision` requires TLS-in-TLS splicing and is not implemented yet")
        }
        Some(_) => Err("unknown vless flow"),
    }
}

pub struct VlessOutbound {
    tag: String,
    server: SocksAddr,
    uuid: [u8; 16],
    server_name: Option<String>,
    insecure: bool,
    alpn: Vec<String>,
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
        is_version_flow(flow)?;
        Ok(Self {
            tag: tag.into(),
            server,
            uuid,
            server_name,
            insecure,
            alpn,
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
        if let Some(resolver) = resolver {
            self.dialer = DirectDialer::new_with_resolver("vless-out", self.timeout, resolver);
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
        exchange_header(&mut stream, &self.uuid, CMD_CONNECT, &socks_target).await?;
        Ok(stream)
    }

    async fn connect_udp_session(
        &self,
    ) -> Result<Box<dyn anovex_route::outbound::OutboundUdp>, OutboundError> {
        let mut stream = self.open_transport().await?;
        // CMD_UDP carries an unspecified placeholder target; each datagram carries its own.
        let placeholder = SocksAddr::unspecified_v4(0);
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
    fn vision_flow_is_rejected_explicitly() {
        assert!(is_version_flow(Some("xtls-rprx-vision")).is_err());
        assert!(is_version_flow(None).is_ok());
    }
}
