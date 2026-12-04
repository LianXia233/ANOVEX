//! Trojan outbound: TLS-wrapped proxy with a SHA-224 password header.
//!
//! Wire format of the request header (one line, then the payload):
//! `hex(SHA224(password)) CRLF CMD ATYP/ADDR/PORT CRLF`
//! CMD 0x01 = CONNECT, 0x03 = UDP ASSOCIATE. Failures are signalled by closing the TLS stream,
//! which is what clients treat as "connection refused".

use std::io;
use std::sync::Arc;
use std::time::Duration;

use anovex_common::addr::SocksAddr;
use anovex_common::dial::{Dialer, DirectDialer, DomainResolver};
use anovex_dns::tls_client::TlsClientOptions;
use anovex_route::outbound::{
    Outbound, OutboundError, OutboundKind, OutboundStream, OutboundTarget, OutboundUdp,
};
use async_trait::async_trait;
use sha2::{Digest, Sha224};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

pub const CMD_CONNECT: u8 = 0x01;
pub const CMD_UDP: u8 = 0x03;

pub fn password_hash(password: &str) -> String {
    let digest = Sha224::new().chain_update(password.as_bytes()).finalize();
    let mut out = String::with_capacity(56);
    for byte in digest {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

/// Full request header for a target, including the trailing CRLF.
pub fn request_header(password: &str, cmd: u8, target: &SocksAddr) -> Vec<u8> {
    let mut buf = Vec::with_capacity(64);
    buf.extend_from_slice(password_hash(password).as_bytes());
    buf.extend_from_slice(b"\r\n");
    buf.push(cmd);
    buf.extend_from_slice(&crate::shadow::encode_target(target));
    buf.extend_from_slice(b"\r\n");
    buf
}

/// Parses the inbound header. Returns `(cmd, target)`; the reader stops right after the CRLF.
pub fn parse_request(header: &[u8], password: &str) -> io::Result<(u8, SocksAddr)> {
    let expected = password_hash(password);
    if header.len() < expected.len() + 3 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "trojan header too short",
        ));
    }
    if !constant_time_eq(&header[..56], expected.as_bytes()) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "trojan password mismatch",
        ));
    }
    if &header[56..58] != b"\r\n" {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "trojan header missing CRLF",
        ));
    }
    let cmd = header[58];
    let target = crate::shadow::decode_target(&header[59..])?;
    Ok((cmd, target))
}

/// Encodes one Trojan UDP-over-TCP packet: `length(2,BE) + atyp+addr+port + payload + CRLF`.
/// `length` counts everything after the 2-byte length prefix, including the trailing CRLF.
pub fn encode_udp_packet(target: &SocksAddr, payload: &[u8]) -> Vec<u8> {
    let addr = crate::shadow::encode_target(target); // atyp + addr + port(BE)
    let mut body = Vec::with_capacity(addr.len() + payload.len() + 2);
    body.extend_from_slice(&addr);
    body.extend_from_slice(payload);
    body.extend_from_slice(b"\r\n");
    let mut out = Vec::with_capacity(2 + body.len());
    out.extend_from_slice(&(body.len() as u16).to_be_bytes());
    out.extend_from_slice(&body);
    out
}

/// Decodes one Trojan UDP-over-TCP packet from a length-prefixed buffer.
pub fn decode_udp_packet(buf: &[u8]) -> io::Result<(SocksAddr, &[u8])> {
    if buf.len() < 2 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "short trojan udp packet",
        ));
    }
    let len = u16::from_be_bytes([buf[0], buf[1]]) as usize;
    if len < 3 || buf.len() < 2 + len {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "truncated trojan udp packet",
        ));
    }
    let body = &buf[2..2 + len];
    if body.len() < 2 || &body[body.len() - 2..] != b"\r\n" {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "trojan udp missing CRLF",
        ));
    }
    let content = &body[..body.len() - 2];
    let target = crate::shadow::decode_target(content)?;
    let addr_len = crate::shadow::encode_target(&target).len();
    if content.len() < addr_len {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "trojan udp missing payload",
        ));
    }
    Ok((target, &content[addr_len..]))
}

/// A Trojan UDP-over-TCP session carrying length-prefixed UDP packets on a CMD_UDP stream.
struct TrojanUdpSession {
    stream: tokio::sync::Mutex<Box<dyn OutboundStream>>,
}

#[async_trait]
impl OutboundUdp for TrojanUdpSession {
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
                "invalid trojan udp packet length".into(),
            ));
        }
        let mut body = vec![0u8; len];
        s.read_exact(&mut body).await.map_err(OutboundError::Io)?;
        let mut full = Vec::with_capacity(2 + len);
        full.extend_from_slice(&len_bytes);
        full.extend_from_slice(&body);
        let (target, payload) = decode_udp_packet(&full)
            .map_err(|e| OutboundError::Invalid(format!("trojan udp decode: {e}")))?;
        let take = buf.len().min(payload.len());
        buf[..take].copy_from_slice(&payload[..take]);
        Ok((take, target))
    }
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b) {
        diff |= x ^ y;
    }
    diff == 0
}

pub struct TrojanOutbound {
    tag: String,
    server: SocksAddr,
    password: String,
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

impl TrojanOutbound {
    pub fn new(
        tag: impl Into<String>,
        server: SocksAddr,
        password: impl Into<String>,
        server_name: Option<String>,
        insecure: bool,
        alpn: Vec<String>,
        timeout: Duration,
    ) -> Self {
        Self {
            tag: tag.into(),
            server,
            password: password.into(),
            server_name,
            insecure,
            alpn,
            dialer: DirectDialer::new("trojan-out", timeout),
            timeout,
            ws: None,
            http_upgrade: None,
            http: None,
            grpc: None,
            http2: None,
            quic: None,
        }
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
                self.dialer = DirectDialer::new_with_resolver("trojan-out", self.timeout, resolver);
            }
            // No profile nameserver: fail closed instead of leaking the node domain to the
            // system resolver (cross-profile leakage / possible proxy loop).
            None => {
                self.dialer = DirectDialer::new_strict("trojan-out", self.timeout);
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

    /// Enables the V2Ray gRPC transport layered on top of HTTP/2 (TLS ALPN `h2`).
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

#[async_trait]
impl Outbound for TrojanOutbound {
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
            (None, None) => {
                return Err(OutboundError::Invalid("trojan needs a destination".into()))
            }
        };
        let mut tls = self.open_transport().await?;
        let header = request_header(&self.password, CMD_CONNECT, &socks_target);
        tls.write_all(&header).await.map_err(OutboundError::Io)?;
        tls.flush().await.map_err(OutboundError::Io)?;
        Ok(tls)
    }

    async fn connect_udp_session(&self) -> Result<Box<dyn OutboundUdp>, OutboundError> {
        let mut tls = self.open_transport().await?;
        let placeholder = SocksAddr::unspecified_v4(0);
        let header = request_header(&self.password, CMD_UDP, &placeholder);
        tls.write_all(&header).await.map_err(OutboundError::Io)?;
        tls.flush().await.map_err(OutboundError::Io)?;
        Ok(Box::new(TrojanUdpSession {
            stream: tokio::sync::Mutex::new(tls),
        }))
    }
}

impl TrojanOutbound {
    async fn open_transport(&self) -> Result<Box<dyn OutboundStream>, OutboundError> {
        if let Some(quic) = &self.quic {
            return quic.dial().await;
        }
        let stream = tokio::time::timeout(self.timeout, self.dialer.dial_tcp(&self.server))
            .await
            .map_err(|_| {
                OutboundError::Io(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "trojan dial timeout",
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
        .map_err(|e| OutboundError::Invalid(format!("trojan TLS setup: {e}")))?;
        let connector = tokio_rustls::TlsConnector::from(config);
        let server_name = anovex_dns::tls_client::server_name(&name)
            .map_err(|e| OutboundError::Invalid(format!("trojan SNI: {e}")))?;
        let tls = connector.connect(server_name, stream).await.map_err(|e| {
            OutboundError::Io(io::Error::other(format!("trojan TLS handshake: {e}")))
        })?;
        if let Some(grpc) = &self.grpc {
            let service = if grpc.service_name.is_empty() {
                "GunService"
            } else {
                &grpc.service_name
            };
            let stream = crate::grpc::client_request(tls, service)
                .await
                .map_err(|e| OutboundError::Io(io::Error::other(format!("trojan grpc: {e}"))))?;
            return Ok(stream);
        }
        if let Some(h2) = &self.http2 {
            let config = crate::http2::Http2Config {
                path: h2.normalized_path().to_string(),
                host: h2.host.clone().or_else(|| Some(self.server.host_string())),
            };
            let stream = crate::http2::client_request(tls, &config)
                .await
                .map_err(|e| OutboundError::Io(io::Error::other(format!("trojan http2: {e}"))))?;
            return Ok(stream);
        }
        if let Some(http) = &self.http {
            let host = http
                .host
                .clone()
                .unwrap_or_else(|| self.server.host_string());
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
                OutboundError::Io(io::Error::other(format!("trojan http transport: {e}")))
            })?;
            return Ok(Box::new(stream));
        }
        if let Some(ws) = &self.ws {
            let host = ws.host.clone().unwrap_or_else(|| self.server.host_string());
            let stream = crate::transport::client_handshake(tls, &ws.path, &host, &ws.headers)
                .await
                .map_err(|e| {
                    OutboundError::Io(io::Error::other(format!("trojan WS handshake: {e}")))
                })?;
            return Ok(Box::new(stream));
        }
        if let Some(hu) = &self.http_upgrade {
            let host = hu.host.clone().unwrap_or_else(|| self.server.host_string());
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
                    "trojan httpupgrade handshake: {e}"
                )))
            })?;
            return Ok(Box::new(stream));
        }
        Ok(Box::new(tls))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn password_hash_matches_reference() {
        // SHA-224("password") — stable reference value.
        assert_eq!(
            password_hash("password"),
            "d63dc919e201d7bc4c825630d2cf25fdc93d4b2f0d46706d29038d01"
        );
        assert_eq!(password_hash("password").len(), 56);
    }

    #[test]
    fn header_round_trips_for_domain_and_ip() {
        let target = SocksAddr::Domain("example.com".into(), 443);
        let header = request_header("pw", CMD_CONNECT, &target);
        let (cmd, parsed) = parse_request(&header, "pw").unwrap();
        assert_eq!(cmd, CMD_CONNECT);
        assert_eq!(parsed, target);

        let ip_target = SocksAddr::Ip(std::net::Ipv4Addr::new(1, 2, 3, 4).into(), 80);
        let header = request_header("pw", CMD_CONNECT, &ip_target);
        let (_, parsed) = parse_request(&header, "pw").unwrap();
        assert_eq!(parsed, ip_target);
    }

    #[test]
    fn wrong_password_is_rejected() {
        let header = request_header("right", CMD_CONNECT, &SocksAddr::Domain("a".into(), 1));
        assert!(parse_request(&header, "wrong").is_err());
    }
}
