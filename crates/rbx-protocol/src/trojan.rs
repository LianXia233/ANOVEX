//! Trojan outbound: TLS-wrapped proxy with a SHA-224 password header.
//!
//! Wire format of the request header (one line, then the payload):
//! `hex(SHA224(password)) CRLF CMD ATYP/ADDR/PORT CRLF`
//! CMD 0x01 = CONNECT, 0x03 = UDP ASSOCIATE. Failures are signalled by closing the TLS stream,
//! which is what clients treat as "connection refused".

use std::io;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use rbx_common::addr::SocksAddr;
use rbx_common::dial::{Dialer, DirectDialer};
use rbx_dns::tls_client::TlsClientOptions;
use rbx_route::outbound::{Outbound, OutboundError, OutboundKind, OutboundStream, OutboundTarget};
use sha2::{Digest, Sha224};
use tokio::io::AsyncWriteExt;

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
        }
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
        let config = rbx_dns::tls_client::client_config(&TlsClientOptions {
            alpn: self.alpn.clone(),
            insecure: self.insecure,
            ..Default::default()
        })
        .map_err(|e| OutboundError::Invalid(format!("trojan TLS setup: {e}")))?;
        let connector = tokio_rustls::TlsConnector::from(config);
        let server_name = rbx_dns::tls_client::server_name(&name)
            .map_err(|e| OutboundError::Invalid(format!("trojan SNI: {e}")))?;
        let mut tls = connector.connect(server_name, stream).await.map_err(|e| {
            OutboundError::Io(io::Error::other(format!("trojan TLS handshake: {e}")))
        })?;

        let header = request_header(&self.password, CMD_CONNECT, &socks_target);
        tls.write_all(&header).await.map_err(OutboundError::Io)?;
        tls.flush().await.map_err(OutboundError::Io)?;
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
