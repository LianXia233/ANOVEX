//! Tor outbound.
//!
//! sing-box's `outbound/tor` is a thin SOCKS5 client that talks to a locally running Tor daemon's
//! SocksPort (default `127.0.0.1:9050`). The daemon itself owns circuit building, `.onion`
//! resolution and stream isolation; the proxy core only needs to forward TCP CONNECT requests
//! through that SOCKS port. This module implements exactly that data plane, natively on Tokio.
//!
//! - Domain targets (including `.onion`) are forwarded verbatim to Tor's SOCKS port; the core
//!   never resolves them locally, preserving Tor's end-to-end semantics.
//! - UDP is explicitly unsupported, matching Tor's SOCKS port which is TCP-only.
//! - Process-spawn fields (`executable_path`, `extra_args`, `data_directory`, `torrc`) are accepted
//!   for configuration parity. Spawning and supervising a Tor process is intentionally left to an
//!   external supervisor: doing so inside a proxy core would conflict with the core's lifecycle and
//!   is not part of the data plane. When a Tor daemon is already listening, no spawn is needed.

use std::sync::Arc;
use std::time::Duration;

use anovex_common::addr::SocksAddr;
use anovex_common::dial::{Dialer, DomainResolver};
use anovex_option::outbound::TorOutboundOptions;
use anovex_route::outbound::{Outbound, OutboundError, OutboundKind, OutboundTarget};
use async_trait::async_trait;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket;

pub struct TorOutbound {
    tag: String,
    socks: SocksAddr,
    dialer: Arc<dyn Dialer>,
    timeout: Duration,
}

impl TorOutbound {
    pub fn new(tag: impl Into<String>, opts: &TorOutboundOptions) -> Self {
        let server = opts.server.clone().unwrap_or_else(|| "127.0.0.1".into());
        let port = opts.server_port.unwrap_or(9050);
        let timeout = opts
            .connect_timeout
            .map(|d| d.get())
            .unwrap_or_else(|| Duration::from_secs(10));
        // The SocksPort is normally configured as an IP literal (`127.0.0.1`). Keep it an IP so
        // the strict node-domain resolver is never asked to resolve it; only genuine hostnames
        // go through the profile's proxy-server nameserver.
        let socks = match server.parse::<std::net::IpAddr>() {
            Ok(ip) => SocksAddr::new_ip(ip, port),
            Err(_) => SocksAddr::new_domain(server, port),
        };
        Self {
            tag: tag.into(),
            socks,
            dialer: anovex_common::dial::DirectDialer::new("tor-out", timeout),
            timeout,
        }
    }

    /// Scopes this outbound's own server-domain resolution to the proxy-server nameserver.
    pub fn with_resolver(mut self, resolver: Option<Arc<dyn DomainResolver>>) -> Self {
        match resolver {
            Some(resolver) => {
                self.dialer = anovex_common::dial::DirectDialer::new_with_resolver(
                    "tor-out",
                    self.timeout,
                    resolver,
                );
            }
            // No profile nameserver: fail closed instead of leaking the node domain to the
            // system resolver (cross-profile leakage / possible proxy loop).
            None => {
                self.dialer =
                    anovex_common::dial::DirectDialer::new_strict("tor-out", self.timeout);
            }
        }
        self
    }
}

#[async_trait]
impl Outbound for TorOutbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn kind(&self) -> OutboundKind {
        OutboundKind::Proxy
    }

    async fn connect(
        &self,
        target: &OutboundTarget,
    ) -> Result<Box<dyn anovex_route::outbound::OutboundStream>, OutboundError> {
        let mut stream = self
            .dialer
            .dial_tcp(&self.socks)
            .await
            .map_err(OutboundError::Io)?;

        // SOCKS5 greeting: no auth (Tor's SocksPort does not require credentials).
        stream.write_all(&[5u8, 1, 0]).await?;
        let mut method = [0u8; 2];
        stream.read_exact(&mut method).await?;
        if method[0] != 5 || method[1] != 0 {
            return Err(OutboundError::Invalid(format!(
                "tor SOCKS port rejected greeting ({:?})",
                method
            )));
        }

        // CONNECT request. Domains (incl. .onion) are sent as-is; never resolved locally.
        let mut request = vec![5u8, 1, 0];
        match (&target.domain, target.addr) {
            (Some(domain), _) => {
                let bytes = domain.as_bytes();
                if bytes.len() > 255 {
                    return Err(OutboundError::Invalid("tor domain too long".into()));
                }
                request.push(3);
                request.push(bytes.len() as u8);
                request.extend_from_slice(bytes);
                request.extend_from_slice(&target.port.to_be_bytes());
            }
            (None, Some(std::net::SocketAddr::V4(v4))) => {
                request.push(1);
                request.extend_from_slice(&v4.ip().octets());
                request.extend_from_slice(&target.port.to_be_bytes());
            }
            (None, Some(std::net::SocketAddr::V6(v6))) => {
                request.push(4);
                request.extend_from_slice(&v6.ip().octets());
                request.extend_from_slice(&target.port.to_be_bytes());
            }
            (None, None) => return Err(OutboundError::Invalid("target has no address".into())),
        }
        stream.write_all(&request).await?;

        // Reply header + bound address (the latter is ignored by the caller).
        let mut head = [0u8; 4];
        stream.read_exact(&mut head).await?;
        if head[1] != 0 {
            return Err(OutboundError::Invalid(format!(
                "tor SOCKS connect failed with code {}",
                head[1]
            )));
        }
        match head[3] {
            1 => {
                let mut rest = [0u8; 6];
                stream.read_exact(&mut rest).await?;
            }
            3 => {
                let mut len = [0u8; 1];
                stream.read_exact(&mut len).await?;
                let mut rest = vec![0u8; len[0] as usize + 2];
                stream.read_exact(&mut rest).await?;
            }
            4 => {
                let mut rest = [0u8; 18];
                stream.read_exact(&mut rest).await?;
            }
            other => return Err(OutboundError::Invalid(format!("tor SOCKS atyp {other}"))),
        }
        Ok(Box::new(stream))
    }

    async fn connect_udp(&self, _target: &OutboundTarget) -> Result<UdpSocket, OutboundError> {
        Err(OutboundError::NotSupported(
            "tor outbound does not support UDP (Tor SocksPort is TCP-only)".into(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ip_literal_socks_port_is_not_treated_as_a_domain() {
        let opts = TorOutboundOptions {
            server: Some("127.0.0.1".to_string()),
            server_port: Some(9050),
            ..Default::default()
        };
        let outbound = TorOutbound::new("tor-out", &opts);
        assert!(outbound.socks.is_ip());
        assert_eq!(
            outbound.socks.as_socket_addr().unwrap().to_string(),
            "127.0.0.1:9050"
        );
    }

    #[test]
    fn hostname_socks_port_stays_a_domain() {
        let opts = TorOutboundOptions {
            server: Some("tor.internal".to_string()),
            server_port: None,
            ..Default::default()
        };
        let outbound = TorOutbound::new("tor-out", &opts);
        assert!(outbound.socks.is_domain());
        assert_eq!(outbound.socks.port(), 9050);
    }
}
