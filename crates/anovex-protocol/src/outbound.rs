//! Direct and block outbounds, implemented on Tokio sockets.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use anovex_common::addr::SocksAddr;
use anovex_common::net::dial_tcp;
use anovex_dns::engine::DnsEngine;
use anovex_route::outbound::{Outbound, OutboundError, OutboundKind, OutboundTarget, OutboundUdp};
use async_trait::async_trait;
use tokio::net::UdpSocket;

/// Direct UDP session: an unconnected socket that sends to arbitrary absolute targets and reports
/// the real source address of each reply.
pub struct DirectUdpSession {
    socket: UdpSocket,
    resolver: Option<Arc<DnsEngine>>,
    /// Direct-outbound `override_address`/`override_port`. The UDP session must apply the same
    /// rewrite as TCP; otherwise a TUN/transparent setup can send the rewritten target's reply
    /// straight back into the tunnel (routing loop + fd exhaustion).
    override_address: Option<IpAddr>,
    override_port: Option<u16>,
}

#[async_trait]
impl OutboundUdp for DirectUdpSession {
    async fn send_to(&self, data: &[u8], target: &SocksAddr) -> Result<(), OutboundError> {
        let mut addr = resolve_socks_addr(target, self.resolver.as_ref()).await?;
        if let Some(ip) = self.override_address {
            addr.set_ip(ip);
        }
        if let Some(port) = self.override_port {
            addr.set_port(port);
        }
        self.socket.send_to(data, addr).await?;
        Ok(())
    }

    async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, SocksAddr), OutboundError> {
        let (n, from) = self.socket.recv_from(buf).await?;
        Ok((n, SocksAddr::Ip(from.ip(), from.port())))
    }
}

/// Resolves an outbound server address using only the profile's proxy-server nameserver.
/// Literal IPs bypass resolution; a domain with no configured resolver fails closed instead of
/// falling back to the system resolver (which would leak the node domain / risk a proxy loop).
pub(crate) async fn resolve_server_scoped(
    target: &SocksAddr,
    resolver: Option<&Arc<dyn anovex_common::dial::DomainResolver>>,
) -> Result<SocketAddr, OutboundError> {
    if let Some(addr) = target.as_socket_addr() {
        return Ok(addr);
    }
    let host = target.host_string();
    let port = target.port();
    let Some(resolver) = resolver else {
        return Err(OutboundError::Resolve(format!(
            "refusing to resolve `{host}` through the system resolver: this profile has no \
             proxy-server nameserver"
        )));
    };
    let addrs = resolver
        .resolve(&host, port)
        .await
        .map_err(|e| OutboundError::Resolve(format!("resolve `{host}`: {e}")))?;
    addrs.into_iter().next().ok_or_else(|| {
        OutboundError::Resolve(format!(
            "proxy-server nameserver returned no address for `{host}`"
        ))
    })
}

/// Resolves a SocksAddr to a concrete socket address using the attached DNS engine when present.
pub(crate) async fn resolve_socks_addr(
    target: &SocksAddr,
    resolver: Option<&Arc<DnsEngine>>,
) -> Result<SocketAddr, OutboundError> {
    if let Some(addr) = target.as_socket_addr() {
        return Ok(addr);
    }
    let domain = target.host_string();
    let ob_target = OutboundTarget::domain(&domain, target.port());
    ob_target.resolve(resolver).await
}

pub struct DirectOutbound {
    tag: String,
    dns: Option<Arc<DnsEngine>>,
    override_address: Option<String>,
    override_port: Option<u16>,
    connect_timeout: Duration,
    bind_interface: Option<String>,
}

impl DirectOutbound {
    pub fn new(tag: impl Into<String>, dns: Option<Arc<DnsEngine>>) -> Self {
        Self {
            tag: tag.into(),
            dns,
            override_address: None,
            override_port: None,
            connect_timeout: Duration::from_secs(10),
            bind_interface: None,
        }
    }

    pub fn with_override(mut self, address: Option<String>, port: Option<u16>) -> Self {
        self.override_address = address;
        self.override_port = port;
        self
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.connect_timeout = timeout;
        self
    }

    pub fn with_bind_interface(mut self, interface: Option<String>) -> Self {
        self.bind_interface = interface;
        self
    }

    pub fn dns(&self) -> Option<&Arc<DnsEngine>> {
        self.dns.as_ref()
    }

    fn apply_override(&self, addr: SocketAddr) -> SocketAddr {
        let ip = match &self.override_address {
            Some(raw) => raw.parse::<IpAddr>().ok(),
            None => None,
        };
        let port = self.override_port.unwrap_or_else(|| addr.port());
        SocketAddr::new(ip.unwrap_or_else(|| addr.ip()), port)
    }
}

#[async_trait]
impl Outbound for DirectOutbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn kind(&self) -> OutboundKind {
        OutboundKind::Direct
    }

    async fn connect(
        &self,
        target: &OutboundTarget,
    ) -> Result<Box<dyn anovex_route::outbound::OutboundStream>, OutboundError> {
        let addr = self.apply_override(target.resolve(self.dns.as_ref()).await?);
        if self.bind_interface.is_some() {
            tracing::debug!(interface = ?self.bind_interface, "bind_interface is not applied yet (needs SO_BINDTODEVICE); dialing normally");
        }
        Ok(Box::new(dial_tcp(addr, self.connect_timeout, None).await?))
    }

    async fn connect_udp(&self, target: &OutboundTarget) -> Result<UdpSocket, OutboundError> {
        let addr = self.apply_override(target.resolve(self.dns.as_ref()).await?);
        let bind = match addr {
            SocketAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
            SocketAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
        };
        let socket = UdpSocket::bind(bind).await?;
        socket.connect(addr).await?;
        Ok(socket)
    }

    async fn connect_udp_session(&self) -> Result<Box<dyn OutboundUdp>, OutboundError> {
        let socket = UdpSocket::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)).await?;
        Ok(Box::new(DirectUdpSession {
            socket,
            resolver: self.dns.clone(),
            override_address: self
                .override_address
                .as_deref()
                .and_then(|raw| raw.parse::<IpAddr>().ok()),
            override_port: self.override_port,
        }))
    }
}

pub struct BlockOutbound {
    tag: String,
}

impl BlockOutbound {
    pub fn new(tag: impl Into<String>) -> Self {
        Self { tag: tag.into() }
    }
}

#[async_trait]
impl Outbound for BlockOutbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn kind(&self) -> OutboundKind {
        OutboundKind::Block
    }

    async fn connect(
        &self,
        target: &OutboundTarget,
    ) -> Result<Box<dyn anovex_route::outbound::OutboundStream>, OutboundError> {
        tracing::debug!(target = %target.display(), "blocked by outbound");
        Err(OutboundError::Blocked)
    }

    async fn connect_udp(&self, _target: &OutboundTarget) -> Result<UdpSocket, OutboundError> {
        Err(OutboundError::Blocked)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn direct_udp_session_applies_override() {
        let receiver = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let target = receiver.local_addr().unwrap();
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let session = DirectUdpSession {
            socket,
            resolver: None,
            override_address: Some(target.ip()),
            override_port: Some(target.port()),
        };
        session
            .send_to(
                b"override",
                &SocksAddr::new_ip("192.0.2.1".parse().unwrap(), 9),
            )
            .await
            .unwrap();
        let mut buf = [0u8; 16];
        let (n, _) = tokio::time::timeout(Duration::from_secs(2), receiver.recv_from(&mut buf))
            .await
            .expect("override datagram must arrive")
            .unwrap();
        assert_eq!(&buf[..n], b"override");
    }
}
