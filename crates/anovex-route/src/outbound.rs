//! Outbound abstraction and shared registry types.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;

use async_trait::async_trait;
use parking_lot::RwLock;
use serde::Serialize;
use tokio::net::UdpSocket;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutboundKind {
    Direct,
    Block,
    Proxy,
    Group,
}

#[derive(Debug, Clone)]
pub struct OutboundTarget {
    /// Destination address when already known.
    pub addr: Option<SocketAddr>,
    /// Domain name when the destination is not resolved yet.
    pub domain: Option<String>,
    pub port: u16,
}

impl OutboundTarget {
    pub fn socket(addr: SocketAddr) -> Self {
        Self {
            addr: Some(addr),
            port: addr.port(),
            domain: None,
        }
    }

    pub fn domain(domain: impl Into<String>, port: u16) -> Self {
        Self {
            addr: None,
            domain: Some(domain.into()),
            port,
        }
    }

    pub fn display(&self) -> String {
        match (&self.domain, self.addr) {
            (Some(domain), _) => format!("{domain}:{}", self.port),
            (None, Some(addr)) => addr.to_string(),
            (None, None) => format!("?:{}", self.port),
        }
    }

    /// Resolves the target into a socket address, using the DNS engine when attached.
    pub async fn resolve(
        &self,
        resolver: Option<&std::sync::Arc<anovex_dns::engine::DnsEngine>>,
    ) -> Result<SocketAddr, OutboundError> {
        if let Some(addr) = self.addr {
            return Ok(addr);
        }
        let domain = self.domain.as_ref().ok_or_else(|| {
            OutboundError::Invalid("target has neither address nor domain".into())
        })?;
        let ips = match resolver {
            Some(engine) => engine
                .clone()
                .resolve(
                    domain,
                    anovex_dns::router::Strategy::PreferIpv4,
                    &anovex_dns::router::DnsQueryMeta {
                        domain: Some(domain),
                        ..Default::default()
                    },
                )
                .await
                .map_err(|e| OutboundError::Resolve(e.to_string()))?,
            None => {
                let lookup = tokio::net::lookup_host(format!("{domain}:{}", self.port))
                    .await
                    .map_err(|e| OutboundError::Resolve(e.to_string()))?;
                lookup.map(|s| s.ip()).collect()
            }
        };
        let ip = *ips
            .first()
            .ok_or_else(|| OutboundError::Resolve("no address".into()))?;
        Ok(SocketAddr::new(ip, self.port))
    }
}

/// A bidirectional stream produced by an outbound. Boxed so proxy outbounds can wrap the TCP
/// socket in their own framing (Shadowsocks, VMess, ...) while direct ones return the plain socket.
pub trait OutboundStream:
    tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static
{
    /// Downcast hook for the zero-copy relay. Direct outbounds return a plain `TcpStream`
    /// (optionally wrapped in `TrackedStream`), which the data plane can recover to run
    /// `splice(2)`; proxy/framed streams cannot, so they return `None` and fall back to
    /// `copy_bidirectional`.
    fn as_any(&self) -> &(dyn std::any::Any + 'static);
}
impl<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static> OutboundStream
    for T
{
    fn as_any(&self) -> &(dyn std::any::Any + 'static) {
        self
    }
}

#[async_trait]
pub trait Outbound: Send + Sync {
    fn tag(&self) -> &str;
    fn kind(&self) -> OutboundKind;

    /// Opens a TCP connection to the target. Direct implementation dials; proxy implementations
    /// perform their own handshake.
    async fn connect(
        &self,
        target: &OutboundTarget,
    ) -> Result<Box<dyn OutboundStream>, OutboundError>;

    /// Opens a UDP association. Outbounds without UDP support return `NotSupported`.
    async fn connect_udp(&self, _target: &OutboundTarget) -> Result<UdpSocket, OutboundError> {
        Err(OutboundError::NotSupported(format!(
            "{} does not support UDP",
            self.tag()
        )))
    }

    /// Opens a full UDP session that can carry datagrams for multiple absolute targets (proxy
    /// associations, UDP-over-TCP tunnels, ...). Unlike `connect_udp`, which exposes a bare
    /// `UdpSocket`, this abstraction lets proxy outbounds frame each datagram themselves.
    /// Default implementation reports `NotSupported` so existing outbounds stay source-compatible.
    async fn connect_udp_session(&self) -> Result<Box<dyn OutboundUdp>, OutboundError> {
        Err(OutboundError::NotSupported(format!(
            "{} does not support UDP sessions",
            self.tag()
        )))
    }

    /// Group introspection for the control API. Non-group outbounds return `None`; concrete
    /// groups override this to expose their members and current selection.
    fn group_info(&self) -> Option<GroupInfo> {
        None
    }

    /// Changes the selected member of a manual selector group. Default reports unsupported.
    fn select_member(&self, _member: &str) -> Result<(), OutboundError> {
        Err(OutboundError::NotSupported(
            "outbound is not a selectable group".into(),
        ))
    }
}

/// Control-plane view of a proxy group (Clash `select` / `url-test` / `fallback` / `loadbalance`).
#[derive(Debug, Clone, Serialize)]
pub struct GroupInfo {
    pub kind: &'static str,
    pub members: Vec<String>,
    pub current: String,
    pub selectable: bool,
}

/// A UDP association able to exchange datagrams with arbitrary absolute targets. One session
/// maps to one underlying transport (a UDP socket for direct/Shadowsocks, a framed TCP stream for
/// UDP-over-TCP protocols such as Trojan/VLESS/VMess).
#[async_trait]
pub trait OutboundUdp: Send + Sync {
    /// Sends one datagram to `target`.
    async fn send_to(
        &self,
        data: &[u8],
        target: &anovex_common::addr::SocksAddr,
    ) -> Result<(), OutboundError>;
    /// Receives the next datagram, returning its payload length and source address.
    async fn recv_from(
        &self,
        buf: &mut [u8],
    ) -> Result<(usize, anovex_common::addr::SocksAddr), OutboundError>;
}

/// Wraps a UDP session to account datagram bytes and honour forced close from the control API.
/// This mirrors [`TrackedStream`](anovex_common::connection::TrackedStream) for the datagram plane.
pub struct TrackedUdpSession {
    inner: Box<dyn OutboundUdp>,
    conn: anovex_common::connection::TrackedConnection,
    tracker: Arc<anovex_common::connection::ConnectionTracker>,
    _guard: anovex_common::connection::ConnectionGuard,
}

impl TrackedUdpSession {
    pub fn new(
        inner: Box<dyn OutboundUdp>,
        conn: anovex_common::connection::TrackedConnection,
        tracker: Arc<anovex_common::connection::ConnectionTracker>,
    ) -> Self {
        let guard =
            anovex_common::connection::ConnectionTracker::guard_with(&tracker, conn.id().clone());
        Self {
            inner,
            conn,
            tracker,
            _guard: guard,
        }
    }

    pub fn connection(&self) -> &anovex_common::connection::TrackedConnection {
        &self.conn
    }
}

#[async_trait]
impl OutboundUdp for TrackedUdpSession {
    async fn send_to(
        &self,
        data: &[u8],
        target: &anovex_common::addr::SocksAddr,
    ) -> Result<(), OutboundError> {
        if self.conn.is_closed() {
            return Err(OutboundError::Io(std::io::Error::new(
                std::io::ErrorKind::ConnectionAborted,
                "connection closed by API",
            )));
        }
        self.inner.send_to(data, target).await?;
        self.conn.add_up(data.len() as u64);
        self.tracker.add_up(data.len() as u64);
        Ok(())
    }

    async fn recv_from(
        &self,
        buf: &mut [u8],
    ) -> Result<(usize, anovex_common::addr::SocksAddr), OutboundError> {
        if self.conn.is_closed() {
            return Err(OutboundError::Io(std::io::Error::new(
                std::io::ErrorKind::ConnectionAborted,
                "connection closed by API",
            )));
        }
        let (n, source) = self.inner.recv_from(buf).await?;
        self.conn.add_down(n as u64);
        self.tracker.add_down(n as u64);
        Ok((n, source))
    }
}

pub type OutboundRegistry = Arc<RwLock<HashMap<String, Arc<dyn Outbound>>>>;

#[derive(Debug, thiserror::Error)]
pub enum OutboundError {
    #[error("blocked by routing rule")]
    Blocked,
    #[error("resolve failed: {0}")]
    Resolve(String),
    #[error("not supported: {0}")]
    NotSupported(String),
    #[error("invalid target: {0}")]
    Invalid(String),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
}
