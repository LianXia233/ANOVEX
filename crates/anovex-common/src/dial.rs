//! Dialer abstraction: lets DNS and protocol crates dial through each other's outbound
//! chains without creating a dependency cycle.

use std::io;
use std::sync::Arc;
use std::time::Duration;

use std::pin::Pin;

use async_trait::async_trait;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpStream, UdpSocket};

use crate::addr::SocksAddr;

/// Marker trait combining the capabilities required of a tunnelled byte stream. Defined here so
/// it can be erased into a single trait object (`dyn IoStream`).
pub trait IoStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> IoStream for T {}

/// A boxed bidirectional byte stream. Used when the concrete transport type must be erased so a
/// DNS/TCP upstream can be tunnelled through an arbitrary outbound proxy.
pub type BoxedStream = Pin<Box<dyn IoStream>>;

/// Connector that dials a target and returns the resulting connection as a boxed stream.
/// Unlike [`Dialer`] (which returns a concrete `TcpStream`), this trait can be implemented by
/// proxy outbounds whose connection is wrapped in protocol framing (Shadowsocks, VMess, ...),
/// enabling `experimental`-style DNS detour through the proxy chain.
#[async_trait]
pub trait StreamConnector: Send + Sync + std::fmt::Debug {
    async fn connect(&self, target: &SocksAddr) -> io::Result<BoxedStream>;

    fn tag(&self) -> &str {
        "connector"
    }
}

#[async_trait]
pub trait Dialer: Send + Sync + std::fmt::Debug {
    /// Dials a TCP connection to `target`.
    async fn dial_tcp(&self, target: &SocksAddr) -> io::Result<TcpStream>;

    /// Dials a UDP socket towards `target` when the transport supports it.
    async fn dial_udp(&self, target: &SocksAddr) -> io::Result<UdpSocket> {
        let _ = target;
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "this dialer does not support UDP",
        ))
    }

    fn tag(&self) -> &str {
        "dialer"
    }
}

/// Direct dialer: real socket connection with timeout, keepalive and address preference.
#[derive(Debug, Clone)]
pub struct DirectDialer {
    tag: String,
    connect_timeout: Duration,
    keepalive: Option<Duration>,
    prefer_ipv6: bool,
}

impl DirectDialer {
    pub fn new(tag: impl Into<String>, connect_timeout: Duration) -> Arc<Self> {
        Arc::new(Self {
            tag: tag.into(),
            connect_timeout,
            keepalive: Some(Duration::from_secs(30)),
            prefer_ipv6: false,
        })
    }

    pub fn with_keepalive(mut self, keepalive: Option<Duration>) -> Self {
        self.keepalive = keepalive;
        self
    }

    pub fn prefer_ipv6(mut self, prefer: bool) -> Self {
        self.prefer_ipv6 = prefer;
        self
    }
}

#[async_trait]
impl Dialer for DirectDialer {
    async fn dial_tcp(&self, target: &SocksAddr) -> io::Result<TcpStream> {
        let mut addrs = crate::net::resolve_target(target, self.connect_timeout).await?;
        crate::net::order_addrs(&mut addrs, self.prefer_ipv6);
        let mut last_err = None;
        for addr in addrs {
            match crate::net::dial_tcp(addr, self.connect_timeout, self.keepalive).await {
                Ok(stream) => return Ok(stream),
                Err(e) => last_err = Some(e),
            }
        }
        Err(last_err
            .unwrap_or_else(|| io::Error::new(io::ErrorKind::AddrNotAvailable, "no address")))
    }

    async fn dial_udp(&self, target: &SocksAddr) -> io::Result<UdpSocket> {
        let socket = crate::net::bind_udp(&SocksAddr::unspecified_v4(0), false).await?;
        let addrs = crate::net::resolve_target(target, self.connect_timeout).await?;
        let addr = addrs
            .into_iter()
            .next()
            .ok_or_else(|| io::Error::new(io::ErrorKind::AddrNotAvailable, "no address"))?;
        socket.connect(addr).await?;
        Ok(socket)
    }

    fn tag(&self) -> &str {
        &self.tag
    }
}

#[async_trait]
impl StreamConnector for DirectDialer {
    async fn connect(&self, target: &SocksAddr) -> io::Result<BoxedStream> {
        let stream = self.dial_tcp(target).await?;
        Ok(Box::pin(stream))
    }

    fn tag(&self) -> &str {
        &self.tag
    }
}
