//! Dialer abstraction: lets DNS and protocol crates dial through each other's outbound
//! chains without creating a dependency cycle.

use std::io;
use std::net::SocketAddr;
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

/// Dedicated async resolver for proxy server domains (`dns.proxy_server_nameserver`,
/// Mihomo `proxy-server-nameserver` semantics). Implemented over a private DNS engine so
/// node domains resolve through subscription-delivered DoH/DoT upstreams, never through
/// the proxy chain (no resolution loop) and never for any other traffic class.
#[async_trait]
pub trait DomainResolver: Send + Sync + std::fmt::Debug {
    /// Resolves a node server domain into socket addresses. Only called for domain
    /// targets; literal IPs bypass the resolver entirely.
    async fn resolve(&self, host: &str, port: u16) -> io::Result<Vec<SocketAddr>>;
}

/// Direct dialer: real socket connection with timeout, keepalive and address preference.
/// An optional [`DomainResolver`] scopes domain resolution to node-server traffic only.
#[derive(Debug, Clone)]
pub struct DirectDialer {
    tag: String,
    connect_timeout: Duration,
    keepalive: Option<Duration>,
    prefer_ipv6: bool,
    resolver: Option<Arc<dyn DomainResolver>>,
    /// When true, a domain target that cannot be resolved through `resolver` fails hard
    /// instead of falling back to the system resolver. Node-server dialers always set this:
    /// a system-resolver fallback would resolve the node domain outside the profile's own
    /// nameserver (cross-profile leakage) and could route the lookup through a proxy.
    strict_resolver: bool,
}

impl DirectDialer {
    pub fn new(tag: impl Into<String>, connect_timeout: Duration) -> Arc<Self> {
        Arc::new(Self {
            tag: tag.into(),
            connect_timeout,
            keepalive: Some(Duration::from_secs(30)),
            prefer_ipv6: false,
            resolver: None,
            strict_resolver: false,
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

    /// Attaches the proxy-server resolver. When set, domain targets resolve strictly
    /// through it (IP literals stay untouched); resolution failures surface as dial
    /// errors instead of silently leaking the node domain to the system resolver.
    pub fn with_resolver(mut self, resolver: Arc<dyn DomainResolver>) -> Self {
        self.resolver = Some(resolver);
        self
    }

    /// Makes domain resolution mandatory: without a resolver, or when the attached resolver
    /// rejects/fails the name, the dial fails instead of consulting the system resolver.
    pub fn strict(mut self) -> Self {
        self.strict_resolver = true;
        self
    }

    /// `DirectDialer::new` + [`Self::with_resolver`] + [`Self::strict`] in one step (`new`
    /// returns an `Arc`, so the field-level builders cannot be chained onto it).
    pub fn new_with_resolver(
        tag: impl Into<String>,
        connect_timeout: Duration,
        resolver: Arc<dyn DomainResolver>,
    ) -> Arc<Self> {
        Arc::new(Self {
            tag: tag.into(),
            connect_timeout,
            keepalive: Some(Duration::from_secs(30)),
            prefer_ipv6: false,
            resolver: Some(resolver),
            strict_resolver: true,
        })
    }

    /// Strict dialer with NO resolver: every domain target fails immediately instead of
    /// consulting the system resolver. Used for node-server outbounds when the profile has
    /// no usable proxy-server nameserver — failing closed is the only way to guarantee the
    /// node domain is never resolved outside the profile's own nameserver.
    pub fn new_strict(tag: impl Into<String>, connect_timeout: Duration) -> Arc<Self> {
        Arc::new(Self {
            tag: tag.into(),
            connect_timeout,
            keepalive: Some(Duration::from_secs(30)),
            prefer_ipv6: false,
            resolver: None,
            strict_resolver: true,
        })
    }

    async fn resolve_addrs(&self, target: &SocksAddr) -> io::Result<Vec<SocketAddr>> {
        if let Some(addr) = target.as_socket_addr() {
            return Ok(vec![addr]);
        }
        let Some(host) = target.domain() else {
            return crate::net::resolve_target(target, self.connect_timeout).await;
        };
        match &self.resolver {
            Some(resolver) => resolver.resolve(host, target.port()).await,
            None if self.strict_resolver => Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "refusing to resolve `{host}` through the system resolver: this dialer is \
                     scoped to the profile's own proxy-server nameserver"
                ),
            )),
            None => crate::net::resolve_target(target, self.connect_timeout).await,
        }
    }
}

#[async_trait]
impl Dialer for DirectDialer {
    async fn dial_tcp(&self, target: &SocksAddr) -> io::Result<TcpStream> {
        let mut addrs = self.resolve_addrs(target).await?;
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
        let addrs = self.resolve_addrs(target).await?;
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

#[cfg(test)]
mod tests {
    use super::*;

    /// A strict dialer without a resolver must refuse to resolve a domain at all — this is what
    /// guarantees a node domain never falls back to the system resolver (cross-profile leakage
    /// and possible resolution through a proxy).
    #[tokio::test]
    async fn strict_dialer_without_resolver_refuses_domain() {
        let dialer = DirectDialer::new_strict("node-out", Duration::from_secs(1));
        let target = SocksAddr::Domain("node.example.test".into(), 443);
        let err = dialer
            .resolve_addrs(&target)
            .await
            .expect_err("strict dialer must not fall back to the system resolver");
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
        assert!(
            err.to_string().contains("system resolver"),
            "unexpected message: {err}"
        );
    }

    /// Literal IP targets bypass resolution entirely, even in strict mode.
    #[tokio::test]
    async fn strict_dialer_passes_through_ip_literals() {
        let dialer = DirectDialer::new_strict("node-out", Duration::from_secs(1));
        let addr: SocketAddr = "1.2.3.4:443".parse().expect("literal addr");
        let target = SocksAddr::new_ip(addr.ip(), addr.port());
        let addrs = dialer
            .resolve_addrs(&target)
            .await
            .expect("IP literals need no resolution");
        assert_eq!(addrs, vec![addr]);
    }
}
