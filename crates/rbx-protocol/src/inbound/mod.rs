//! Inbound abstraction and shared data-plane helpers.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use rbx_common::addr::SocksAddr;
use rbx_common::stats::Counters;
use rbx_dns::engine::DnsEngine;
use rbx_route::outbound::{OutboundTarget, OutboundUdp};
use rbx_route::router::{decision_outbound, RouteContext};
use rbx_route::Router;
use tokio::net::TcpStream;
use tokio_util::sync::CancellationToken;

pub mod anytls;
pub mod direct;
pub mod http;
pub mod mixed;
pub mod naive;
pub mod shadow;
pub mod socks;
pub mod trojan;
pub mod vless;
pub mod vmess;

#[derive(Clone)]
pub struct InboundContext {
    pub tag: String,
    pub router: Arc<Router>,
    pub dns: Option<Arc<DnsEngine>>,
    pub counters: Arc<Counters>,
    pub udp_timeout: Duration,
    /// Username/password pairs accepted by this inbound (empty means no authentication).
    pub auth_users: Vec<(String, String)>,
}

impl InboundContext {
    pub fn credentials(&self) -> &[(String, String)] {
        &self.auth_users
    }
}

impl std::fmt::Debug for InboundContext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InboundContext")
            .field("tag", &self.tag)
            .field("dns", &self.dns.is_some())
            .finish_non_exhaustive()
    }
}

#[async_trait]
pub trait Inbound: Send + Sync {
    fn tag(&self) -> &str;
    fn kind(&self) -> &'static str;

    /// Binds the listener(s) and spawns the accept loop. Returns once the socket is bound, so
    /// configuration errors surface at startup instead of silently failing later.
    async fn start(
        self: Arc<Self>,
        ctx: Arc<InboundContext>,
        shutdown: CancellationToken,
    ) -> Result<(), InboundError>;
}

#[derive(Debug, thiserror::Error)]
pub enum InboundError {
    #[error("bind failed on {addr}: {source}")]
    Bind {
        addr: String,
        #[source]
        source: std::io::Error,
    },
    #[error("invalid inbound configuration: {0}")]
    Invalid(String),
    #[error("not supported yet: {0}")]
    Unsupported(String),
    #[error("protocol error: {0}")]
    Protocol(String),
    #[error("routing error: {0}")]
    Route(#[from] rbx_route::outbound::OutboundError),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
}

/// Opens a TCP stream to `target` through the router, attaching inbound/source metadata so
/// rules can match on them.
pub async fn open_tcp(
    ctx: &InboundContext,
    target: &SocksAddr,
    source: SocketAddr,
    network: &str,
) -> Result<Box<dyn rbx_route::outbound::OutboundStream>, InboundError> {
    let route_ctx = RouteContext {
        domain: target.domain(),
        dest: target.as_socket_addr(),
        source: Some(source),
        inbound: Some(&ctx.tag),
        network,
        protocol: None,
        user: None,
        auth_user: None,
        process_name: None,
    };
    let outbound = decision_outbound(ctx.router.select(&route_ctx))?;
    let ob_target = OutboundTarget {
        addr: target.as_socket_addr(),
        domain: target.domain().map(|d| d.to_string()),
        port: target.port(),
    };
    tracing::debug!(inbound = %ctx.tag, target = %ob_target.display(), outbound = outbound.tag(), "routing tcp");
    Ok(outbound.connect(&ob_target).await?)
}

/// Opens a UDP association for `target` through the router.
pub async fn open_udp(
    ctx: &InboundContext,
    target: &SocksAddr,
    source: SocketAddr,
) -> Result<tokio::net::UdpSocket, InboundError> {
    let route_ctx = RouteContext {
        domain: target.domain(),
        dest: target.as_socket_addr(),
        source: Some(source),
        inbound: Some(&ctx.tag),
        network: "udp",
        ..Default::default()
    };
    let outbound = decision_outbound(ctx.router.select(&route_ctx))?;
    let ob_target = OutboundTarget {
        addr: target.as_socket_addr(),
        domain: target.domain().map(|d| d.to_string()),
        port: target.port(),
    };
    Ok(outbound.connect_udp(&ob_target).await?)
}

/// Selects the outbound for a UDP flow and opens a full `OutboundUdp` session. The network is
/// fixed to `udp`; the destination is supplied per datagram by the association.
pub async fn open_udp_session(
    ctx: &InboundContext,
    target: &SocksAddr,
    source: SocketAddr,
) -> Result<Box<dyn OutboundUdp>, InboundError> {
    let route_ctx = RouteContext {
        domain: target.domain(),
        dest: target.as_socket_addr(),
        source: Some(source),
        inbound: Some(&ctx.tag),
        network: "udp",
        ..Default::default()
    };
    let outbound = decision_outbound(ctx.router.select(&route_ctx))?;
    Ok(outbound.connect_udp_session().await?)
}

/// Reads an HTTP header block, returning the raw bytes including the terminating CRLFCRLF.
pub(crate) async fn read_headers(
    reader: &mut (impl tokio::io::AsyncRead + Unpin),
    limit: usize,
) -> Result<Vec<u8>, InboundError> {
    use tokio::io::AsyncReadExt;
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 1024];
    loop {
        let n = reader.read(&mut chunk).await?;
        if n == 0 {
            return Err(InboundError::Protocol(
                "connection closed while reading headers".into(),
            ));
        }
        buf.extend_from_slice(&chunk[..n]);
        if buf.windows(4).any(|w| w == b"\r\n\r\n") {
            return Ok(buf);
        }
        if buf.len() > limit {
            return Err(InboundError::Protocol("header block too large".into()));
        }
    }
}

/// Constant-time-ish credential comparison (length-independent work per byte).
pub(crate) fn secure_eq(a: &str, b: &str) -> bool {
    let a = a.as_bytes();
    let b = b.as_bytes();
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for i in 0..a.len() {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

pub(crate) fn peer_of(stream: &TcpStream) -> SocketAddr {
    stream
        .peer_addr()
        .unwrap_or_else(|_| SocketAddr::from(([0, 0, 0, 0], 0)))
}
