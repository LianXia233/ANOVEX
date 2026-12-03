//! Inbound abstraction and shared data-plane helpers.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use sniff::SniffConfig;

use anovex_common::addr::SocksAddr;
use anovex_common::connection::ConnectionTracker;
use anovex_common::stats::Counters;
use anovex_dns::engine::DnsEngine;
use anovex_platform::process::{ProcessInfo, ProcessLookup};
use anovex_route::outbound::{OutboundTarget, OutboundUdp};
use anovex_route::router::{decision_outbound, RouteContext};
use anovex_route::Router;
use async_trait::async_trait;
use tokio::net::TcpStream;
use tokio_util::sync::CancellationToken;

pub mod anytls;
pub mod direct;
pub mod http;
pub mod hysteria2;
pub mod mixed;
pub mod naive;
pub mod shadow;
pub mod sniff;
pub mod socks;
pub mod transparent;
pub mod trojan;
pub mod tuic;
pub mod tun;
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
    /// Optional read-only `/proc` resolver enabled by `route.find_process`. When present, the
    /// local process behind each connection is attached to the routing context so
    /// `process_name` / `process_path` / `user_id` rules can match.
    pub process_lookup: Option<Arc<ProcessLookup>>,
    /// Shared connection-level observability registry used by the Clash-compatible API.
    pub connections: Arc<ConnectionTracker>,
    /// Per-inbound application sniffing policy (TLS SNI / HTTP Host). Enabled by default.
    pub sniff: SniffConfig,
}

impl InboundContext {
    pub fn credentials(&self) -> &[(String, String)] {
        &self.auth_users
    }

    /// Resolves the local process behind a connection, if process matching is enabled.
    pub fn process_for(&self, source: SocketAddr) -> Option<ProcessInfo> {
        self.process_lookup
            .as_ref()
            .and_then(|lookup| lookup.by_peer_addr_cached(source))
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
    Route(#[from] anovex_route::outbound::OutboundError),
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
) -> Result<Box<dyn anovex_route::outbound::OutboundStream>, InboundError> {
    open_tcp_inner(ctx, target, source, network, None).await
}

/// Opens a TCP stream after sniffing the client's first bytes for a hostname.
///
/// With real-IP DNS the inbound target is an IP, so domain rules cannot match. We peek the
/// client's first application bytes (TLS ClientHello SNI / HTTP Host) and use the recovered
/// domain for route matching. By default the connection still goes to the original IP
/// (real-IP DNS avoids re-resolution and pollution); set `override_destination` to dial the
/// sniffed domain through anovex DNS instead.
pub async fn open_tcp_sniffed(
    ctx: &InboundContext,
    target: &SocksAddr,
    source: SocketAddr,
    network: &str,
    client: &mut TcpStream,
) -> Result<Box<dyn anovex_route::outbound::OutboundStream>, InboundError> {
    let sniff = ctx.sniff;
    let mut route_target = target.clone();
    if sniff.enabled {
        if let Some(result) = sniff::sniff_stream(client, sniff.timeout).await {
            tracing::debug!(inbound = %ctx.tag, domain = %result.domain, protocol = ?result.protocol, "sniffed hostname");
            let domain = result.domain;
            if sniff.override_destination {
                route_target = SocksAddr::new_domain(domain.clone(), target.port());
            }
            // Route using the sniffed domain while keeping the real IP as the dial target.
            return open_tcp_inner(ctx, &route_target, source, network, Some(&domain)).await;
        }
    }
    open_tcp_inner(ctx, target, source, network, None).await
}

/// Core TCP opener. `sniffed_domain`, when present, is used for route matching in addition to
/// the target's own domain; the dial target is always `target`.
async fn open_tcp_inner(
    ctx: &InboundContext,
    target: &SocksAddr,
    source: SocketAddr,
    network: &str,
    sniffed_domain: Option<&str>,
) -> Result<Box<dyn anovex_route::outbound::OutboundStream>, InboundError> {
    let process = ctx.process_for(source);
    let route_domain = sniffed_domain.or_else(|| target.domain());
    let route_ctx = RouteContext {
        domain: route_domain,
        dest: target.as_socket_addr(),
        source: Some(source),
        inbound: Some(&ctx.tag),
        network,
        protocol: None,
        user: None,
        auth_user: None,
        process_name: process.as_ref().map(|p| p.name.as_str()),
        process_path: process
            .as_ref()
            .map(|p| p.path.as_str())
            .filter(|p| !p.is_empty()),
        user_id: process.as_ref().map(|p| p.uid),
        geo: None,
    };
    let outbound = decision_outbound(ctx.router.select(&route_ctx))?;
    let ob_target = OutboundTarget {
        addr: target.as_socket_addr(),
        domain: target.domain().map(|d| d.to_string()),
        port: target.port(),
    };
    tracing::debug!(inbound = %ctx.tag, target = %ob_target.display(), route_domain = ?route_domain, outbound = outbound.tag(), "routing tcp");
    let stream = outbound.connect(&ob_target).await?;
    // Wrap the data plane so the control API can observe bytes/lifetime and force-close.
    let meta = anovex_common::connection::ConnectionMeta {
        inbound: ctx.tag.clone(),
        inbound_type: String::new(),
        network: network.to_string(),
        source: Some(source),
        destination: target.as_socket_addr(),
        host: route_domain.map(|d| d.to_string()).unwrap_or_default(),
        outbound: outbound.tag().to_string(),
        chain: vec![outbound.tag().to_string()],
        rule: String::new(),
        process_path: process
            .as_ref()
            .map(|p| p.path.clone())
            .filter(|p| !p.is_empty())
            .unwrap_or_default(),
    };
    let conn = ctx.connections.register(meta);
    Ok(Box::new(anovex_common::connection::TrackedStream::new(
        stream,
        conn,
        ctx.connections.clone(),
    )))
}

/// Opens a UDP association for `target` through the router.
pub async fn open_udp(
    ctx: &InboundContext,
    target: &SocksAddr,
    source: SocketAddr,
) -> Result<tokio::net::UdpSocket, InboundError> {
    let process = ctx.process_for(source);
    let route_ctx = RouteContext {
        domain: target.domain(),
        dest: target.as_socket_addr(),
        source: Some(source),
        inbound: Some(&ctx.tag),
        network: "udp",
        process_name: process.as_ref().map(|p| p.name.as_str()),
        process_path: process
            .as_ref()
            .map(|p| p.path.as_str())
            .filter(|p| !p.is_empty()),
        user_id: process.as_ref().map(|p| p.uid),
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
    let process = ctx.process_for(source);
    let route_ctx = RouteContext {
        domain: target.domain(),
        dest: target.as_socket_addr(),
        source: Some(source),
        inbound: Some(&ctx.tag),
        network: "udp",
        process_name: process.as_ref().map(|p| p.name.as_str()),
        process_path: process
            .as_ref()
            .map(|p| p.path.as_str())
            .filter(|p| !p.is_empty()),
        user_id: process.as_ref().map(|p| p.uid),
        ..Default::default()
    };
    let outbound = decision_outbound(ctx.router.select(&route_ctx))?;
    let session = outbound.connect_udp_session().await?;
    let meta = anovex_common::connection::ConnectionMeta {
        inbound: ctx.tag.clone(),
        inbound_type: String::new(),
        network: "udp".to_string(),
        source: Some(source),
        destination: target.as_socket_addr(),
        host: target.domain().map(|d| d.to_string()).unwrap_or_default(),
        outbound: outbound.tag().to_string(),
        chain: vec![outbound.tag().to_string()],
        rule: String::new(),
        process_path: process
            .as_ref()
            .map(|p| p.path.clone())
            .filter(|p| !p.is_empty())
            .unwrap_or_default(),
    };
    let conn = ctx.connections.register(meta);
    Ok(Box::new(anovex_route::outbound::TrackedUdpSession::new(
        session,
        conn,
        ctx.connections.clone(),
    )))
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
