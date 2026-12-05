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
pub mod shadowtls;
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

/// Relays a TCP connection, using kernel `splice(2)` zero-copy when both ends are plain sockets.
///
/// `client` is the accepted inbound socket; `remote` is the outbound stream. When the outbound is
/// a direct one (a bare `TcpStream`, optionally wrapped in `TrackedStream`) and the platform is
/// Linux, bytes move through the kernel with no userspace copy. Byte statistics bypassed by
/// splice are accounted back onto the `TrackedStream`. Every other case — proxy/framed streams,
/// non-Linux targets, or a splice failure — falls back to `tokio::io::copy_bidirectional`, so
/// behaviour is unchanged for the common proxy path.
/// Recovers a direct-outbound `TcpStream` (and its accounting handle) from a boxed outbound.
///
/// `open_tcp_inner` wraps every outbound as `TrackedStream<Box<dyn OutboundStream>>`, and the
/// inner Box holds the bare `TcpStream` produced by `dial_tcp` for direct outbounds. Proxy/framed
/// outbounds fail these downcasts so the caller keeps the normal `copy_bidirectional` path.
///
/// This is a separate *synchronous* fn on purpose: the downcast intermediates include
/// `&TrackedStream<Box<dyn OutboundStream>>`, which is not `Send` (`dyn OutboundStream` is `Send`
/// but not `Sync`). Confining them here means only the `Send` outputs (`&TcpStream` and the
/// `ZeroCopyAccountant`) can cross the `.await` in the spawned relay task.
///
/// `Box<dyn OutboundStream>` also satisfies the blanket `OutboundStream` impl, so calling
/// `.as_any()` on the Box yields the Box itself; deref to the `dyn OutboundStream` vtable
/// (`**remote`) to reach the concrete inner type.
fn direct_tcp_stream(
    remote: &mut Box<dyn anovex_route::outbound::OutboundStream>,
) -> (
    Option<&TcpStream>,
    Option<anovex_common::connection::ZeroCopyAccountant>,
) {
    use anovex_common::connection::TrackedStream;
    type DynOutbound = Box<dyn anovex_route::outbound::OutboundStream>;

    let inner_any = (**remote).as_any();
    let wrapped: Option<&TrackedStream<DynOutbound>> = inner_any.downcast_ref();
    let accountant = wrapped.map(|t| t.zero_copy_accountant());
    let upstream: Option<&TcpStream> = wrapped
        .and_then(|t| (**t.get_ref()).as_any().downcast_ref::<TcpStream>())
        .or_else(|| inner_any.downcast_ref::<TcpStream>());
    (upstream, accountant)
}

/// Relays a TCP connection, using kernel `splice(2)` zero-copy when both ends are plain sockets.
///
/// `client` is the accepted inbound socket; `remote` is the outbound stream. When the outbound is
/// a direct one (a bare `TcpStream`, optionally wrapped in `TrackedStream`) and the platform is
/// Linux, bytes move through the kernel with no userspace copy. Byte statistics bypassed by
/// splice are accounted back onto the `TrackedStream`. Every other case — proxy/framed streams,
/// non-Linux targets, or a splice failure — falls back to `tokio::io::copy_bidirectional`, so
/// behaviour is unchanged for the common proxy path.
pub async fn relay_tcp(
    client: &mut TcpStream,
    remote: &mut Box<dyn anovex_route::outbound::OutboundStream>,
    zero_copy: bool,
) -> std::io::Result<()> {
    use anovex_common::zerocopy::{splice_bidirectional, SpliceError};

    if zero_copy {
        let (upstream, accountant) = direct_tcp_stream(remote);
        if let Some(upstream) = upstream {
            match splice_bidirectional(client, upstream).await {
                Ok(result) => {
                    // Splice bypassed TrackedStream's poll hooks; account both directions once.
                    if let Some(a) = accountant {
                        a.account(result.client_to_upstream, result.upstream_to_client);
                    }
                    tracing::trace!(
                        c2u = result.client_to_upstream,
                        u2c = result.upstream_to_client,
                        "tcp relay completed via splice zero-copy"
                    );
                    return Ok(());
                }
                // Unsupported (non-Linux / un-spliceable fd) is a clean, pre-I/O fallback.
                Err(SpliceError::Unsupported(_)) => {}
                // An I/O error after splice started means the stream may be half-closed; falling
                // back to copy_bidirectional here could duplicate or drop bytes, so end cleanly.
                Err(SpliceError::Io(e)) => {
                    tracing::debug!(error = %e, "splice relay ended with I/O error");
                    return Ok(());
                }
            }
        }
    }

    tokio::io::copy_bidirectional(client, remote.as_mut()).await?;
    Ok(())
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

/// Reads an HTTP header block. Returns `(header_bytes, remainder)`, where `remainder` is any
/// bytes that arrived in the same read after `\r\n\r\n` (request body / pipelined TLS hello).
/// Dropping the remainder truncates absolute-form requests and CONNECT early data.
pub(crate) async fn read_headers(
    reader: &mut (impl tokio::io::AsyncRead + Unpin),
    limit: usize,
) -> Result<(Vec<u8>, Vec<u8>), InboundError> {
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
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let body = buf.split_off(pos + 4);
            return Ok((buf, body));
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

#[cfg(test)]
mod tests {
    use super::*;
    use anovex_common::connection::{ConnectionMeta, ConnectionTracker, TrackedStream};
    use tokio::net::TcpListener;

    async fn connected_tcp_pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let client = TcpStream::connect(addr).await.unwrap();
        let (server, _) = listener.accept().await.unwrap();
        (client, server)
    }

    /// Direct outbound: `TrackedStream<Box<dyn OutboundStream>>` -> `TcpStream`. Confirms the
    /// two-level `as_any()` downcast reaches the raw socket and that the accountant updates
    /// the tracker (splice bypasses the normal poll hooks, so this is the only accounting).
    #[tokio::test]
    async fn direct_tcp_stream_recovers_bare_socket() {
        let (_client, server) = connected_tcp_pair().await;
        let tracker = Arc::new(ConnectionTracker::default());
        let conn = tracker.register(ConnectionMeta::default());
        let inner: Box<dyn anovex_route::outbound::OutboundStream> = Box::new(server);
        let tracked = TrackedStream::new(inner, conn, tracker.clone());
        let mut boxed: Box<dyn anovex_route::outbound::OutboundStream> = Box::new(tracked);

        let (upstream, accountant) = direct_tcp_stream(&mut boxed);
        assert!(
            upstream.is_some(),
            "direct outbound must expose raw TcpStream"
        );
        let accountant = accountant.expect("tracked stream must expose an accountant");

        accountant.account(100, 200);
        assert_eq!(
            tracker.totals(),
            (100, 200),
            "accountant updates tracker totals"
        );
    }

    /// Proxy/framed outbound: same wrapper chain but the inner stream is not a TcpStream.
    /// Must NOT be mistaken for a spliceable socket, so it falls back to copy_bidirectional.
    #[tokio::test]
    async fn direct_tcp_stream_rejects_framed_outbound() {
        let (a, _b) = tokio::io::duplex(64);
        let tracker = Arc::new(ConnectionTracker::default());
        let conn = tracker.register(ConnectionMeta::default());
        let inner: Box<dyn anovex_route::outbound::OutboundStream> = Box::new(a);
        let tracked = TrackedStream::new(inner, conn, tracker.clone());
        let mut boxed: Box<dyn anovex_route::outbound::OutboundStream> = Box::new(tracked);

        let (upstream, _accountant) = direct_tcp_stream(&mut boxed);
        assert!(
            upstream.is_none(),
            "framed outbound must fall back to copy_bidirectional"
        );
    }
    #[tokio::test]
    async fn read_headers_returns_bytes_after_the_header_block() {
        use tokio::io::AsyncWriteExt;
        let (mut client, mut server) = tokio::io::duplex(4096);
        client
            .write_all(b"POST / HTTP/1.1\r\nHost: example.test\r\n\r\nhello-body")
            .await
            .unwrap();
        let (head, remainder) = read_headers(&mut server, 64 * 1024).await.unwrap();
        assert!(head.ends_with(b"\r\n\r\n"));
        assert_eq!(remainder, b"hello-body");
    }
}
