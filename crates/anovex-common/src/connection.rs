//! Connection-level observability shared by the data plane and the control API.
//!
//! [`ConnectionTracker`] owns a registry of live connections. The data plane wraps each
//! accepted flow in [`TrackedStream`] (or [`TrackedUdpSession`]) so byte counters, lifetime and
//! forced close are available to the Clash-compatible API without leaking into protocol code.
//!
//! Design constraints:
//! - No dependency on `anovex-route` / `anovex-protocol` (avoids cycles); the wrappers are
//!   generic over `AsyncRead + AsyncWrite` and only need the local `SocksAddr` type.
//! - All state is lock-light: one `RwLock` for the registry, atomics per connection for bytes.
//! - A [`ConnectionGuard`] deregisters on drop, so a forgotten explicit close cannot leak.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;

use parking_lot::RwLock;
use serde::Serialize;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_util::sync::CancellationToken;

use crate::stats_registry::{traffic_name, StatsRegistry};

/// A unique per-connection id, rendered as a UUID-like hex string for Clash compatibility.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize)]
#[serde(transparent)]
pub struct ConnectionId(String);

impl ConnectionId {
    pub fn new() -> Self {
        // UUID v4-shaped id using a process-wide counter plus time entropy; stable and unique
        // enough for a runtime instance without pulling a full uuid dependency into common.
        use std::sync::atomic::AtomicU64;
        static NEXT: AtomicU64 = AtomicU64::new(1);
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let t = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos() as u64;
        let hi = (t as u128) << 64 | (n as u128);
        Self(hex_uuid(hi))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl Default for ConnectionId {
    fn default() -> Self {
        Self::new()
    }
}

fn hex_uuid(v: u128) -> String {
    let b = v.to_be_bytes();
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7], b[8], b[9], b[10], b[11], b[12], b[13],
        b[14], b[15]
    )
}

/// Immutable metadata captured when a connection is registered.
#[derive(Debug, Clone, Default)]
pub struct ConnectionMeta {
    pub inbound: String,
    pub inbound_type: String,
    pub network: String,
    pub source: Option<SocketAddr>,
    pub destination: Option<SocketAddr>,
    pub host: String,
    pub outbound: String,
    pub chain: Vec<String>,
    pub rule: String,
    pub process_path: String,
}

/// Serializable snapshot of one live connection, matching Clash's `/connections` object shape.
#[derive(Debug, Clone, Serialize)]
pub struct ConnectionView {
    pub id: String,
    pub metadata: ConnectionMetaView,
    pub upload: u64,
    pub download: u64,
    pub start: String,
    pub chains: Vec<String>,
    pub rule: String,
    pub rule_payload: String,
    /// True once a cooperative close was requested (via Clash API or an ACL rule), even if the
    /// tunnel task has not yet completed its async deregistration.
    pub closed: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct ConnectionMetaView {
    pub network: String,
    #[serde(rename = "type")]
    pub conn_type: String,
    pub source_ip: String,
    pub destination_ip: String,
    pub source_port: u16,
    pub destination_port: u16,
    pub host: String,
    pub dns_mode: String,
    pub process_path: String,
}

/// Live handle for one connection. Cloned into wrappers and the registry.
#[derive(Debug, Clone)]
pub struct TrackedConnection {
    inner: Arc<ConnInner>,
}

#[derive(Debug)]
struct ConnInner {
    id: ConnectionId,
    meta: ConnectionMeta,
    started_at: std::time::SystemTime,
    upload: AtomicU64,
    download: AtomicU64,
    cancel: CancellationToken,
    closed: AtomicBool,
    /// Pre-resolved named-counter handles for this connection's inbound/outbound tags.
    /// `None` when no StatsRegistry is attached.
    names: Option<StatNames>,
}

/// Pre-resolved named-counter handles for one connection's hot data path.
///
/// Resolved once at connection setup via `StatsRegistry::counter_handle`; the data plane then
/// does a plain `fetch_add` per read/write instead of taking the registry's `RwLock` and hashing
/// the name on every chunk. Reset (`query(reset=true)`) swaps values in place, so these handles
/// remain valid and keep pointing at the same counters.
#[derive(Debug)]
struct StatNames {
    in_up: Arc<std::sync::atomic::AtomicU64>,
    in_down: Arc<std::sync::atomic::AtomicU64>,
    out_up: Arc<std::sync::atomic::AtomicU64>,
    out_down: Arc<std::sync::atomic::AtomicU64>,
}

impl TrackedConnection {
    fn new_with_stats(meta: ConnectionMeta, stats: Option<Arc<StatsRegistry>>) -> Self {
        let names = stats.as_ref().map(|stats| StatNames {
            in_up: stats.counter_handle(&traffic_name("inbound", &meta.inbound, "uplink")),
            in_down: stats.counter_handle(&traffic_name("inbound", &meta.inbound, "downlink")),
            out_up: stats.counter_handle(&traffic_name("outbound", &meta.outbound, "uplink")),
            out_down: stats.counter_handle(&traffic_name("outbound", &meta.outbound, "downlink")),
        });
        Self {
            inner: Arc::new(ConnInner {
                id: ConnectionId::new(),
                meta,
                started_at: std::time::SystemTime::now(),
                upload: AtomicU64::new(0),
                download: AtomicU64::new(0),
                cancel: CancellationToken::new(),
                closed: AtomicBool::new(false),
                names,
            }),
        }
    }

    pub fn id(&self) -> &ConnectionId {
        &self.inner.id
    }

    pub fn add_up(&self, n: u64) {
        self.inner.upload.fetch_add(n, Ordering::Relaxed);
        // Hot path: direct atomic increments on pre-resolved handles. No RwLock, no name hashing.
        if let Some(names) = &self.inner.names {
            names.in_up.fetch_add(n, Ordering::Relaxed);
            names.out_up.fetch_add(n, Ordering::Relaxed);
        }
    }

    pub fn add_down(&self, n: u64) {
        self.inner.download.fetch_add(n, Ordering::Relaxed);
        if let Some(names) = &self.inner.names {
            names.in_down.fetch_add(n, Ordering::Relaxed);
            names.out_down.fetch_add(n, Ordering::Relaxed);
        }
    }

    /// Requests cooperative close. Wrappers observe this token and abort their I/O.
    pub fn close(&self) {
        self.inner.closed.store(true, Ordering::Release);
        self.inner.cancel.cancel();
    }

    pub fn is_closed(&self) -> bool {
        self.inner.closed.load(Ordering::Acquire)
    }

    pub fn cancellation(&self) -> CancellationToken {
        self.inner.cancel.child_token()
    }

    pub fn view(&self) -> ConnectionView {
        let m = &self.inner.meta;
        let inbound = if m.inbound.is_empty() {
            m.inbound_type.clone()
        } else if m.inbound_type.is_empty() {
            m.inbound.clone()
        } else {
            format!("{}/{}", m.inbound_type, m.inbound)
        };
        ConnectionView {
            id: self.inner.id.as_str().to_string(),
            metadata: ConnectionMetaView {
                network: m.network.clone(),
                conn_type: inbound,
                source_ip: m.source.map(|s| s.ip().to_string()).unwrap_or_default(),
                destination_ip: m
                    .destination
                    .map(|s| s.ip().to_string())
                    .unwrap_or_default(),
                source_port: m.source.map(|s| s.port()).unwrap_or_default(),
                destination_port: m.destination.map(|s| s.port()).unwrap_or_default(),
                host: m.host.clone(),
                dns_mode: "normal".into(),
                process_path: m.process_path.clone(),
            },
            upload: self.inner.upload.load(Ordering::Relaxed),
            download: self.inner.download.load(Ordering::Relaxed),
            start: format_system_time(self.inner.started_at),
            chains: m.chain.clone(),
            rule: if m.rule.is_empty() {
                "final".into()
            } else {
                m.rule.clone()
            },
            rule_payload: String::new(),
            closed: self.is_closed(),
        }
    }
}

/// Auto-deregistration guard held by wrappers.
#[derive(Debug)]
pub struct ConnectionGuard {
    tracker: Arc<ConnectionTracker>,
    id: ConnectionId,
}

impl Drop for ConnectionGuard {
    fn drop(&mut self) {
        self.tracker.remove(&self.id);
    }
}

/// Central registry and aggregate byte counters.
#[derive(Debug, Default)]
pub struct ConnectionTracker {
    connections: RwLock<HashMap<ConnectionId, TrackedConnection>>,
    total_up: AtomicU64,
    total_down: AtomicU64,
    closed_total: AtomicU64,
    stats: Arc<StatsRegistry>,
}

impl ConnectionTracker {
    pub fn register(&self, meta: ConnectionMeta) -> TrackedConnection {
        let conn = TrackedConnection::new_with_stats(meta, Some(Arc::clone(&self.stats)));
        self.connections
            .write()
            .insert(conn.id().clone(), conn.clone());
        conn
    }

    /// The named-counter registry fed by every tracked connection (v2ray StatsService).
    pub fn stats(&self) -> &Arc<StatsRegistry> {
        &self.stats
    }

    pub fn remove(&self, id: &ConnectionId) {
        if self.connections.write().remove(id).is_some() {
            self.closed_total.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub fn get(&self, id: &str) -> Option<TrackedConnection> {
        self.connections
            .read()
            .iter()
            .find(|(k, _)| k.as_str() == id)
            .map(|(_, v)| v.clone())
    }

    pub fn close(&self, id: &str) -> bool {
        if let Some(conn) = self.get(id) {
            conn.close();
            true
        } else {
            false
        }
    }

    pub fn close_all(&self) -> usize {
        let conns: Vec<_> = self.connections.read().values().cloned().collect();
        for c in &conns {
            c.close();
        }
        conns.len()
    }

    pub fn views(&self) -> Vec<ConnectionView> {
        self.connections.read().values().map(|c| c.view()).collect()
    }

    pub fn active(&self) -> usize {
        self.connections.read().len()
    }

    pub fn totals(&self) -> (u64, u64) {
        (
            self.total_up.load(Ordering::Relaxed),
            self.total_down.load(Ordering::Relaxed),
        )
    }

    pub fn add_up(&self, n: u64) {
        self.total_up.fetch_add(n, Ordering::Relaxed);
    }

    pub fn add_down(&self, n: u64) {
        self.total_down.fetch_add(n, Ordering::Relaxed);
    }

    pub fn closed_total(&self) -> u64 {
        self.closed_total.load(Ordering::Relaxed)
    }

    /// Creates a guard bound to this tracker that deregisters `id` when dropped.
    pub fn guard_with(tracker: &Arc<Self>, id: ConnectionId) -> ConnectionGuard {
        ConnectionGuard {
            tracker: tracker.clone(),
            id,
        }
    }
}

fn io_aborted() -> std::io::Error {
    std::io::Error::new(
        std::io::ErrorKind::ConnectionAborted,
        "connection closed by API",
    )
}

/// Formats a `SystemTime` as an RFC3339 UTC timestamp (e.g. `2026-12-02T06:55:08Z`).
fn format_system_time(t: std::time::SystemTime) -> String {
    let secs = match t.duration_since(std::time::UNIX_EPOCH) {
        Ok(d) => d.as_secs() as i64,
        Err(e) => -(e.duration().as_secs() as i64),
    };
    // civil_from_days: Howard Hinnant's algorithm, epoch 1970-01-01.
    let days = secs.div_euclid(86_400);
    let sod = secs.rem_euclid(86_400);
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = mp + if mp < 10 { 3 } else { -9 };
    let year = y + if m <= 2 { 1 } else { 0 };
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        year,
        m,
        d,
        sod / 3600,
        (sod % 3600) / 60,
        sod % 60
    )
}

/// Wraps an `AsyncRead + AsyncWrite` stream, accounting bytes and honoring forced close.
pub struct TrackedStream<S> {
    inner: S,
    conn: TrackedConnection,
    tracker: Arc<ConnectionTracker>,
    _guard: ConnectionGuard,
}

impl<S> TrackedStream<S> {
    pub fn new(inner: S, conn: TrackedConnection, tracker: Arc<ConnectionTracker>) -> Self {
        let guard = ConnectionTracker::guard_with(&tracker, conn.id().clone());
        Self {
            inner,
            conn,
            tracker,
            _guard: guard,
        }
    }

    pub fn connection(&self) -> &TrackedConnection {
        &self.conn
    }

    pub fn into_inner(self) -> S {
        self.inner
    }

    /// Borrows the wrapped stream. Used by the zero-copy relay to recover the underlying raw
    /// socket (e.g. `TcpStream`) for `splice(2)` when the inner stream supports it.
    pub fn get_ref(&self) -> &S {
        &self.inner
    }

    /// Creates a lightweight, thread-safe accounting handle for a zero-copy relay.
    ///
    /// A `&TrackedStream<Box<dyn OutboundStream>>` cannot be held across `.await` inside a
    /// `tokio::spawn`ed task, because `dyn OutboundStream` is `Send` but not `Sync`, so its
    /// reference is not `Send`. The returned handle carries only cloneable, `Send + Sync`
    /// accounting targets and can safely cross an await point.
    pub fn zero_copy_accountant(&self) -> ZeroCopyAccountant {
        ZeroCopyAccountant {
            conn: self.conn.clone(),
            tracker: self.tracker.clone(),
        }
    }
}

/// `Send + Sync` handle for settling zero-copy byte counts after a splice relay.
#[derive(Debug, Clone)]
pub struct ZeroCopyAccountant {
    conn: TrackedConnection,
    tracker: Arc<ConnectionTracker>,
}

impl ZeroCopyAccountant {
    /// Records up/down bytes exactly once on both the per-connection view and global totals.
    /// `up` = bytes written into the wrapped stream, `down` = bytes read from it.
    pub fn account(&self, up: u64, down: u64) {
        if up > 0 {
            self.conn.add_up(up);
            self.tracker.add_up(up);
        }
        if down > 0 {
            self.conn.add_down(down);
            self.tracker.add_down(down);
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for TrackedStream<S> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        if self.conn.is_closed() {
            return std::task::Poll::Ready(Err(io_aborted()));
        }
        let before = buf.filled().len();
        let result = std::pin::Pin::new(&mut self.inner).poll_read(cx, buf);
        if let std::task::Poll::Ready(Ok(())) = &result {
            let n = (buf.filled().len() - before) as u64;
            if n > 0 {
                self.conn.add_down(n);
                self.tracker.add_down(n);
            }
        }
        result
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for TrackedStream<S> {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        if self.conn.is_closed() {
            return std::task::Poll::Ready(Err(io_aborted()));
        }
        let result = std::pin::Pin::new(&mut self.inner).poll_write(cx, buf);
        if let std::task::Poll::Ready(Ok(n)) = &result {
            let n = *n as u64;
            if n > 0 {
                self.conn.add_up(n);
                self.tracker.add_up(n);
            }
        }
        result
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn connection_ids_are_unique() {
        let a = ConnectionId::new();
        let b = ConnectionId::new();
        assert_ne!(a, b);
        assert_eq!(a.as_str().len(), 36);
    }

    #[test]
    fn registry_tracks_and_closes() {
        let t = ConnectionTracker::default();
        let c = t.register(ConnectionMeta {
            inbound: "socks-in".into(),
            network: "tcp".into(),
            destination: Some("1.2.3.4:443".parse().unwrap()),
            outbound: "direct".into(),
            ..Default::default()
        });
        assert_eq!(t.active(), 1);
        assert!(t.close(c.id().as_str()));
        assert!(c.is_closed());
        t.remove(c.id());
        assert_eq!(t.active(), 0);
        assert_eq!(t.closed_total(), 1);
    }

    #[tokio::test]
    async fn tracked_stream_counts_bytes() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let t = Arc::new(ConnectionTracker::default());
        let c = t.register(ConnectionMeta::default());
        let (a, mut b) = tokio::io::duplex(64);
        let mut wrapped = TrackedStream::new(a, c, t.clone());
        wrapped.write_all(b"hello").await.unwrap();
        let mut buf = [0u8; 5];
        b.read_exact(&mut buf).await.unwrap();
        b.write_all(b"world").await.unwrap();
        let mut out = [0u8; 5];
        wrapped.read_exact(&mut out).await.unwrap();
        assert_eq!(t.totals(), (5, 5));
        assert_eq!(wrapped.connection().view().upload, 5);
        assert_eq!(wrapped.connection().view().download, 5);
    }
}
