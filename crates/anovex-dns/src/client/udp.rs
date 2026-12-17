//! Classic UDP DNS transport with truncation fallback to TCP.
//!
//! The datagram exchange is abstracted behind [`DatagramConnector`] so the same transport can
//! either dial the upstream directly (default) or tunnel datagrams through a configured outbound
//! (`dns.servers[].detour`, matching sing-box). Proxy outbounds implement the connector in the
//! route crate by adapting their UDP session (`OutboundUdp`) into a [`DatagramSocket`].

use std::collections::HashMap;
use std::io;
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use parking_lot::Mutex;
use tokio::sync::oneshot;
use tokio_util::sync::CancellationToken;

use anovex_common::addr::SocksAddr;
use anovex_common::dial::Dialer;

use super::{verify_response, DnsError, Exchange};
use crate::message::Message;

/// A datagram socket bound to a single logical DNS upstream. `send`/`recv` carry raw DNS payloads;
/// target addressing is resolved by the connector when the socket is created.
#[async_trait]
pub trait DatagramSocket: Send + Sync + std::fmt::Debug {
    async fn send(&self, data: &[u8]) -> io::Result<()>;
    async fn recv(&self, buf: &mut [u8]) -> io::Result<usize>;
}

/// Opens a [`DatagramSocket`] towards `server`. Implementations may dial directly or tunnel the
/// datagrams through a proxy outbound (detour).
#[async_trait]
pub trait DatagramConnector: Send + Sync + std::fmt::Debug {
    async fn connect(&self, server: &SocksAddr) -> io::Result<Box<dyn DatagramSocket>>;
    fn tag(&self) -> &str {
        "datagram-connector"
    }
}

/// Direct connector backed by a [`Dialer`]'s `dial_udp`. This preserves the default behaviour
/// where UDP DNS queries go straight to the configured upstream.
#[derive(Debug)]
struct DirectDatagramConnector {
    dialer: Arc<dyn Dialer>,
}

#[async_trait]
impl DatagramConnector for DirectDatagramConnector {
    async fn connect(&self, server: &SocksAddr) -> io::Result<Box<dyn DatagramSocket>> {
        let socket = self.dialer.dial_udp(server).await?;
        Ok(Box::new(ConnectedDatagram { socket }))
    }

    fn tag(&self) -> &str {
        self.dialer.tag()
    }
}

#[derive(Debug)]
struct ConnectedDatagram {
    socket: tokio::net::UdpSocket,
}

#[async_trait]
impl DatagramSocket for ConnectedDatagram {
    async fn send(&self, data: &[u8]) -> io::Result<()> {
        self.socket.send(data).await.map(|_| ())
    }

    async fn recv(&self, buf: &mut [u8]) -> io::Result<usize> {
        self.socket.recv(buf).await
    }
}

/// One shared UDP socket per upstream with in-flight demultiplexing by DNS transaction ID.
///
/// Previously every query dialed a brand-new socket. Under a busy resolver that meant a socket
/// (and, for detour upstreams, an entire proxy UDP session) per query. Now concurrent queries
/// share the socket: outgoing IDs are rewritten to unique values and the reader task routes
/// each reply back to its waiter by ID.
struct UdpMux {
    socket: Arc<dyn DatagramSocket>,
    pending: Arc<Mutex<HashMap<u16, oneshot::Sender<Vec<u8>>>>>,
    next_id: AtomicU16,
    cancel: CancellationToken,
}

impl std::fmt::Debug for UdpMux {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UdpMux")
            .field("inflight", &self.pending.lock().len())
            .finish()
    }
}

impl Drop for UdpMux {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

impl UdpMux {
    fn new(socket: Box<dyn DatagramSocket>) -> Arc<Self> {
        let socket: Arc<dyn DatagramSocket> = Arc::from(socket);
        let cancel = CancellationToken::new();
        let mux = Arc::new(Self {
            socket: Arc::clone(&socket),
            pending: Arc::new(Mutex::new(HashMap::new())),
            next_id: AtomicU16::new(1),
            cancel: cancel.clone(),
        });
        // Reader task owns a clone of the socket so the socket stays alive until the mux is
        // dropped/cancelled; dropping the Arc<UdpMux> cancels `cancel` via Drop.
        let pending = Arc::clone(&mux.pending);
        let reader_cancel = cancel;
        tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            loop {
                tokio::select! {
                    _ = reader_cancel.cancelled() => break,
                    received = socket.recv(&mut buf) => match received {
                        Ok(n) if n >= 2 => {
                            let id = u16::from_be_bytes([buf[0], buf[1]]);
                            if let Some(tx) = pending.lock().remove(&id) {
                                let _ = tx.send(buf[..n].to_vec());
                            }
                        }
                        Ok(_) => continue,
                        Err(_) => break,
                    }
                }
            }
            pending.lock().clear();
            reader_cancel.cancel();
        });
        mux
    }

    fn is_closed(&self) -> bool {
        self.cancel.is_cancelled()
    }

    /// Allocates a transaction ID not currently in flight and registers the waiter atomically.
    fn register(&self) -> Option<(u16, oneshot::Receiver<Vec<u8>>)> {
        let mut pending = self.pending.lock();
        for _ in 0..=u16::MAX {
            let id = self.next_id.fetch_add(1, Ordering::Relaxed);
            if id != 0 && !pending.contains_key(&id) {
                let (tx, rx) = oneshot::channel();
                pending.insert(id, tx);
                return Some((id, rx));
            }
        }
        None
    }

    fn cancel_pending(&self, id: u16) {
        self.pending.lock().remove(&id);
    }
}

pub struct UdpTransport {
    tag: String,
    server: SocksAddr,
    connector: Arc<dyn DatagramConnector>,
    timeout: Duration,
    fallback: Option<Arc<dyn Exchange>>,
    mux: Mutex<Option<Arc<UdpMux>>>,
}

impl std::fmt::Debug for UdpTransport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UdpTransport")
            .field("tag", &self.tag)
            .field("server", &self.server)
            .finish()
    }
}

impl UdpTransport {
    /// Builds a UDP transport that dials the upstream directly through `dialer`.
    pub fn new(
        tag: impl Into<String>,
        server: SocksAddr,
        dialer: Arc<dyn Dialer>,
        timeout: Duration,
        fallback: Option<Arc<dyn Exchange>>,
    ) -> Self {
        let connector: Arc<dyn DatagramConnector> = Arc::new(DirectDatagramConnector { dialer });
        Self::with_connector(tag, server, connector, timeout, fallback)
    }

    /// Builds a UDP transport whose datagrams are carried by `connector`. Used by DNS detour so
    /// queries can be tunnelled through a proxy outbound.
    pub fn with_connector(
        tag: impl Into<String>,
        server: SocksAddr,
        connector: Arc<dyn DatagramConnector>,
        timeout: Duration,
        fallback: Option<Arc<dyn Exchange>>,
    ) -> Self {
        Self {
            tag: tag.into(),
            server,
            connector,
            timeout,
            fallback,
            mux: Mutex::new(None),
        }
    }

    async fn mux(&self) -> Result<Arc<UdpMux>, DnsError> {
        if let Some(mux) = self.mux.lock().as_ref() {
            if !mux.is_closed() {
                return Ok(Arc::clone(mux));
            }
        }
        // Dial outside the lock; if another task raced us, reuse its fresh mux and drop ours.
        let socket = self
            .connector
            .connect(&self.server)
            .await
            .map_err(|e| DnsError::Io(e.to_string()))?;
        let fresh = UdpMux::new(socket);
        let mut guard = self.mux.lock();
        if let Some(existing) = guard.as_ref() {
            if !existing.is_closed() {
                return Ok(Arc::clone(existing));
            }
        }
        *guard = Some(Arc::clone(&fresh));
        Ok(fresh)
    }

    fn invalidate(&self, mux: &Arc<UdpMux>) {
        let mut guard = self.mux.lock();
        if guard
            .as_ref()
            .is_some_and(|current| Arc::ptr_eq(current, mux))
        {
            *guard = None;
        }
    }
}

#[async_trait]
impl Exchange for UdpTransport {
    async fn exchange(&self, query: &Message) -> Result<Message, DnsError> {
        let mux = self.mux().await?;
        let Some((id, rx)) = mux.register() else {
            return Err(DnsError::Io("no free DNS transaction id".into()));
        };
        // Rewrite the transaction ID on the wire so concurrent in-flight queries on the shared
        // socket never collide; the original ID is restored on the parsed response.
        let mut wire_query = query.clone();
        wire_query.header.id = id;
        let bytes = wire_query.to_bytes();
        if let Err(e) = mux.socket.send(&bytes).await {
            mux.cancel_pending(id);
            self.invalidate(&mux);
            return Err(DnsError::Io(e.to_string()));
        }
        let response_bytes = match tokio::time::timeout(self.timeout, rx).await {
            Ok(Ok(bytes)) => bytes,
            Ok(Err(_)) => {
                // Reader task exited (socket closed) before answering this waiter.
                self.invalidate(&mux);
                return Err(DnsError::Io("DNS upstream socket closed".into()));
            }
            Err(_) => {
                mux.cancel_pending(id);
                return Err(DnsError::Timeout);
            }
        };
        let mut response = match Message::parse(&response_bytes) {
            Ok(response) => response,
            Err(e) => return Err(DnsError::Protocol(e.to_string())),
        };
        response.header.id = query.header.id;
        verify_response(query, &response)?;
        if response.truncated() {
            return match &self.fallback {
                Some(fallback) => {
                    tracing::debug!(server = %self.server, "UDP response truncated, retrying over TCP");
                    fallback.exchange(query).await
                }
                None => Err(DnsError::Protocol(
                    "truncated response and no TCP fallback".into(),
                )),
            };
        }
        Ok(response)
    }

    fn tag(&self) -> &str {
        &self.tag
    }

    fn kind(&self) -> &'static str {
        "udp"
    }

    fn default_timeout(&self) -> Duration {
        self.timeout
    }

    fn reset_pool(&self) {
        // Dropping the mux cancels its reader task and closes the shared socket.
        *self.mux.lock() = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::message::Record;
    use crate::name::Name;
    use crate::record::{RData, RecordType};
    use std::net::Ipv4Addr;
    use tokio::net::UdpSocket;

    /// A local UDP DNS server used to prove that a custom connector path is exercised.
    async fn spawn_udp_dns() -> u16 {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = socket.local_addr().unwrap().port();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            loop {
                let Ok((n, from)) = socket.recv_from(&mut buf).await else {
                    break;
                };
                let Ok(query) = Message::parse(&buf[..n]) else {
                    continue;
                };
                let mut response = Message::response_for(&query, crate::ResponseCode::NOERROR);
                if let Some(q) = query.question() {
                    response.answers.push(Record {
                        name: q.name.clone(),
                        rtype: RecordType::A,
                        class: 1,
                        ttl: 60,
                        rdata: RData::A(Ipv4Addr::new(203, 0, 113, 77)),
                    });
                }
                let _ = socket.send_to(&response.to_bytes(), from).await;
            }
        });
        port
    }

    /// Connector that counts how many sockets it opened, wrapping a direct UDP socket.
    #[derive(Debug)]
    struct CountingConnector {
        port: u16,
        count: Arc<std::sync::atomic::AtomicUsize>,
    }

    #[async_trait]
    impl DatagramConnector for CountingConnector {
        async fn connect(&self, _server: &SocksAddr) -> io::Result<Box<dyn DatagramSocket>> {
            self.count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let socket = UdpSocket::bind("127.0.0.1:0").await?;
            let target = std::net::SocketAddr::from(([127, 0, 0, 1], self.port));
            socket.connect(target).await?;
            Ok(Box::new(ConnectedDatagram { socket }))
        }
    }

    fn test_query() -> Message {
        Message::new_query(1, Name::parse("example.com").unwrap(), RecordType::A)
    }

    #[tokio::test]
    async fn with_connector_uses_custom_datagram_path() {
        let port = spawn_udp_dns().await;
        let count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let connector = CountingConnector {
            port,
            count: count.clone(),
        };
        let transport = UdpTransport::with_connector(
            "custom",
            SocksAddr::new_domain("example.com", 53),
            Arc::new(connector),
            Duration::from_secs(2),
            None,
        );
        let response = transport.exchange(&test_query()).await.unwrap();
        assert_eq!(response.answers.len(), 1);
        assert_eq!(count.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    /// Sequential queries reuse the same socket instead of dialing per query.
    #[tokio::test]
    async fn transport_reuses_shared_socket_across_queries() {
        let port = spawn_udp_dns().await;
        let count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let transport = UdpTransport::with_connector(
            "reuse",
            SocksAddr::new_domain("example.com", 53),
            Arc::new(CountingConnector {
                port,
                count: count.clone(),
            }),
            Duration::from_secs(2),
            None,
        );
        for _ in 0..5 {
            let response = transport.exchange(&test_query()).await.unwrap();
            assert_eq!(response.answers.len(), 1);
        }
        assert_eq!(
            count.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "one shared socket must serve all sequential queries"
        );
    }

    /// Concurrent queries with different IDs share one socket and every waiter receives its own
    /// reply (ID rewriting + demux). A naive single-socket loop would misroute or drop replies.
    #[tokio::test]
    async fn transport_demuxes_concurrent_queries_on_one_socket() {
        let port = spawn_udp_dns().await;
        let count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let transport = Arc::new(UdpTransport::with_connector(
            "concurrent",
            SocksAddr::new_domain("example.com", 53),
            Arc::new(CountingConnector {
                port,
                count: count.clone(),
            }),
            Duration::from_secs(2),
            None,
        ));
        let mut tasks = Vec::new();
        for i in 0..16u16 {
            let transport = transport.clone();
            tasks.push(tokio::spawn(async move {
                let query =
                    Message::new_query(i + 1, Name::parse("example.com").unwrap(), RecordType::A);
                let response = transport.exchange(&query).await.unwrap();
                assert_eq!(
                    response.header.id,
                    i + 1,
                    "original transaction id restored"
                );
                assert_eq!(response.answers.len(), 1);
            }));
        }
        for task in tasks {
            task.await.unwrap();
        }
        assert_eq!(
            count.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "all concurrent queries must share one upstream socket"
        );
    }

    /// `reset_pool` (recovery ResetConnectionPool) must drop the shared socket so the next
    /// query dials a fresh one.
    #[tokio::test]
    async fn reset_pool_forces_redial() {
        let port = spawn_udp_dns().await;
        let count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let transport = UdpTransport::with_connector(
            "reset",
            SocksAddr::new_domain("example.com", 53),
            Arc::new(CountingConnector {
                port,
                count: count.clone(),
            }),
            Duration::from_secs(2),
            None,
        );
        transport.exchange(&test_query()).await.unwrap();
        transport.exchange(&test_query()).await.unwrap();
        assert_eq!(count.load(std::sync::atomic::Ordering::SeqCst), 1);
        Exchange::reset_pool(&transport);
        transport.exchange(&test_query()).await.unwrap();
        assert_eq!(count.load(std::sync::atomic::Ordering::SeqCst), 2);
    }
}
