//! Classic UDP DNS transport with truncation fallback to TCP.
//!
//! The datagram exchange is abstracted behind [`DatagramConnector`] so the same transport can
//! either dial the upstream directly (default) or tunnel datagrams through a configured outbound
//! (`dns.servers[].detour`, matching sing-box). Proxy outbounds implement the connector in the
//! route crate by adapting their UDP session (`OutboundUdp`) into a [`DatagramSocket`].

use std::io;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;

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

#[derive(Debug)]
pub struct UdpTransport {
    tag: String,
    server: SocksAddr,
    connector: Arc<dyn DatagramConnector>,
    timeout: Duration,
    fallback: Option<Arc<dyn Exchange>>,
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
        }
    }
}

#[async_trait]
impl Exchange for UdpTransport {
    async fn exchange(&self, query: &Message) -> Result<Message, DnsError> {
        let socket = self
            .connector
            .connect(&self.server)
            .await
            .map_err(|e| DnsError::Io(e.to_string()))?;
        let bytes = query.to_bytes();
        socket
            .send(&bytes)
            .await
            .map_err(|e| DnsError::Io(e.to_string()))?;

        let mut buf = vec![0u8; 4096];
        let deadline = tokio::time::Instant::now() + self.timeout;
        loop {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                return Err(DnsError::Timeout);
            }
            let received = match tokio::time::timeout(remaining, socket.recv(&mut buf)).await {
                Ok(Ok(n)) => n,
                Ok(Err(e)) => return Err(DnsError::Io(e.to_string())),
                Err(_) => return Err(DnsError::Timeout),
            };
            let response =
                Message::parse(&buf[..received]).map_err(|e| DnsError::Protocol(e.to_string()))?;
            if response.header.id != query.header.id {
                // Stale datagram from a previous query; keep waiting.
                continue;
            }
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
            return Ok(response);
        }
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
}
