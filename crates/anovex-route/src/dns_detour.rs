//! Adapts a proxy `Outbound` into DNS connectors so queries can be tunnelled through the
//! configured outbound chain (`dns.servers[].detour`):
//! - `OutboundConnector` -> `StreamConnector` for DNS over TCP/DoT.
//! - `OutboundDatagramConnector` -> `DatagramConnector` for UDP DNS via the outbound's UDP session.

use std::io;
use std::sync::Arc;

use anovex_common::addr::SocksAddr;
use anovex_common::dial::{BoxedStream, StreamConnector};
use async_trait::async_trait;

use crate::outbound::{Outbound, OutboundTarget, OutboundUdp};

/// Connects TCP streams by delegating to a named outbound (SOCKS/HTTP/Shadowsocks/VMess/...).
pub struct OutboundConnector {
    outbound: Arc<dyn Outbound>,
}

impl OutboundConnector {
    pub fn new(outbound: Arc<dyn Outbound>) -> Self {
        Self { outbound }
    }
}

impl std::fmt::Debug for OutboundConnector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OutboundConnector")
            .field("outbound", &self.outbound.tag())
            .finish()
    }
}

#[async_trait]
impl StreamConnector for OutboundConnector {
    async fn connect(&self, target: &SocksAddr) -> io::Result<BoxedStream> {
        let target = match target.as_socket_addr() {
            Some(addr) => OutboundTarget::socket(addr),
            None => OutboundTarget::domain(target.host_string(), target.port()),
        };
        let stream = self
            .outbound
            .connect(&target)
            .await
            .map_err(|e| io::Error::other(format!("detour {}: {e}", self.outbound.tag())))?;
        Ok(Box::pin(stream))
    }

    fn tag(&self) -> &str {
        self.outbound.tag()
    }
}

/// Opens a UDP session on a named outbound and adapts it to a DNS `DatagramSocket`, so UDP DNS
/// queries can be tunnelled through a proxy that supports UDP (SOCKS/HTTP/Shadowsocks/VMess/
/// VLESS/Trojan/TUIC/Hysteria2/...). `send` targets the fixed upstream; `recv` ignores the source
/// address because the session is dedicated to that single upstream.
pub struct OutboundDatagramConnector {
    outbound: Arc<dyn Outbound>,
}

impl OutboundDatagramConnector {
    pub fn new(outbound: Arc<dyn Outbound>) -> Self {
        Self { outbound }
    }
}

impl std::fmt::Debug for OutboundDatagramConnector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OutboundDatagramConnector")
            .field("outbound", &self.outbound.tag())
            .finish()
    }
}

#[async_trait]
impl anovex_dns::client::udp::DatagramConnector for OutboundDatagramConnector {
    async fn connect(
        &self,
        server: &SocksAddr,
    ) -> io::Result<Box<dyn anovex_dns::client::udp::DatagramSocket>> {
        let session = self
            .outbound
            .connect_udp_session()
            .await
            .map_err(|e| io::Error::other(format!("detour {}: {e}", self.outbound.tag())))?;
        let upstream = server.clone();
        Ok(Box::new(OutboundDatagramSocket { session, upstream }))
    }

    fn tag(&self) -> &str {
        self.outbound.tag()
    }
}

struct OutboundDatagramSocket {
    session: Box<dyn OutboundUdp>,
    upstream: SocksAddr,
}

impl std::fmt::Debug for OutboundDatagramSocket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OutboundDatagramSocket")
            .field("upstream", &self.upstream)
            .finish()
    }
}

#[async_trait]
impl anovex_dns::client::udp::DatagramSocket for OutboundDatagramSocket {
    async fn send(&self, data: &[u8]) -> io::Result<()> {
        self.session
            .send_to(data, &self.upstream)
            .await
            .map_err(|e| io::Error::other(e.to_string()))
    }

    async fn recv(&self, buf: &mut [u8]) -> io::Result<usize> {
        let (n, _source) = self
            .session
            .recv_from(buf)
            .await
            .map_err(|e| io::Error::other(e.to_string()))?;
        Ok(n)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::outbound::{OutboundError, OutboundKind, OutboundStream};
    use anovex_common::addr::SocksAddr;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    struct EchoOutbound;
    #[async_trait]
    impl Outbound for EchoOutbound {
        fn tag(&self) -> &str {
            "fake-detour"
        }
        fn kind(&self) -> OutboundKind {
            OutboundKind::Direct
        }
        async fn connect(
            &self,
            _target: &OutboundTarget,
        ) -> Result<Box<dyn OutboundStream>, OutboundError> {
            let (client, server) = tokio::io::duplex(64);
            tokio::spawn(async move {
                let mut s = server;
                let mut buf = [0u8; 64];
                if let Ok(n) = s.read(&mut buf).await {
                    let _ = s.write_all(&buf[..n]).await;
                }
            });
            Ok(Box::new(client))
        }
    }

    #[tokio::test]
    async fn connector_yields_usable_bidirectional_stream() {
        let connector = OutboundConnector::new(Arc::new(EchoOutbound));
        let mut stream = connector
            .connect(&SocksAddr::new_domain("dns.example", 53))
            .await
            .unwrap();
        stream.write_all(b"ping").await.unwrap();
        let mut buf = [0u8; 4];
        stream.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ping");
        assert_eq!(connector.tag(), "fake-detour");
    }

    /// Outbound that records the UDP target it was asked to reach and echoes one datagram back.
    struct UdpEchoOutbound {
        seen_target: Arc<parking_lot::Mutex<Option<SocksAddr>>>,
    }

    #[async_trait]
    impl Outbound for UdpEchoOutbound {
        fn tag(&self) -> &str {
            "fake-udp-detour"
        }
        fn kind(&self) -> OutboundKind {
            OutboundKind::Direct
        }
        async fn connect(
            &self,
            _target: &OutboundTarget,
        ) -> Result<Box<dyn OutboundStream>, OutboundError> {
            Err(OutboundError::NotSupported("tcp unused".into()))
        }
        async fn connect_udp_session(&self) -> Result<Box<dyn OutboundUdp>, OutboundError> {
            Ok(Box::new(UdpEchoSession {
                seen_target: self.seen_target.clone(),
            }))
        }
    }

    struct UdpEchoSession {
        seen_target: Arc<parking_lot::Mutex<Option<SocksAddr>>>,
    }

    #[async_trait]
    impl OutboundUdp for UdpEchoSession {
        async fn send_to(&self, data: &[u8], target: &SocksAddr) -> Result<(), OutboundError> {
            *self.seen_target.lock() = Some(target.clone());
            assert_eq!(data, b"dns-query");
            Ok(())
        }
        async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, SocksAddr), OutboundError> {
            buf[..9].copy_from_slice(b"dns-reply");
            Ok((9, SocksAddr::new_domain("upstream", 53)))
        }
    }

    #[tokio::test]
    async fn datagram_connector_tunnels_via_outbound_udp_session() {
        let seen = Arc::new(parking_lot::Mutex::new(None));
        let connector = OutboundDatagramConnector::new(Arc::new(UdpEchoOutbound {
            seen_target: seen.clone(),
        }));
        use anovex_dns::client::udp::DatagramConnector;
        let upstream = SocksAddr::new_domain("dns.example", 53);
        let socket = connector.connect(&upstream).await.unwrap();
        socket.send(b"dns-query").await.unwrap();
        let mut buf = [0u8; 64];
        let n = socket.recv(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"dns-reply");
        assert_eq!(seen.lock().as_ref(), Some(&upstream));
        assert_eq!(connector.tag(), "fake-udp-detour");
    }
}
