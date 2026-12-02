//! Adapts a proxy `Outbound` into a `StreamConnector` so DNS over TCP/DoT can be tunnelled
//! through the configured outbound chain (`dns.servers[].detour`).

use std::io;
use std::sync::Arc;

use anovex_common::addr::SocksAddr;
use anovex_common::dial::{BoxedStream, StreamConnector};
use async_trait::async_trait;

use crate::outbound::{Outbound, OutboundTarget};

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
}
