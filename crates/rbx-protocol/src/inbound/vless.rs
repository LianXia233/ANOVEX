//! VLESS inbound: parses the UUID request header, answers with the response envelope and
//! forwards CONNECT through the router. TLS termination is optional, like sing-box.

use std::collections::HashSet;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;
use tokio_util::sync::CancellationToken;

use super::socks::listen_addr;
use super::{open_tcp, Inbound, InboundContext, InboundError};
use crate::vless::{header_length, parse_request};

pub struct VlessInbound {
    tag: String,
    listen: String,
    port: u16,
    users: HashSet<[u8; 16]>,
    acceptor: Option<TlsAcceptor>,
    handshake_timeout: Duration,
    ws: Option<crate::transport::WsConfig>,
}

impl VlessInbound {
    pub fn new(
        tag: impl Into<String>,
        listen: impl Into<String>,
        port: u16,
        users: impl IntoIterator<Item = [u8; 16]>,
        acceptor: Option<TlsAcceptor>,
        handshake_timeout: Duration,
    ) -> Self {
        Self {
            tag: tag.into(),
            listen: listen.into(),
            port,
            users: users.into_iter().collect(),
            acceptor,
            handshake_timeout,
            ws: None,
        }
    }

    /// Enables the WebSocket transport (RFC 6455) layered on top of TLS.
    pub fn with_ws(mut self, config: crate::transport::WsConfig) -> Self {
        self.ws = Some(config);
        self
    }
}

#[async_trait]
impl Inbound for VlessInbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn kind(&self) -> &'static str {
        "vless"
    }

    async fn start(
        self: Arc<Self>,
        ctx: Arc<InboundContext>,
        shutdown: CancellationToken,
    ) -> Result<(), InboundError> {
        let addr: SocketAddr = listen_addr(&self.listen, self.port)?;
        let listener = TcpListener::bind(addr)
            .await
            .map_err(|source| InboundError::Bind {
                addr: addr.to_string(),
                source,
            })?;
        tracing::info!(tag = %self.tag, %addr, "vless inbound listening");
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = shutdown.cancelled() => break,
                    accepted = listener.accept() => {
                        let Ok((stream, peer)) = accepted else { continue };
                        let ctx = ctx.clone();
                        let me = self.clone();
                        tokio::spawn(async move {
                            if let Err(e) = me.handle(stream, peer, ctx).await {
                                tracing::debug!(error = %e, %peer, "vless connection ended");
                            }
                        });
                    }
                }
            }
        });
        Ok(())
    }
}

impl VlessInbound {
    async fn handle(
        &self,
        stream: TcpStream,
        peer: SocketAddr,
        ctx: Arc<InboundContext>,
    ) -> Result<(), InboundError> {
        let mut stream: Box<dyn rbx_route::outbound::OutboundStream> = match &self.acceptor {
            Some(acceptor) => Box::new(
                tokio::time::timeout(self.handshake_timeout, acceptor.accept(stream))
                    .await
                    .map_err(|_| InboundError::Protocol("vless TLS handshake timed out".into()))?
                    .map_err(|e| InboundError::Protocol(format!("vless TLS: {e}")))?,
            ),
            None => Box::new(stream),
        };

        if let Some(ws) = &self.ws {
            let upgraded = crate::transport::server_handshake(stream, &ws.path)
                .await
                .map_err(|e| InboundError::Protocol(format!("vless WS handshake: {e}")))?;
            stream = Box::new(upgraded);
        }

        let mut header = vec![0u8; 19];
        tokio::time::timeout(self.handshake_timeout, stream.read_exact(&mut header))
            .await
            .map_err(|_| InboundError::Protocol("vless header timed out".into()))??;
        loop {
            let need = header_length(&header).map_err(|e| InboundError::Protocol(e.to_string()))?;
            if header.len() >= need {
                break;
            }
            let mut rest = vec![0u8; need - header.len()];
            stream.read_exact(&mut rest).await?;
            header.extend_from_slice(&rest);
        }

        let (uuid, _cmd, target) = parse_request(&header)
            .map_err(|e| InboundError::Protocol(format!("vless header: {e}")))?;
        if !self.users.contains(&uuid) {
            // Access denied: close without the response envelope, which is how clients detect it.
            return Err(InboundError::Protocol("vless unknown user".into()));
        }

        let mut remote = open_tcp(&ctx, &target, peer, "tcp").await?;
        // Response envelope with no addons, then opaque payload.
        stream.write_all(&[0u8, 0u8]).await?;
        stream.flush().await?;
        tokio::io::copy_bidirectional(&mut stream, &mut remote).await?;
        Ok(())
    }
}
