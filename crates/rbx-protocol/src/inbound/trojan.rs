//! Trojan inbound: TLS-terminating server that parses the password header and forwards
//! CONNECT requests through the router.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use tokio::io::AsyncReadExt;
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;
use tokio_util::sync::CancellationToken;

use super::socks::listen_addr;
use super::{open_tcp, Inbound, InboundContext, InboundError};
use crate::trojan::{parse_request, CMD_CONNECT};

pub struct TrojanInbound {
    tag: String,
    listen: String,
    port: u16,
    password: String,
    acceptor: Option<TlsAcceptor>,
    handshake_timeout: Duration,
}

impl TrojanInbound {
    pub fn new(
        tag: impl Into<String>,
        listen: impl Into<String>,
        port: u16,
        password: impl Into<String>,
        acceptor: Option<TlsAcceptor>,
        handshake_timeout: Duration,
    ) -> Self {
        Self {
            tag: tag.into(),
            listen: listen.into(),
            port,
            password: password.into(),
            acceptor,
            handshake_timeout,
        }
    }
}

#[async_trait]
impl Inbound for TrojanInbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn kind(&self) -> &'static str {
        "trojan"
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
        tracing::info!(tag = %self.tag, %addr, "trojan inbound listening");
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
                                tracing::debug!(error = %e, %peer, "trojan connection ended");
                            }
                        });
                    }
                }
            }
        });
        Ok(())
    }
}

impl TrojanInbound {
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
                    .map_err(|_| InboundError::Protocol("trojan TLS handshake timed out".into()))?
                    .map_err(|e| InboundError::Protocol(format!("trojan TLS: {e}")))?,
            ),
            None => Box::new(stream),
        };

        let mut header = Vec::with_capacity(128);
        let mut prefix = [0u8; 59];
        tokio::time::timeout(self.handshake_timeout, stream.read_exact(&mut prefix))
            .await
            .map_err(|_| InboundError::Protocol("trojan header timed out".into()))??;
        header.extend_from_slice(&prefix);
        let atyp = prefix[58];
        let rest_len = match atyp {
            1 => 6,  // 4 addr + 2 port
            4 => 18, // 16 addr + 2 port
            3 => {
                let mut len = [0u8; 1];
                stream.read_exact(&mut len).await?;
                header.push(len[0]);
                1 + len[0] as usize + 2
            }
            other => {
                return Err(InboundError::Protocol(format!(
                    "trojan: unsupported address type {other}"
                )))
            }
        };
        let mut rest = vec![0u8; rest_len + 2];
        stream.read_exact(&mut rest).await?;
        header.extend_from_slice(&rest);
        let target = parse_request(&header, &self.password)
            .map_err(|e| InboundError::Protocol(format!("trojan header: {e}")))?;
        let (cmd, target) = target;
        if cmd != CMD_CONNECT {
            return Err(InboundError::Unsupported(format!(
                "trojan command {cmd} is not implemented (CONNECT only)"
            )));
        }

        let mut remote = open_tcp(&ctx, &target, peer, "tcp").await?;
        tokio::io::copy_bidirectional(&mut stream, &mut remote).await?;
        Ok(())
    }
}
