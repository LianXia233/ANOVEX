//! Shadowsocks inbound: terminates AEAD Shadowsocks connections and forwards them through the
//! router, so rustbox can act as a Shadowsocks server without any external core.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use rbx_route::outbound::OutboundStream;
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;

use super::socks::listen_addr;
use super::{open_tcp, Inbound, InboundContext, InboundError};
use crate::shadow::{SsKey, SsStream};

pub struct ShadowsocksInbound {
    tag: String,
    listen: String,
    port: u16,
    key: Arc<SsKey>,
    handshake_timeout: Duration,
}

impl ShadowsocksInbound {
    pub fn new(
        tag: impl Into<String>,
        listen: impl Into<String>,
        port: u16,
        key: SsKey,
        handshake_timeout: Duration,
    ) -> Self {
        Self {
            tag: tag.into(),
            listen: listen.into(),
            port,
            key: Arc::new(key),
            handshake_timeout,
        }
    }
}

#[async_trait]
impl Inbound for ShadowsocksInbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn kind(&self) -> &'static str {
        "shadowsocks"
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
        tracing::info!(tag = %self.tag, %addr, "shadowsocks inbound listening");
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
                                tracing::debug!(error = %e, %peer, "shadowsocks connection ended");
                            }
                        });
                    }
                }
            }
        });
        Ok(())
    }
}

impl ShadowsocksInbound {
    async fn handle(
        &self,
        stream: tokio::net::TcpStream,
        peer: SocketAddr,
        ctx: Arc<InboundContext>,
    ) -> Result<(), InboundError> {
        let (mut ss, target) = tokio::time::timeout(
            self.handshake_timeout,
            SsStream::accept(stream, (*self.key).clone()),
        )
        .await
        .map_err(|_| InboundError::Protocol("shadowsocks handshake timed out".into()))??;

        let mut remote: Box<dyn OutboundStream> = open_tcp(&ctx, &target, peer, "tcp").await?;
        tokio::io::copy_bidirectional(&mut ss, &mut remote).await?;
        Ok(())
    }
}
