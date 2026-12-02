//! Mixed inbound: accepts SOCKS5 and HTTP on the same port by peeking at the first byte.

use std::sync::Arc;

use async_trait::async_trait;
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;

use super::{Inbound, InboundContext, InboundError};

pub struct MixedInbound {
    tag: String,
    listen: String,
    port: u16,
    users: Vec<(String, String)>,
}

impl MixedInbound {
    pub fn new(
        tag: impl Into<String>,
        listen: impl Into<String>,
        port: u16,
        users: Vec<(String, String)>,
    ) -> Self {
        Self {
            tag: tag.into(),
            listen: listen.into(),
            port,
            users,
        }
    }
}

#[async_trait]
impl Inbound for MixedInbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn kind(&self) -> &'static str {
        "mixed"
    }

    async fn start(
        self: Arc<Self>,
        ctx: Arc<InboundContext>,
        shutdown: CancellationToken,
    ) -> Result<(), InboundError> {
        let addr = super::socks::listen_addr(&self.listen, self.port)?;
        let listener = TcpListener::bind(addr)
            .await
            .map_err(|source| InboundError::Bind {
                addr: addr.to_string(),
                source,
            })?;
        tracing::info!(tag = %self.tag, %addr, "mixed inbound listening");
        let me = Arc::clone(&self);
        let mut scoped = (*ctx).clone();
        scoped.auth_users = self.users.clone();
        let ctx = Arc::new(scoped);
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = shutdown.cancelled() => break,
                    accepted = listener.accept() => {
                        match accepted {
                            Ok((stream, peer)) => {
                                let ctx = Arc::clone(&ctx);
                                let me_task = Arc::clone(&me);
                                tokio::spawn(async move {
                                    ctx.counters.connection_opened();
                                    let mut first = [0u8; 1];
                                    let sniff = stream.peek(&mut first).await;
                                    let result = match sniff {
                                        Ok(0) => Ok(()),
                                        Ok(_) if first[0] == 5 => super::socks::handle_mixed(stream, &ctx).await,
                                        Ok(_) => super::http::handle(stream, &ctx).await,
                                        Err(e) => Err(InboundError::Io(e)),
                                    };
                                    if let Err(e) = result {
                                        tracing::debug!(tag = %me_task.tag, %peer, error = %e, "mixed connection ended");
                                    }
                                    ctx.counters.connection_closed();
                                });
                            }
                            Err(e) => tracing::warn!(tag = %me.tag, error = %e, "accept failed"),
                        }
                    }
                }
            }
        });
        Ok(())
    }
}
