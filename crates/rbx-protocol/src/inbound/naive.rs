//! Naive inbound: HTTP/2 CONNECT over TLS with Basic authentication.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;
use tokio_util::sync::CancellationToken;

use super::socks::listen_addr;
use super::{open_tcp, Inbound, InboundContext, InboundError};

pub struct NaiveInbound {
    tag: String,
    listen: String,
    port: u16,
    users: Vec<(String, String)>,
    acceptor: TlsAcceptor,
    timeout: Duration,
}

impl NaiveInbound {
    pub fn new(
        tag: impl Into<String>,
        listen: impl Into<String>,
        port: u16,
        users: Vec<(String, String)>,
        acceptor: TlsAcceptor,
        timeout: Duration,
    ) -> Self {
        Self {
            tag: tag.into(),
            listen: listen.into(),
            port,
            users,
            acceptor,
            timeout,
        }
    }
}

#[async_trait]
impl Inbound for NaiveInbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn kind(&self) -> &'static str {
        "naive"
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
        tracing::info!(tag = %self.tag, %addr, "naive inbound listening");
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
                                tracing::debug!(error = %e, %peer, "naive connection ended");
                            }
                        });
                    }
                }
            }
        });
        Ok(())
    }
}

impl NaiveInbound {
    async fn handle(
        &self,
        stream: TcpStream,
        peer: SocketAddr,
        ctx: Arc<InboundContext>,
    ) -> Result<(), InboundError> {
        let tls = tokio::time::timeout(self.timeout, self.acceptor.accept(stream))
            .await
            .map_err(|_| InboundError::Protocol("naive TLS handshake timed out".into()))?
            .map_err(|e| InboundError::Protocol(format!("naive TLS: {e}")))?;
        let mut connection = h2::server::handshake(tls)
            .await
            .map_err(|e| InboundError::Protocol(format!("naive h2: {e}")))?;
        while let Some(request) = connection.accept().await {
            let (request, respond) =
                request.map_err(|e| InboundError::Protocol(format!("naive h2 request: {e}")))?;
            let users = self.users.clone();
            let ctx = ctx.clone();
            tokio::spawn(async move {
                let (target, recv, send) =
                    match crate::naive::accept_connect(request, respond, &users).await {
                        Ok(parts) => parts,
                        Err(_) => return,
                    };
                let remote = match open_tcp(&ctx, &target, peer, "naive").await {
                    Ok(remote) => remote,
                    Err(_) => return,
                };
                let _ = crate::naive::relay(recv, send, remote).await;
            });
        }
        Ok(())
    }
}

// Silence unused-import lint for trait bounds used only in generics above.
fn _assert<T: AsyncRead + AsyncWrite>() {}
