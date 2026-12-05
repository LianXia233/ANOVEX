//! ShadowTLS v3 inbound.
//!
//! Terminates the authenticated v3 tunnel and hands the decrypted byte stream to an inner
//! inbound through a loopback bridge, mirroring sing-box's `detour` wiring for this protocol:
//! the tunnel payload *is* another proxy protocol (Shadowsocks, Trojan, ...), so the client's
//! inner outbound talks to the `detour` inbound as if it were the server.
//!
//! Unauthenticated clients (probers, port scanners, wrong password) are relayed verbatim to the
//! configured decoy server, so the listener keeps behaving like a real TLS site.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use anovex_common::dial::{Dialer, DirectDialer};
use async_trait::async_trait;
use tokio::net::{TcpListener, TcpStream};
use tokio_util::sync::CancellationToken;

use super::socks::listen_addr;
use super::{Inbound, InboundContext, InboundError};
use crate::shadowtls::{accept_v3, ShadowTlsAccepted, ShadowTlsServerConfig};

pub struct ShadowTlsInbound {
    tag: String,
    listen: String,
    port: u16,
    config: ShadowTlsServerConfig,
    dialer: Arc<dyn Dialer>,
    /// Loopback address of the inner inbound that consumes the decrypted stream.
    detour: SocketAddr,
    timeout: Duration,
}

impl ShadowTlsInbound {
    pub fn new(
        tag: impl Into<String>,
        listen: impl Into<String>,
        port: u16,
        config: ShadowTlsServerConfig,
        detour: SocketAddr,
        timeout: Duration,
    ) -> Self {
        Self {
            tag: tag.into(),
            listen: listen.into(),
            port,
            config,
            // `DirectDialer::new` already returns an `Arc`, so no extra wrapping is needed.
            dialer: DirectDialer::new("shadowtls-decoy", timeout),
            detour,
            timeout,
        }
    }

    /// Replaces the decoy dialer, e.g. to route the decoy through a profile resolver.
    pub fn with_dialer(mut self, dialer: Arc<dyn Dialer>) -> Self {
        self.dialer = dialer;
        self
    }

    async fn handle(&self, stream: TcpStream, peer: SocketAddr) -> Result<(), InboundError> {
        let mut tunnel = match tokio::time::timeout(
            self.timeout,
            accept_v3(stream, &self.config, self.dialer.as_ref()),
        )
        .await
        .map_err(|_| InboundError::Protocol("shadow-tls handshake timed out".into()))?
        .map_err(|e| InboundError::Protocol(format!("shadow-tls: {e}")))?
        {
            ShadowTlsAccepted::Relayed => {
                tracing::debug!(%peer, tag = %self.tag, "shadow-tls: unauthenticated client relayed to decoy");
                return Ok(());
            }
            ShadowTlsAccepted::Tunnel(tunnel) => *tunnel,
        };

        let mut inner = tokio::time::timeout(self.timeout, TcpStream::connect(self.detour))
            .await
            .map_err(|_| {
                InboundError::Protocol(format!(
                    "shadow-tls: detour inbound {} did not accept in time",
                    self.detour
                ))
            })?
            .map_err(|e| {
                InboundError::Protocol(format!(
                    "shadow-tls: detour inbound {} unreachable: {e}",
                    self.detour
                ))
            })?;
        tokio::io::copy_bidirectional(&mut tunnel, &mut inner).await?;
        Ok(())
    }
}

#[async_trait]
impl Inbound for ShadowTlsInbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn kind(&self) -> &'static str {
        "shadowtls"
    }

    async fn start(
        self: Arc<Self>,
        _ctx: Arc<InboundContext>,
        shutdown: CancellationToken,
    ) -> Result<(), InboundError> {
        let addr: SocketAddr = listen_addr(&self.listen, self.port)?;
        let listener = TcpListener::bind(addr)
            .await
            .map_err(|source| InboundError::Bind {
                addr: addr.to_string(),
                source,
            })?;
        tracing::info!(
            tag = %self.tag, %addr, detour = %self.detour,
            "shadowtls inbound listening"
        );
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = shutdown.cancelled() => break,
                    accepted = listener.accept() => {
                        let Ok((stream, peer)) = accepted else { continue };
                        let me = Arc::clone(&self);
                        tokio::spawn(async move {
                            if let Err(e) = me.handle(stream, peer).await {
                                tracing::debug!(error = %e, %peer, "shadow-tls connection ended");
                            }
                        });
                    }
                }
            }
        });
        Ok(())
    }
}
