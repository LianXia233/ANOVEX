//! Direct inbound: accepts plain connections and forwards them to a fixed destination
//! (the sing-box `direct` inbound semantics), still going through the router.

use std::sync::Arc;

use anovex_common::addr::SocksAddr;
use async_trait::async_trait;
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;

use super::{open_tcp_sniffed, Inbound, InboundContext, InboundError};

pub struct DirectInbound {
    tag: String,
    listen: String,
    port: u16,
    override_address: String,
    override_port: u16,
}

impl DirectInbound {
    pub fn new(
        tag: impl Into<String>,
        listen: impl Into<String>,
        port: u16,
        override_address: impl Into<String>,
        override_port: u16,
    ) -> Self {
        Self {
            tag: tag.into(),
            listen: listen.into(),
            port,
            override_address: override_address.into(),
            override_port,
        }
    }
}

#[async_trait]
impl Inbound for DirectInbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn kind(&self) -> &'static str {
        "direct"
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
        let me = Arc::clone(&self);
        tracing::info!(tag = %self.tag, %addr, "direct inbound listening");
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = shutdown.cancelled() => break,
                    accepted = listener.accept() => {
                        let Ok((mut stream, peer)) = accepted else { continue };
                        let ctx = Arc::clone(&ctx);
                        let me = Arc::clone(&me);
                        tokio::spawn(async move {
                            ctx.counters.connection_opened();
                            let dest = me.destination();
                            match open_tcp_sniffed(&ctx, &dest, peer, "tcp", &mut stream).await {
                                Ok(mut remote) => {
                                    if let Err(e) = tokio::io::copy_bidirectional(&mut stream, &mut remote).await {
                                        tracing::debug!(tag = %me.tag, %peer, error = %e, "direct relay ended");
                                    }
                                }
                                Err(e) => tracing::debug!(tag = %me.tag, %peer, error = %e, "direct forward failed"),
                            }
                            ctx.counters.connection_closed();
                        });
                    }
                }
            }
        });
        Ok(())
    }
}

impl DirectInbound {
    fn destination(&self) -> SocksAddr {
        match self.override_address.parse::<std::net::IpAddr>() {
            Ok(ip) => SocksAddr::new_ip(ip, self.override_port),
            Err(_) => SocksAddr::new_domain(self.override_address.clone(), self.override_port),
        }
    }
}

#[allow(dead_code)]
fn _peer(_: std::net::SocketAddr) {}
