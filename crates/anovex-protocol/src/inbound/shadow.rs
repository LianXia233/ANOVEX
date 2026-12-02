//! Shadowsocks inbound: terminates AEAD Shadowsocks connections and forwards them through the
//! router, so anovex can act as a Shadowsocks server without any external core.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use anovex_common::addr::SocksAddr;
use anovex_route::outbound::{OutboundStream, OutboundUdp};
use async_trait::async_trait;
use tokio::net::{TcpListener, UdpSocket};
use tokio_util::sync::CancellationToken;

use super::socks::listen_addr;
use super::{open_tcp, open_udp_session, Inbound, InboundContext, InboundError};
use crate::shadow::{decode_udp_datagram, encode_udp_datagram, SsKey, SsStream};

const MAX_UDP_PACKET: usize = 64 * 1024;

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
        let udp_bind = match addr.ip() {
            IpAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), addr.port()),
            IpAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), addr.port()),
        };
        let udp = UdpSocket::bind(udp_bind)
            .await
            .map_err(|source| InboundError::Bind {
                addr: udp_bind.to_string(),
                source,
            })?;
        let udp = Arc::new(udp);
        tracing::info!(tag = %self.tag, %addr, "shadowsocks inbound listening (tcp+udp)");

        let udp_shutdown = shutdown.clone();
        let udp_ctx = ctx.clone();
        let udp_key = self.key.clone();
        let udp_tag = self.tag.clone();
        tokio::spawn(async move {
            if let Err(e) = Self::udp_loop(udp, udp_ctx, udp_key, udp_tag, udp_shutdown).await {
                tracing::debug!(error = %e, "shadowsocks udp loop ended");
            }
        });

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
    async fn udp_loop(
        socket: Arc<UdpSocket>,
        ctx: Arc<InboundContext>,
        key: Arc<SsKey>,
        tag: String,
        shutdown: CancellationToken,
    ) -> Result<(), InboundError> {
        // One outbound session per (client peer, target) pair; a reader task per session
        // relays decrypted replies back to the originating client as encrypted datagrams.
        type UdpSession = Arc<Box<dyn OutboundUdp>>;
        type SessionMap = Arc<tokio::sync::Mutex<HashMap<(SocketAddr, SocksAddr), UdpSession>>>;
        let sessions: SessionMap = Arc::new(tokio::sync::Mutex::new(HashMap::new()));
        let mut buf = vec![0u8; MAX_UDP_PACKET];
        loop {
            let (len, from) = tokio::select! {
                _ = shutdown.cancelled() => break,
                recv = socket.recv_from(&mut buf) => recv.map_err(InboundError::Io)?,
            };
            let (target, payload) = match decode_udp_datagram(&key, &buf[..len]) {
                Ok(v) => v,
                Err(e) => {
                    tracing::debug!(error = %e, "invalid shadowsocks udp datagram");
                    continue;
                }
            };
            let cache_key = (from, target.clone());
            let session = {
                let mut map = sessions.lock().await;
                if let Some(existing) = map.get(&cache_key) {
                    Arc::clone(existing)
                } else {
                    let session = match open_udp_session(&ctx, &target, from).await {
                        Ok(s) => Arc::new(s),
                        Err(e) => {
                            tracing::debug!(target = %target, error = %e, "ss udp route failed");
                            continue;
                        }
                    };
                    let reader_session = Arc::clone(&session);
                    let reader_socket = Arc::clone(&socket);
                    let reader_key = key.clone();
                    let reader_target = target.clone();
                    let reader_from = from;
                    let reader_tag = tag.clone();
                    tokio::spawn(async move {
                        let mut reply = vec![0u8; MAX_UDP_PACKET];
                        loop {
                            match reader_session.recv_from(&mut reply).await {
                                Ok((n, _source)) if n > 0 => {
                                    if let Ok(wire) = encode_udp_datagram(
                                        &reader_key,
                                        &reader_target,
                                        &reply[..n],
                                    ) {
                                        let _ = reader_socket.send_to(&wire, reader_from).await;
                                    }
                                }
                                _ => break,
                            }
                        }
                        tracing::debug!(tag = %reader_tag, "ss udp session ended");
                    });
                    map.insert(cache_key, Arc::clone(&session));
                    session
                }
            };
            if let Err(e) = session.send_to(&payload, &target).await {
                tracing::debug!(target = %target, error = %e, "ss udp send failed");
            }
        }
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
