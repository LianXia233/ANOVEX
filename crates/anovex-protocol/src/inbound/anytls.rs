//! AnyTLS inbound: TLS + SHA-256 password auth + multiplexed stream sessions.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tokio_rustls::TlsAcceptor;
use tokio_util::sync::CancellationToken;

use super::socks::listen_addr;
use super::{open_tcp, Inbound, InboundContext, InboundError};
use crate::anytls::{
    heart_response, pump_stream, read_frame, server_authenticate, server_settings, syn_target,
    synack, writer_task, Frame, PaddingScheme, PaddingState, PshEvent, CMD_FIN, CMD_HEART_REQUEST,
    CMD_PSH, CMD_SETTINGS, CMD_SYN, CMD_UPDATE_PADDING, CMD_WASTE, MAX_STREAMS,
};

pub struct AnyTlsInbound {
    tag: String,
    listen: String,
    port: u16,
    password: String,
    acceptor: TlsAcceptor,
    timeout: Duration,
}

impl AnyTlsInbound {
    pub fn new(
        tag: impl Into<String>,
        listen: impl Into<String>,
        port: u16,
        password: String,
        acceptor: TlsAcceptor,
        timeout: Duration,
    ) -> Self {
        Self {
            tag: tag.into(),
            listen: listen.into(),
            port,
            password,
            acceptor,
            timeout,
        }
    }
}

#[async_trait]
impl Inbound for AnyTlsInbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn kind(&self) -> &'static str {
        "anytls"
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
        tracing::info!(tag = %self.tag, %addr, "anytls inbound listening");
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
                                tracing::debug!(error = %e, %peer, "anytls connection ended");
                            }
                        });
                    }
                }
            }
        });
        Ok(())
    }
}

impl AnyTlsInbound {
    async fn handle(
        &self,
        stream: tokio::net::TcpStream,
        peer: SocketAddr,
        ctx: Arc<InboundContext>,
    ) -> Result<(), InboundError> {
        let mut tls = tokio::time::timeout(self.timeout, self.acceptor.accept(stream))
            .await
            .map_err(|_| InboundError::Protocol("anytls TLS handshake timed out".into()))?
            .map_err(|e| InboundError::Protocol(format!("anytls TLS: {e}")))?;
        tokio::time::timeout(self.timeout, server_authenticate(&mut tls, &self.password))
            .await
            .map_err(|_| InboundError::Protocol("anytls authentication timed out".into()))?
            .map_err(|e| InboundError::Protocol(format!("anytls auth: {e}")))?;

        let settings = server_settings();
        tls.write_all(&settings.encode()).await?;
        tls.flush().await?;

        let (mut reader, writer) = tokio::io::split(tls);
        let (frame_tx, frame_rx) = mpsc::channel::<Frame>(64);
        let padding = PaddingState::shared(PaddingScheme::default_scheme());
        let writer_padding = std::sync::Arc::clone(&padding);
        tokio::spawn(async move {
            writer_task(writer, frame_rx, writer_padding).await;
        });

        let mut streams: HashMap<u32, mpsc::Sender<PshEvent>> = HashMap::new();
        loop {
            let frame = match read_frame(&mut reader).await {
                Ok(frame) => frame,
                Err(_) => break,
            };
            match frame.command {
                CMD_SYN => {
                    if streams.len() >= MAX_STREAMS {
                        let _ = frame_tx
                            .send(Frame {
                                command: crate::anytls::CMD_SYNACK,
                                stream_id: frame.stream_id,
                                data: Bytes::from(format!("too many streams ({MAX_STREAMS})")),
                            })
                            .await;
                        continue;
                    }
                    let target = match syn_target(&frame.data) {
                        Ok(target) => target,
                        Err(e) => {
                            let _ = frame_tx
                                .send(Frame {
                                    command: crate::anytls::CMD_SYNACK,
                                    stream_id: frame.stream_id,
                                    data: Bytes::from(format!("bad target: {e}")),
                                })
                                .await;
                            continue;
                        }
                    };
                    let (event_tx, event_rx) = mpsc::channel::<PshEvent>(64);
                    streams.insert(frame.stream_id, event_tx);
                    let frames = frame_tx.clone();
                    let ctx = ctx.clone();
                    let timeout = self.timeout;
                    let id = frame.stream_id;
                    tokio::spawn(async move {
                        let remote = match tokio::time::timeout(
                            timeout,
                            open_tcp(&ctx, &target, peer, "anytls"),
                        )
                        .await
                        {
                            Ok(Ok(remote)) => remote,
                            Ok(Err(e)) => {
                                let _ = frames
                                    .send(Frame {
                                        command: crate::anytls::CMD_SYNACK,
                                        stream_id: id,
                                        data: Bytes::from(format!("{e}")),
                                    })
                                    .await;
                                return;
                            }
                            Err(_) => {
                                let _ = frames
                                    .send(Frame {
                                        command: crate::anytls::CMD_SYNACK,
                                        stream_id: id,
                                        data: Bytes::from_static(b"connect timeout"),
                                    })
                                    .await;
                                return;
                            }
                        };
                        let _ = frames.send(synack(id)).await;
                        pump_stream(id, event_rx, frames, remote).await;
                    });
                }
                CMD_PSH => {
                    if let Some(tx) = streams.get(&frame.stream_id) {
                        let _ = tx.send(PshEvent::Data(frame.data.clone())).await;
                    }
                }
                CMD_FIN => {
                    if let Some(tx) = streams.remove(&frame.stream_id) {
                        let _ = tx.send(PshEvent::Fin).await;
                    }
                }
                CMD_HEART_REQUEST => {
                    let _ = frame_tx.send(heart_response(frame.stream_id)).await;
                }
                CMD_SETTINGS => {
                    // Advertise the server's padding scheme when the client's MD5 differs, so the
                    // client reshapes its traffic instead of silently using its own scheme.
                    let peer = String::from_utf8_lossy(&frame.data);
                    let peer_md5 = peer
                        .split('\n')
                        .find_map(|line| line.strip_prefix("padding-md5="))
                        .unwrap_or_default()
                        .trim()
                        .to_string();
                    // Scope the guard so it is never held across the loop's await point.
                    let scheme_differs = {
                        let state = padding.lock();
                        !peer_md5.is_empty() && peer_md5 != state.md5_hex()
                    };
                    if scheme_differs {
                        let raw = PaddingScheme::default_scheme().raw_scheme().to_string();
                        let _ = frame_tx
                            .send(Frame {
                                command: CMD_UPDATE_PADDING,
                                stream_id: 0,
                                data: bytes::Bytes::from(raw),
                            })
                            .await;
                    }
                }
                CMD_UPDATE_PADDING | CMD_WASTE => {}
                _ => {}
            }
        }
        for (_, tx) in streams {
            let _ = tx.send(PshEvent::Fin).await;
        }
        Ok(())
    }
}
