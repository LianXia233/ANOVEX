//! Trojan inbound: TLS-terminating server that parses the password header and forwards
//! CONNECT requests through the router.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;
use tokio_util::sync::CancellationToken;

use anovex_common::addr::SocksAddr;

use super::socks::listen_addr;
use super::{open_tcp, open_udp_session, Inbound, InboundContext, InboundError};
use crate::trojan::{decode_udp_packet, encode_udp_packet, parse_request, CMD_CONNECT, CMD_UDP};

pub struct TrojanInbound {
    tag: String,
    listen: String,
    port: u16,
    password: String,
    acceptor: Option<TlsAcceptor>,
    handshake_timeout: Duration,
    ws: Option<crate::transport::WsConfig>,
    http_upgrade: Option<crate::transport::HttpUpgradeConfig>,
    http: Option<crate::transport::HttpConfig>,
    grpc: Option<crate::grpc::GrpcConfig>,
    http2: Option<crate::http2::Http2Config>,
    quic: Option<quinn::ServerConfig>,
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
            ws: None,
            http_upgrade: None,
            http: None,
            grpc: None,
            http2: None,
            quic: None,
        }
    }

    /// Enables the WebSocket transport (RFC 6455) layered on top of TLS.
    fn clear_transports(&mut self) {
        self.ws = None;
        self.http_upgrade = None;
        self.http = None;
        self.grpc = None;
        self.http2 = None;
        self.quic = None;
    }

    /// Enables the WebSocket transport (RFC 6455) layered on top of TLS.
    pub fn with_ws(mut self, config: crate::transport::WsConfig) -> Self {
        self.clear_transports();
        self.ws = Some(config);
        self
    }

    /// Enables the V2Ray HTTP Upgrade transport layered on top of TLS.
    pub fn with_http_upgrade(mut self, config: crate::transport::HttpUpgradeConfig) -> Self {
        self.clear_transports();
        self.http_upgrade = Some(config);
        self
    }

    /// Enables the V2Ray HTTP transport (HTTP/1.1 streaming) layered on top of TLS.
    pub fn with_http(mut self, config: crate::transport::HttpConfig) -> Self {
        self.clear_transports();
        self.http = Some(config);
        self
    }

    /// Enables the V2Ray gRPC transport layered on top of HTTP/2 (TLS ALPN `h2`).
    pub fn with_grpc(mut self, config: crate::grpc::GrpcConfig) -> Self {
        self.clear_transports();
        self.grpc = Some(config);
        self
    }

    /// Enables the HTTP/2 CONNECT transport (TLS ALPN `h2`).
    pub fn with_http2(mut self, config: crate::http2::Http2Config) -> Self {
        self.clear_transports();
        self.http2 = Some(config);
        self
    }

    /// Enables the QUIC transport (sing-box `v2rayquic`). QUIC owns its UDP socket and TLS 1.3,
    /// so the tokio-rustls acceptor is bypassed for this transport.
    pub fn with_quic(mut self, config: quinn::ServerConfig) -> Self {
        self.clear_transports();
        self.quic = Some(config);
        self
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
        if let Some(config) = self.quic.clone() {
            tracing::info!(tag = %self.tag, %addr, "trojan QUIC inbound listening");
            let me = Arc::clone(&self);
            let ctx = ctx.clone();
            crate::quic::spawn_quic_listener(
                addr,
                config,
                shutdown.clone(),
                move |stream, peer| {
                    let me = Arc::clone(&me);
                    let ctx = Arc::clone(&ctx);
                    tokio::spawn(async move {
                        if let Err(e) = me.serve_stream(Box::new(stream), peer, ctx).await {
                            tracing::debug!(error = %e, %peer, "trojan QUIC stream ended");
                        }
                    });
                },
            )
            .map_err(|source| InboundError::Bind {
                addr: addr.to_string(),
                source,
            })?;
            return Ok(());
        }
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
        self: Arc<Self>,
        stream: TcpStream,
        peer: SocketAddr,
        ctx: Arc<InboundContext>,
    ) -> Result<(), InboundError> {
        let mut stream: Box<dyn anovex_route::outbound::OutboundStream> = match &self.acceptor {
            Some(acceptor) => Box::new(
                tokio::time::timeout(self.handshake_timeout, acceptor.accept(stream))
                    .await
                    .map_err(|_| InboundError::Protocol("trojan TLS handshake timed out".into()))?
                    .map_err(|e| InboundError::Protocol(format!("trojan TLS: {e}")))?,
            ),
            None => Box::new(stream),
        };

        if self.http2.is_some() {
            let mut connection = h2::server::handshake(stream)
                .await
                .map_err(|e| InboundError::Protocol(format!("trojan http2 h2: {e}")))?;
            while let Some(request) = connection.accept().await {
                let (request, respond) = request
                    .map_err(|e| InboundError::Protocol(format!("trojan http2 request: {e}")))?;
                let bridged = match crate::http2::server_request(request, respond) {
                    Ok(s) => s,
                    Err(e) => {
                        tracing::debug!(error = %e, "trojan http2 rejected a CONNECT stream");
                        continue;
                    }
                };
                let me = Arc::clone(&self);
                let stream_ctx = Arc::clone(&ctx);
                tokio::spawn(async move {
                    if let Err(e) = me.serve_stream(bridged, peer, stream_ctx).await {
                        tracing::debug!(error = %e, %peer, "trojan http2 stream ended");
                    }
                });
            }
            return Ok(());
        } else if let Some(grpc) = &self.grpc {
            let service = if grpc.service_name.is_empty() {
                "GunService"
            } else {
                &grpc.service_name
            };
            let mut connection = h2::server::handshake(stream)
                .await
                .map_err(|e| InboundError::Protocol(format!("trojan grpc h2: {e}")))?;
            while let Some(request) = connection.accept().await {
                let (request, respond) = request
                    .map_err(|e| InboundError::Protocol(format!("trojan grpc request: {e}")))?;
                let bridged = match crate::grpc::server_request(request, respond, service) {
                    Ok(s) => s,
                    Err(e) => {
                        tracing::debug!(error = %e, "trojan grpc rejected a Tun stream");
                        continue;
                    }
                };
                let me = Arc::clone(&self);
                let stream_ctx = Arc::clone(&ctx);
                tokio::spawn(async move {
                    if let Err(e) = me.serve_stream(bridged, peer, stream_ctx).await {
                        tracing::debug!(error = %e, %peer, "trojan grpc stream ended");
                    }
                });
            }
            return Ok(());
        } else if let Some(http) = &self.http {
            let upgraded = crate::transport::http_server_handshake(
                stream,
                &http.path,
                http.host.as_deref(),
                http.method.as_deref(),
            )
            .await
            .map_err(|e| InboundError::Protocol(format!("trojan http transport: {e}")))?;
            stream = Box::new(upgraded);
        } else if let Some(ws) = &self.ws {
            let upgraded = crate::transport::server_handshake(stream, &ws.path)
                .await
                .map_err(|e| InboundError::Protocol(format!("trojan WS handshake: {e}")))?;
            stream = Box::new(upgraded);
        } else if let Some(hu) = &self.http_upgrade {
            let upgraded = crate::transport::httpupgrade_server_handshake(
                stream,
                &hu.path,
                hu.host.as_deref(),
            )
            .await
            .map_err(|e| InboundError::Protocol(format!("trojan httpupgrade handshake: {e}")))?;
            stream = Box::new(upgraded);
        }

        self.serve_stream(stream, peer, ctx).await
    }

    /// Reads the Trojan request header from an established stream and relays it to the router.
    async fn serve_stream(
        &self,
        mut stream: Box<dyn anovex_route::outbound::OutboundStream>,
        peer: SocketAddr,
        ctx: Arc<InboundContext>,
    ) -> Result<(), InboundError> {
        // Header layout: SHA224(hex, 56) CRLF(2) cmd(1) atyp(1) addr port CRLF(2).
        // Read the fixed 59 bytes (hash + CRLF + cmd), then the address type at index 59.
        let mut header = Vec::with_capacity(128);
        let mut prefix = [0u8; 59];
        tokio::time::timeout(self.handshake_timeout, stream.read_exact(&mut prefix))
            .await
            .map_err(|_| InboundError::Protocol("trojan header timed out".into()))??;
        header.extend_from_slice(&prefix);
        let mut atyp_byte = [0u8; 1];
        stream.read_exact(&mut atyp_byte).await?;
        header.push(atyp_byte[0]);
        let addr_len = match atyp_byte[0] {
            1 => 4,  // IPv4
            4 => 16, // IPv6
            3 => {
                let mut len = [0u8; 1];
                stream.read_exact(&mut len).await?;
                header.push(len[0]);
                len[0] as usize
            }
            other => {
                return Err(InboundError::Protocol(format!(
                    "trojan: unsupported address type {other}"
                )))
            }
        };
        // addr bytes + port(2) + trailing CRLF(2)
        let mut rest = vec![0u8; addr_len + 2 + 2];
        stream.read_exact(&mut rest).await?;
        header.extend_from_slice(&rest);
        let (cmd, target) = parse_request(&header, &self.password)
            .map_err(|e| InboundError::Protocol(format!("trojan header: {e}")))?;
        if cmd == CMD_UDP {
            return self.handle_udp(stream, peer, ctx).await;
        }
        if cmd != CMD_CONNECT {
            return Err(InboundError::Unsupported(format!(
                "trojan command {cmd} is not implemented"
            )));
        }

        let mut remote = open_tcp(&ctx, &target, peer, "tcp").await?;
        tokio::io::copy_bidirectional(&mut stream, &mut remote).await?;
        Ok(())
    }

    async fn handle_udp(
        &self,
        stream: Box<dyn anovex_route::outbound::OutboundStream>,
        peer: SocketAddr,
        ctx: Arc<InboundContext>,
    ) -> Result<(), InboundError> {
        let session = match open_udp_session(&ctx, &SocksAddr::unspecified_v4(0), peer).await {
            Ok(s) => Arc::new(s),
            Err(e) => {
                tracing::debug!(error = %e, "trojan udp outbound has no UDP support");
                return Ok(());
            }
        };
        let (mut reader_half, mut writer_half) = tokio::io::split(stream);
        let reader_session = Arc::clone(&session);
        let reader = tokio::spawn(async move {
            let mut reply_buf = vec![0u8; 64 * 1024];
            loop {
                match reader_session.recv_from(&mut reply_buf).await {
                    Ok((n, source)) if n > 0 => {
                        let packet = encode_udp_packet(&source, &reply_buf[..n]);
                        if writer_half.write_all(&packet).await.is_err()
                            || writer_half.flush().await.is_err()
                        {
                            break;
                        }
                    }
                    _ => break,
                }
            }
        });
        let mut len_bytes = [0u8; 2];
        loop {
            if reader_half.read_exact(&mut len_bytes).await.is_err() {
                break;
            }
            let len = u16::from_be_bytes(len_bytes) as usize;
            if !(3..=64 * 1024).contains(&len) {
                break;
            }
            let mut body = vec![0u8; len];
            if reader_half.read_exact(&mut body).await.is_err() {
                break;
            }
            let mut full = Vec::with_capacity(2 + len);
            full.extend_from_slice(&len_bytes);
            full.extend_from_slice(&body);
            match decode_udp_packet(&full) {
                Ok((target, payload)) => {
                    let payload = payload.to_vec();
                    if let Err(e) = session.send_to(&payload, &target).await {
                        tracing::debug!(target = %target, error = %e, "trojan udp send failed");
                    }
                }
                Err(e) => tracing::debug!(error = %e, "invalid trojan udp packet"),
            }
        }
        reader.abort();
        Ok(())
    }
}
