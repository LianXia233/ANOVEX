//! QUIC proxy transport (`transport/quic`, sing-box `v2rayquic` compatible).
//!
//! Unlike the HTTP-based transports (WS / gRPC / HTTP2) which are layered on top of an
//! already-established TCP+TLS connection, QUIC *is* the transport: it owns the UDP socket and
//! provides TLS 1.3 itself. Each proxy connection is carried by one bidirectional QUIC stream and
//! a single QUIC connection is reused across streams (multiplexing), matching sing-box's
//! `v2rayquic` transport.
//!
//! There is deliberately no custom authentication header: authentication is provided entirely by
//! TLS (peer certificate / PSK), exactly as in sing-box. The ALPN defaults to `h3` when the TLS
//! configuration does not specify one.
//!
//! The module exposes:
//! - [`QuicClient`] — outbound side: lazily builds a quinn endpoint, reuses one connection and
//!   opens a fresh bidirectional stream per proxy connection.
//! - [`QuicStream`] — a bidirectional QUIC stream exposed as `AsyncRead + AsyncWrite`.
//! - [`quic_server_config`] — builds a quinn server config from PEM cert/key for inbounds.

use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use anovex_common::addr::SocksAddr;
use anovex_dns::tls_client::{client_config, server_name, TlsClientOptions};
use anovex_route::outbound::{OutboundError, OutboundStream};
use quinn::{ClientConfig, Connection, Endpoint, RecvStream, SendStream};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::Mutex;

/// QUIC transport configuration. Kept intentionally minimal to mirror sing-box's
/// `V2RayQUICOptions`, which carries no extra fields beyond the shared TLS settings.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct QuicConfig {
    /// Optional idle timeout hint. When set, forwarded to the QUIC transport config.
    pub idle_timeout: Option<Duration>,
}

/// A bidirectional QUIC stream exposed as a raw byte stream for the proxy handshake + payload.
pub struct QuicStream {
    recv: RecvStream,
    send: SendStream,
}

impl QuicStream {
    pub fn new(recv: RecvStream, send: SendStream) -> Self {
        Self { recv, send }
    }
}

impl AsyncRead for QuicStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        AsyncRead::poll_read(Pin::new(&mut self.recv), cx, buf)
    }
}

impl AsyncWrite for QuicStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        AsyncWrite::poll_write(Pin::new(&mut self.send), cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        AsyncWrite::poll_flush(Pin::new(&mut self.send), cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        AsyncWrite::poll_shutdown(Pin::new(&mut self.send), cx)
    }
}

/// Builds a quinn client config from the shared TLS options. QUIC mandates TLS 1.3; the client
/// config helper already negotiates 1.3 and the quinn adapter enforces the ALPN requirement.
fn build_client_config(
    server_name: &str,
    alpn: Vec<String>,
    insecure: bool,
    idle_timeout: Option<Duration>,
) -> Result<(ClientConfig, String), String> {
    let alpn = if alpn.is_empty() {
        vec!["h3".to_string()]
    } else {
        alpn
    };
    let rustls_config = client_config(&TlsClientOptions {
        alpn,
        insecure,
        min_version: Some("1.3".into()),
        max_version: Some("1.3".into()),
        ..Default::default()
    })
    .map_err(|e| format!("quic TLS setup: {e}"))?;
    let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(Arc::clone(&rustls_config))
        .map_err(|e| format!("quic crypto setup: {e}"))?;
    let mut config = ClientConfig::new(Arc::new(crypto));
    if let Some(timeout) = idle_timeout {
        let mut transport = quinn::TransportConfig::default();
        transport.max_idle_timeout(Some(
            quinn::VarInt::from_u64(timeout.as_millis() as u64)
                .map_err(|_| "quic idle timeout too large".to_string())?
                .into(),
        ));
        config.transport_config(Arc::new(transport));
    }
    Ok((config, server_name.to_string()))
}

/// Outbound QUIC transport: owns a UDP endpoint and multiplexes proxy connections over a single
/// reused QUIC connection (re-established transparently if the peer closes it).
pub struct QuicClient {
    server: SocksAddr,
    server_name: String,
    client_config: ClientConfig,
    timeout: Duration,
    endpoint: Mutex<Option<Endpoint>>,
    connection: Mutex<Option<Connection>>,
    /// Proxy-server nameserver (`dns.proxy_server_nameserver`); resolves node domains only.
    resolver: Option<Arc<dyn anovex_common::dial::DomainResolver>>,
}

impl std::fmt::Debug for QuicClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("QuicClient")
            .field("server", &self.server)
            .field("server_name", &self.server_name)
            .finish()
    }
}

impl QuicClient {
    pub fn new(
        server: SocksAddr,
        server_name_override: Option<String>,
        alpn: Vec<String>,
        insecure: bool,
        timeout: Duration,
        config: &QuicConfig,
    ) -> Result<Self, String> {
        let name = server_name_override.unwrap_or_else(|| server.host_string());
        // Validate the SNI early so configuration errors surface before the first dial.
        server_name(&name).map_err(|e| format!("quic SNI: {e}"))?;
        let (client_config, server_name) =
            build_client_config(&name, alpn, insecure, config.idle_timeout)?;
        Ok(Self {
            server,
            server_name,
            client_config,
            timeout,
            endpoint: Mutex::new(None),
            connection: Mutex::new(None),
            resolver: None,
        })
    }

    /// Scopes node-domain resolution to the proxy-server nameserver (`dns.proxy_server_nameserver`).
    pub fn with_resolver(
        mut self,
        resolver: Option<Arc<dyn anovex_common::dial::DomainResolver>>,
    ) -> Self {
        self.resolver = resolver;
        self
    }

    async fn endpoint(&self) -> Result<Endpoint, OutboundError> {
        let mut guard = self.endpoint.lock().await;
        if let Some(endpoint) = guard.as_ref() {
            return Ok(endpoint.clone());
        }
        let bind: SocketAddr = "0.0.0.0:0"
            .parse()
            .expect("literal wildcard address is valid");
        let mut endpoint = Endpoint::client(bind)
            .map_err(|e| OutboundError::Io(io::Error::other(format!("quic endpoint: {e}"))))?;
        endpoint.set_default_client_config(self.client_config.clone());
        *guard = Some(endpoint.clone());
        Ok(endpoint)
    }

    async fn resolve_server(&self) -> Result<SocketAddr, OutboundError> {
        if let Some(addr) = self.server.as_socket_addr() {
            return Ok(addr);
        }
        let host = self.server.host_string();
        let port = self.server.port();
        if let Some(resolver) = &self.resolver {
            let addrs = resolver.resolve(&host, port).await.map_err(|e| {
                OutboundError::Resolve(format!("resolve quic server `{host}`: {e}"))
            })?;
            return addrs.into_iter().next().ok_or_else(|| {
                OutboundError::Resolve(format!("quic server `{host}` has no address"))
            });
        }
        // No profile nameserver: fail closed instead of leaking the node domain to the
        // system resolver (cross-profile leakage / possible proxy loop).
        Err(OutboundError::Resolve(format!(
            "refusing to resolve quic server `{host}` through the system resolver: \
             this profile has no proxy-server nameserver"
        )))
    }

    async fn connection(&self) -> Result<Connection, OutboundError> {
        let existing = self.connection.lock().await;
        if let Some(conn) = existing.as_ref() {
            if conn.close_reason().is_none() {
                return Ok(conn.clone());
            }
        }
        drop(existing);

        let endpoint = self.endpoint().await?;
        let addr = self.resolve_server().await?;
        let connecting = endpoint
            .connect(addr, &self.server_name)
            .map_err(|e| OutboundError::Io(io::Error::other(format!("quic connect: {e}"))))?;
        let conn = tokio::time::timeout(self.timeout, connecting)
            .await
            .map_err(|_| {
                OutboundError::Io(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "quic handshake timeout",
                ))
            })?
            .map_err(|e| OutboundError::Io(io::Error::other(format!("quic handshake: {e}"))))?;
        let mut guard = self.connection.lock().await;
        *guard = Some(conn.clone());
        Ok(conn)
    }

    /// Opens a fresh bidirectional stream on the reused connection. If the cached connection was
    /// closed by the peer between the check and `open_bi`, a new one is established and retried.
    pub async fn dial(&self) -> Result<Box<dyn OutboundStream>, OutboundError> {
        let mut conn = self.connection().await?;
        match conn.open_bi().await {
            Ok((send, recv)) => Ok(Box::new(QuicStream::new(recv, send))),
            Err(first) => {
                tracing::debug!(error = %first, "quic open_bi on cached connection failed, retrying");
                let mut guard = self.connection.lock().await;
                *guard = None;
                drop(guard);
                conn = self.connection().await?;
                let (send, recv) = conn.open_bi().await.map_err(|e| {
                    OutboundError::Io(io::Error::other(format!("quic open_bi: {e}")))
                })?;
                Ok(Box::new(QuicStream::new(recv, send)))
            }
        }
    }
}

/// Starts a QUIC listener on `addr` and invokes `handler` for every accepted bidirectional
/// stream. Each connection is kept alive while its streams are active; accept errors and peer
/// disconnects are logged and skipped so one bad connection cannot tear down the listener.
///
/// The handler receives the raw QUIC stream (already TLS-protected by the QUIC layer) and the
/// remote address, letting protocol inbounds (VLESS / Trojan) reuse their `serve_stream` logic
/// without any tokio-rustls acceptor in between.
pub fn spawn_quic_listener<F>(
    addr: SocketAddr,
    config: quinn::ServerConfig,
    shutdown: tokio_util::sync::CancellationToken,
    handler: F,
) -> io::Result<()>
where
    F: Fn(QuicStream, SocketAddr) + Send + Sync + 'static,
{
    let endpoint = Endpoint::server(config, addr)?;
    let handler = Arc::new(handler);
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = shutdown.cancelled() => {
                    endpoint.close(0u32.into(), b"shutdown");
                    break;
                }
                incoming = endpoint.accept() => {
                    let Some(incoming) = incoming else { break };
                    let handler = Arc::clone(&handler);
                    tokio::spawn(async move {
                        let peer = incoming.remote_address();
                        let Ok(conn) = incoming.await else { return };
                        loop {
                            match conn.accept_bi().await {
                                Ok((send, recv)) => {
                                    handler(QuicStream::new(recv, send), peer);
                                }
                                Err(e) => {
                                    tracing::debug!(error = %e, %peer, "quic accept_bi ended");
                                    break;
                                }
                            }
                        }
                    });
                }
            }
        }
    });
    Ok(())
}

/// Builds a quinn server config from PEM-encoded certificate and private key. The ALPN list
/// defaults to `h3` when empty, matching the client side and sing-box.
pub fn quic_server_config(
    cert_pem: &str,
    key_pem: &str,
    alpn: &[String],
) -> io::Result<quinn::ServerConfig> {
    let certs: Vec<_> = rustls_pemfile::certs(&mut cert_pem.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("certificate PEM: {e}")))?;
    if certs.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "no certificate in PEM",
        ));
    }
    let key = rustls_pemfile::private_key(&mut key_pem.as_bytes())
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("key PEM: {e}")))?
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "no private key in PEM"))?;

    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut rustls_config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| io::Error::other(format!("TLS versions: {e}")))?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("certificate/key mismatch: {e}"),
            )
        })?;
    let alpn = if alpn.is_empty() {
        vec![b"h3".to_vec()]
    } else {
        alpn.iter().map(|s| s.as_bytes().to_vec()).collect()
    };
    rustls_config.alpn_protocols = alpn;
    let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(rustls_config)
        .map_err(|e| io::Error::other(format!("quic server crypto: {e}")))?;
    Ok(quinn::ServerConfig::with_crypto(Arc::new(crypto)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quic_config_default_is_empty() {
        let config = QuicConfig::default();
        assert!(config.idle_timeout.is_none());
    }

    #[test]
    fn quic_stream_is_outbound_stream() {
        fn assert_outbound_stream<T: OutboundStream>() {}
        assert_outbound_stream::<QuicStream>();
    }
}
