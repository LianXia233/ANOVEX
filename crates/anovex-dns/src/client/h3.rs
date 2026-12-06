//! DNS over HTTP/3 (DoH3, RFC 9250).
//!
//! DoH3 carries one DNS message per HTTP/3 request. The client sends a POST with
//! `Content-Type: application/dns-message` and reads the response body as a raw DNS
//! wire message. HTTP/3 runs over QUIC with ALPN `h3`. A single QUIC/HTTP/3 connection
//! is reused across queries; when the connection closes or a query fails it is rebuilt
//! transparently on the next query.

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use bytes::{Buf, Bytes};
use futures::future;
use h3::client::SendRequest;
use h3_quinn::OpenStreams;
use quinn::{ClientConfig, Endpoint};
use tokio::sync::Mutex;

use anovex_common::addr::SocksAddr;

use super::quic_detour::detour_quic_endpoint;
use super::udp::DatagramConnector;
use super::{verify_response, DnsError, Exchange};
use crate::message::Message;
use crate::tls_client::{self, TlsClientOptions};

const H3_ALPN: &str = "h3";

/// A live HTTP/3 connection: the request sender plus the driver task that keeps the
/// connection polled. Cloning the sender shares the connection; dropping every sender
/// (including the one held here) makes h3 close the connection with HTTP_NO_ERROR.
struct H3Session {
    sender: SendRequest<OpenStreams, Bytes>,
}

pub struct H3Transport {
    tag: String,
    server: SocksAddr,
    server_name: String,
    url: String,
    timeout: Duration,
    client_config: ClientConfig,
    connector: Option<Arc<dyn DatagramConnector>>,
    endpoint: Mutex<Option<(Endpoint, bool)>>,
    session: Mutex<Option<H3Session>>,
}

impl std::fmt::Debug for H3Transport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("H3Transport")
            .field("tag", &self.tag)
            .field("server", &self.server)
            .field("server_name", &self.server_name)
            .field("url", &self.url)
            .finish()
    }
}

impl H3Transport {
    pub fn new(
        tag: impl Into<String>,
        server: SocksAddr,
        server_name: impl Into<String>,
        path: Option<&str>,
        timeout: Duration,
        insecure: bool,
        extra_ca_pem: Option<String>,
    ) -> Result<Self, DnsError> {
        Self::build(
            tag,
            server,
            server_name,
            path,
            timeout,
            insecure,
            extra_ca_pem,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn with_connector(
        tag: impl Into<String>,
        server: SocksAddr,
        server_name: impl Into<String>,
        path: Option<&str>,
        timeout: Duration,
        insecure: bool,
        extra_ca_pem: Option<String>,
        connector: Arc<dyn DatagramConnector>,
    ) -> Result<Self, DnsError> {
        Self::build(
            tag,
            server,
            server_name,
            path,
            timeout,
            insecure,
            extra_ca_pem,
            Some(connector),
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn build(
        tag: impl Into<String>,
        server: SocksAddr,
        server_name: impl Into<String>,
        path: Option<&str>,
        timeout: Duration,
        insecure: bool,
        extra_ca_pem: Option<String>,
        connector: Option<Arc<dyn DatagramConnector>>,
    ) -> Result<Self, DnsError> {
        let rustls_config = tls_client::client_config(&TlsClientOptions {
            alpn: vec![H3_ALPN.to_string()],
            insecure,
            extra_ca_pem,
            min_version: Some("1.3".into()),
            max_version: Some("1.3".into()),
        })
        .map_err(|e| DnsError::Tls(e.to_string()))?;
        let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(Arc::clone(&rustls_config))
            .map_err(|e| DnsError::Tls(format!("DoH3 QUIC crypto setup: {e}")))?;
        let client_config = ClientConfig::new(Arc::new(crypto));
        let server_name = server_name.into();
        let mut host = server.host_string();
        if host.parse::<std::net::Ipv6Addr>().is_ok() {
            // URI authorities require brackets around IPv6 literals.
            host = format!("[{host}]");
        }
        let port = server.port();
        let path = path.filter(|p| !p.is_empty()).unwrap_or("/dns-query");
        let url = format!("https://{host}:{port}{path}");
        Ok(Self {
            tag: tag.into(),
            server,
            server_name,
            url,
            timeout,
            client_config,
            connector,
            endpoint: Mutex::new(None),
            session: Mutex::new(None),
        })
    }

    async fn resolve_server(&self) -> Result<SocketAddr, DnsError> {
        if let Some(addr) = self.server.as_socket_addr() {
            return Ok(addr);
        }
        let host = self.server.host_string();
        let port = self.server.port();
        let addrs = tokio::net::lookup_host((host.clone(), port))
            .await
            .map_err(|e| DnsError::Io(format!("resolve DoH3 server `{host}`: {e}")))?;
        let all: Vec<_> = addrs.collect();
        all.iter()
            .find(|a| a.is_ipv4())
            .or_else(|| all.first())
            .copied()
            .ok_or_else(|| DnsError::Io(format!("DoH3 server `{host}` resolved to no address")))
    }

    async fn endpoint(&self, target: SocketAddr) -> Result<Endpoint, DnsError> {
        let want_v4 = target.is_ipv4();
        let mut guard = self.endpoint.lock().await;
        if let Some((endpoint, is_v4)) = guard.as_ref() {
            if *is_v4 == want_v4 {
                return Ok(endpoint.clone());
            }
        }
        let bind: SocketAddr = if want_v4 {
            "0.0.0.0:0"
                .parse()
                .expect("literal wildcard address is valid")
        } else {
            "[::]:0".parse().expect("literal wildcard address is valid")
        };
        let mut endpoint = Endpoint::client(bind)
            .map_err(|e| DnsError::Io(format!("create DoH3 endpoint: {e}")))?;
        endpoint.set_default_client_config(self.client_config.clone());
        *guard = Some((endpoint.clone(), want_v4));
        Ok(endpoint)
    }

    /// Returns a fresh sender clone, establishing (or rebuilding) the HTTP/3 connection
    /// when none is cached. The lock is held across setup so concurrent queries share one
    /// connection instead of racing to open several.
    async fn sender(&self) -> Result<SendRequest<OpenStreams, Bytes>, DnsError> {
        let mut guard = self.session.lock().await;
        if let Some(session) = guard.as_ref() {
            return Ok(session.sender.clone());
        }
        let (endpoint, addr) = if let Some(connector) = &self.connector {
            detour_quic_endpoint(connector, &self.server, self.client_config.clone()).await?
        } else {
            let addr = self.resolve_server().await?;
            (self.endpoint(addr).await?, addr)
        };
        let connecting = endpoint
            .connect(addr, &self.server_name)
            .map_err(|e| DnsError::Io(format!("DoH3 connect to {addr}: {e}")))?;
        let quinn_conn = connecting
            .await
            .map_err(|e| DnsError::Io(format!("DoH3 handshake with {addr}: {e}")))?;
        let h3_conn = h3_quinn::Connection::new(quinn_conn);
        let (mut driver, sender) = h3::client::new(h3_conn)
            .await
            .map_err(|e| DnsError::Io(format!("DoH3 HTTP/3 setup: {e}")))?;
        // The connection driver must be polled continuously for requests to progress.
        tokio::spawn(async move {
            let _ = future::poll_fn(|cx| driver.poll_close(cx)).await;
        });
        let sender = sender.clone();
        *guard = Some(H3Session {
            sender: sender.clone(),
        });
        Ok(sender)
    }

    fn invalidate_session(&self) {
        if let Ok(mut guard) = self.session.try_lock() {
            guard.take();
        }
    }

    async fn exchange_once(&self, query: &Message) -> Result<Message, DnsError> {
        let mut sender = self.sender().await?;
        let bytes = query.to_bytes();
        let url = self.url.clone();
        let io_fut = async {
            let request = http::Request::builder()
                .method(http::Method::POST)
                .uri(&url)
                .header(http::header::CONTENT_TYPE, "application/dns-message")
                .header(http::header::ACCEPT, "application/dns-message")
                .body(())
                .map_err(|e| io::Error::other(format!("build DoH3 request: {e}")))?;
            let mut stream = sender
                .send_request(request)
                .await
                .map_err(|e| io::Error::other(format!("DoH3 send_request: {e}")))?;
            stream
                .send_data(Bytes::from(bytes))
                .await
                .map_err(|e| io::Error::other(format!("DoH3 send_data: {e}")))?;
            stream
                .finish()
                .await
                .map_err(|e| io::Error::other(format!("DoH3 finish request: {e}")))?;
            let response = stream
                .recv_response()
                .await
                .map_err(|e| io::Error::other(format!("DoH3 recv_response: {e}")))?;
            if !response.status().is_success() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("DoH3 HTTP status {}", response.status()),
                ));
            }
            let mut body = Vec::new();
            while let Some(mut chunk) = stream
                .recv_data()
                .await
                .map_err(|e| io::Error::other(format!("DoH3 recv_data: {e}")))?
            {
                body.extend_from_slice(chunk.chunk());
                chunk.advance(chunk.remaining());
                // Check *while* reading: the old post-loop check let the peer stream as much
                // as it liked before anything was rejected.
                if body.len() > 65535 {
                    self.invalidate_session();
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("DoH3 response body exceeds {}", body.len()),
                    ));
                }
            }
            if body.len() < 12 || body.len() > 65535 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("invalid DoH3 response length {}", body.len()),
                ));
            }
            Ok(body)
        };
        let body = match tokio::time::timeout(self.timeout, io_fut).await {
            Ok(Ok(body)) => body,
            Ok(Err(e)) => return Err(DnsError::Io(e.to_string())),
            Err(_) => return Err(DnsError::Timeout),
        };
        let response = Message::parse(&body).map_err(|e| DnsError::Protocol(e.to_string()))?;
        verify_response(query, &response)?;
        Ok(response)
    }
}

#[async_trait]
impl Exchange for H3Transport {
    async fn exchange(&self, query: &Message) -> Result<Message, DnsError> {
        let mut last_error = None;
        for attempt in 0..2 {
            match self.exchange_once(query).await {
                Ok(response) => return Ok(response),
                Err(e) => {
                    // Drop the failed connection so the retry re-dials a fresh one.
                    self.invalidate_session();
                    last_error = Some(e);
                    if attempt == 1 {
                        break;
                    }
                }
            }
        }
        Err(last_error.unwrap_or_else(|| DnsError::Io("DoH3 exchange failed".into())))
    }

    fn tag(&self) -> &str {
        &self.tag
    }

    fn kind(&self) -> &'static str {
        "h3"
    }

    fn default_timeout(&self) -> Duration {
        self.timeout
    }

    /// Drops the cached HTTP/3 connection so the next query re-dials. Concrete effect of
    /// `RestartDnsServer` / `ResetConnectionPool` recovery actions for DoH3 upstreams.
    fn reset_pool(&self) {
        self.invalidate_session();
    }
}
