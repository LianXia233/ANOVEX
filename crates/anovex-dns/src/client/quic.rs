//! DNS over QUIC (DoQ, RFC 9250).
//!
//! DoQ carries one DNS message per QUIC bidirectional stream. The message is prefixed with a
//! two-byte big-endian length (identical framing to TCP/DoT). The client opens a fresh stream for
//! every query, writes the framed request, finishes the send side, then reads one framed response.
//! A single QUIC connection is reused across queries and transparently rebuilt if it is closed.

use std::io;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use quinn::{ClientConfig, Connection, Endpoint};
use tokio::sync::Mutex;

use anovex_common::addr::SocksAddr;

use super::quic_detour::detour_quic_endpoint;
use super::udp::DatagramConnector;
use super::{verify_response, DnsError, Exchange};
use crate::message::Message;
use crate::tls_client::{self, TlsClientOptions};

const DOQ_ALPN: &str = "doq";

pub struct QuicTransport {
    tag: String,
    server: SocksAddr,
    server_name: String,
    timeout: Duration,
    client_config: ClientConfig,
    connector: Option<Arc<dyn DatagramConnector>>,
    endpoint: Mutex<Option<(Endpoint, bool)>>,
    connection: Mutex<Option<Connection>>,
}

impl std::fmt::Debug for QuicTransport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("QuicTransport")
            .field("tag", &self.tag)
            .field("server", &self.server)
            .field("server_name", &self.server_name)
            .finish()
    }
}

impl QuicTransport {
    pub fn new(
        tag: impl Into<String>,
        server: SocksAddr,
        server_name: impl Into<String>,
        timeout: Duration,
        insecure: bool,
        extra_ca_pem: Option<String>,
    ) -> Result<Self, DnsError> {
        Self::build(
            tag,
            server,
            server_name,
            timeout,
            insecure,
            extra_ca_pem,
            None,
        )
    }

    pub fn with_connector(
        tag: impl Into<String>,
        server: SocksAddr,
        server_name: impl Into<String>,
        timeout: Duration,
        insecure: bool,
        extra_ca_pem: Option<String>,
        connector: Arc<dyn DatagramConnector>,
    ) -> Result<Self, DnsError> {
        Self::build(
            tag,
            server,
            server_name,
            timeout,
            insecure,
            extra_ca_pem,
            Some(connector),
        )
    }

    fn build(
        tag: impl Into<String>,
        server: SocksAddr,
        server_name: impl Into<String>,
        timeout: Duration,
        insecure: bool,
        extra_ca_pem: Option<String>,
        connector: Option<Arc<dyn DatagramConnector>>,
    ) -> Result<Self, DnsError> {
        let rustls_config = tls_client::client_config(&TlsClientOptions {
            alpn: vec![DOQ_ALPN.to_string()],
            insecure,
            extra_ca_pem,
            min_version: Some("1.3".into()),
            max_version: Some("1.3".into()),
        })
        .map_err(|e| DnsError::Tls(e.to_string()))?;
        let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(Arc::clone(&rustls_config))
            .map_err(|e| DnsError::Tls(format!("DoQ QUIC crypto setup: {e}")))?;
        let client_config = ClientConfig::new(Arc::new(crypto));
        Ok(Self {
            tag: tag.into(),
            server,
            server_name: server_name.into(),
            timeout,
            client_config,
            connector,
            endpoint: Mutex::new(None),
            connection: Mutex::new(None),
        })
    }

    async fn resolve_server(&self) -> Result<std::net::SocketAddr, DnsError> {
        if let Some(addr) = self.server.as_socket_addr() {
            return Ok(addr);
        }
        let host = self.server.host_string();
        let port = self.server.port();
        let addrs = tokio::net::lookup_host((host.clone(), port))
            .await
            .map_err(|e| DnsError::Io(format!("resolve DoQ server `{host}`: {e}")))?;
        let all: Vec<_> = addrs.collect();
        // Prefer IPv4 unless the upstream is IPv6-only: the endpoint is bound to the matching
        // family (a v4-bound QUIC endpoint rejects v6 destinations with EINVAL).
        all.iter()
            .find(|a| a.is_ipv4())
            .or_else(|| all.first())
            .copied()
            .ok_or_else(|| DnsError::Io(format!("DoQ server `{host}` resolved to no address")))
    }

    async fn endpoint(&self, target: std::net::SocketAddr) -> Result<Endpoint, DnsError> {
        let want_v4 = target.is_ipv4();
        let mut guard = self.endpoint.lock().await;
        if let Some((endpoint, is_v4)) = guard.as_ref() {
            if *is_v4 == want_v4 {
                return Ok(endpoint.clone());
            }
        }
        let bind: std::net::SocketAddr = if want_v4 {
            "0.0.0.0:0"
                .parse()
                .expect("literal wildcard address is valid")
        } else {
            "[::]:0".parse().expect("literal wildcard address is valid")
        };
        let mut endpoint = Endpoint::client(bind)
            .map_err(|e| DnsError::Io(format!("create DoQ endpoint: {e}")))?;
        endpoint.set_default_client_config(self.client_config.clone());
        *guard = Some((endpoint.clone(), want_v4));
        Ok(endpoint)
    }

    async fn connection(&self) -> Result<Connection, DnsError> {
        {
            let guard = self.connection.lock().await;
            if let Some(conn) = guard.as_ref() {
                if conn.close_reason().is_none() {
                    return Ok(conn.clone());
                }
            }
        }
        let (endpoint, addr) = if let Some(connector) = &self.connector {
            detour_quic_endpoint(connector, &self.server, self.client_config.clone()).await?
        } else {
            let addr = self.resolve_server().await?;
            (self.endpoint(addr).await?, addr)
        };
        let connecting = endpoint
            .connect(addr, &self.server_name)
            .map_err(|e| DnsError::Io(format!("DoQ connect to {addr}: {e}")))?;
        let conn = connecting
            .await
            .map_err(|e| DnsError::Io(format!("DoQ handshake with {addr}: {e}")))?;
        *self.connection.lock().await = Some(conn.clone());
        Ok(conn)
    }

    fn invalidate_connection(&self) {
        if let Ok(mut guard) = self.connection.try_lock() {
            guard.take();
        }
    }

    async fn exchange_once(&self, conn: &Connection, query: &Message) -> Result<Message, DnsError> {
        // RFC 9250 §4.2.1: DoQ messages carry Message ID 0 (the stream already identifies the
        // query). Sending the engine's random ID makes compliant servers reply with 0 and the
        // ID check then rejects every response.
        let original_id = query.header.id;
        let mut wire_query = query.clone();
        wire_query.header.id = 0;
        let bytes = wire_query.to_bytes();
        let io_fut = async {
            let (mut send, mut recv) = conn
                .open_bi()
                .await
                .map_err(|e| io::Error::other(format!("open DoQ stream: {e}")))?;
            let mut framed = Vec::with_capacity(bytes.len() + 2);
            framed.extend_from_slice(&(bytes.len() as u16).to_be_bytes());
            framed.extend_from_slice(&bytes);
            send.write_all(&framed).await?;
            send.finish()
                .map_err(|e| io::Error::other(format!("finish DoQ stream: {e}")))?;
            let mut len_buf = [0u8; 2];
            recv.read_exact(&mut len_buf)
                .await
                .map_err(|e| io::Error::other(format!("read DoQ response length: {e}")))?;
            let len = u16::from_be_bytes(len_buf) as usize;
            if len < 12 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("invalid DoQ response length {len}"),
                ));
            }
            let mut body = vec![0u8; len];
            recv.read_exact(&mut body)
                .await
                .map_err(|e| io::Error::other(format!("read DoQ response body: {e}")))?;
            Ok(body)
        };
        let body = match tokio::time::timeout(self.timeout, io_fut).await {
            Ok(Ok(body)) => body,
            Ok(Err(e)) => return Err(DnsError::Io(e.to_string())),
            Err(_) => return Err(DnsError::Timeout),
        };
        let mut response = Message::parse(&body).map_err(|e| DnsError::Protocol(e.to_string()))?;
        verify_response(&wire_query, &response)?;
        response.header.id = original_id;
        Ok(response)
    }
}

#[async_trait]
impl Exchange for QuicTransport {
    async fn exchange(&self, query: &Message) -> Result<Message, DnsError> {
        let mut last_error = None;
        for attempt in 0..2 {
            let conn = match self.connection().await {
                Ok(conn) => conn,
                Err(e) => {
                    last_error = Some(e);
                    continue;
                }
            };
            match self.exchange_once(&conn, query).await {
                Ok(response) => return Ok(response),
                Err(e) => {
                    self.invalidate_connection();
                    last_error = Some(e);
                    if attempt == 1 {
                        break;
                    }
                }
            }
        }
        Err(last_error.unwrap_or_else(|| DnsError::Io("DoQ exchange failed".into())))
    }

    fn tag(&self) -> &str {
        &self.tag
    }

    fn kind(&self) -> &'static str {
        "quic"
    }

    fn default_timeout(&self) -> Duration {
        self.timeout
    }

    /// Drops the cached QUIC connection so the next query re-dials. This is the concrete effect
    /// of the `RestartDnsServer` / `ResetConnectionPool` recovery actions for DoQ upstreams.
    fn reset_pool(&self) {
        self.invalidate_connection();
    }
}
