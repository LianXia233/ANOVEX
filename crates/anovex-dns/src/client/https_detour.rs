//! DNS over HTTPS transport tunnelled through a proxy outbound (`dns.servers[].detour`).
//!
//! sing-box builds its DoH client on a `dialer` so the TCP connection can be supplied by an
//! outbound detour; TLS (ALPN `h2`) wraps that dialer and an HTTP/2 client performs RFC 8484
//! queries. reqwest cannot inject an arbitrary stream, so this transport implements the same
//! semantics directly with `StreamConnector` + `tokio-rustls` + `h2`.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::Mutex;

use async_trait::async_trait;
use bytes::Bytes;
use h2::client;
use http::uri::Scheme;
use http::{Method, Request, StatusCode, Uri};

use anovex_common::addr::SocksAddr;
use anovex_common::dial::StreamConnector;

use super::{verify_response, DnsError, Exchange};
use crate::message::Message;
use crate::tls_client::{client_config, server_name, TlsClientOptions};

/// Configuration for a tunnelled DoH upstream.
#[derive(Debug, Clone)]
pub struct HttpsDetourOptions {
    pub path: String,
    pub host_header: String,
    pub method: Option<String>,
    pub insecure: bool,
    pub timeout: Duration,
    pub extra_headers: BTreeMap<String, String>,
}

/// DoH transport whose TCP connection is opened by a `StreamConnector` (the detour outbound)
/// instead of being dialed directly.
#[derive(Debug)]
pub struct HttpsDetourTransport {
    tag: String,
    server: SocksAddr,
    url_path: String,
    host_header: String,
    method: Method,
    connector: Arc<dyn StreamConnector>,
    tls: Arc<rustls::ClientConfig>,
    tls_name: rustls::pki_types::ServerName<'static>,
    timeout: Duration,
    extra_headers: Arc<BTreeMap<String, String>>,
    /// Reused h2 connection + its driver task. Rebuilt when the peer closes it.
    conn: Mutex<Option<(client::SendRequest<Bytes>, tokio::task::JoinHandle<()>)>>,
}

impl HttpsDetourTransport {
    /// `server` is the DNS-over-HTTPS endpoint (host + port). `url_path` is the RFC 8484 path
    /// (default `/dns-query`). `host_header` is the `:authority` value (host[:port]).
    pub fn new(
        tag: impl Into<String>,
        server: SocksAddr,
        connector: Arc<dyn StreamConnector>,
        options: HttpsDetourOptions,
    ) -> Result<Self, DnsError> {
        let method = match options
            .method
            .as_deref()
            .unwrap_or("POST")
            .to_ascii_uppercase()
            .as_str()
        {
            "GET" => Method::GET,
            "POST" => Method::POST,
            other => return Err(DnsError::Unsupported(format!("DoH method `{other}`"))),
        };
        let name = server.host_string();
        let tls_name = server_name(&name).map_err(|e| DnsError::Tls(e.to_string()))?;
        let tls = client_config(&TlsClientOptions {
            alpn: vec!["h2".into()],
            insecure: options.insecure,
            ..Default::default()
        })
        .map_err(|e| DnsError::Tls(e.to_string()))?;
        Ok(Self {
            tag: tag.into(),
            server,
            url_path: normalize_path(options.path),
            host_header: options.host_header,
            method,
            connector,
            tls,
            tls_name,
            timeout: options.timeout,
            extra_headers: Arc::new(options.extra_headers),
            conn: Mutex::new(None),
        })
    }

    /// Returns a ready h2 request sender, reusing the existing TLS+h2 connection when possible.
    /// The detour protocol (and its DNS-over-TCP hop) is expensive, so per-query handshakes made
    /// high-QPS DNS extremely costly.
    async fn sender(&self) -> Result<client::SendRequest<Bytes>, DnsError> {
        let mut guard = self.conn.lock().await;
        if let Some((sender, _)) = guard.as_ref() {
            return Ok(sender.clone());
        }
        if let Some((_, task)) = guard.take() {
            task.abort();
        }
        let tcp = self
            .connector
            .connect(&self.server)
            .await
            .map_err(|e| DnsError::Io(format!("detour {}: {e}", self.connector.tag())))?;
        let tls_connector = tokio_rustls::TlsConnector::from(Arc::clone(&self.tls));
        let tls_stream = tls_connector
            .connect(self.tls_name.clone(), tcp)
            .await
            .map_err(|e| DnsError::Tls(e.to_string()))?;
        let (sender, connection) = client::handshake(tls_stream)
            .await
            .map_err(|e| DnsError::Protocol(format!("h2 handshake: {e}")))?;
        let task = tokio::spawn(async move {
            let _ = connection.await;
        });
        *guard = Some((sender.clone(), task));
        Ok(sender)
    }

    async fn invalidate(&self) {
        let mut guard = self.conn.lock().await;
        if let Some((_, task)) = guard.take() {
            task.abort();
        }
    }

    /// Runs one RFC 8484 request over a reused TLS + h2 connection (the outbound detour supplies
    /// the underlying TCP stream).
    async fn request(&self, dns_payload: Vec<u8>) -> Result<Vec<u8>, DnsError> {
        let mut sender = self.sender().await?;

        let uri = Uri::builder()
            .scheme(Scheme::HTTPS)
            .authority(self.host_header.as_str())
            .path_and_query(self.url_path.as_str())
            .build()
            .map_err(|e| DnsError::Protocol(format!("DoH URI: {e}")))?;

        let is_get = self.method == Method::GET;
        let mut builder = Request::builder()
            .method(self.method.clone())
            .uri(uri)
            .header("accept", "application/dns-message");
        if !is_get {
            builder = builder.header("content-type", "application/dns-message");
        }
        for (k, v) in self.extra_headers.iter() {
            builder = builder.header(k.as_str(), v.as_str());
        }

        let mut uri_for_get = self.url_path.clone();
        if is_get {
            let encoded = base64::Engine::encode(
                &base64::engine::general_purpose::URL_SAFE_NO_PAD,
                &dns_payload,
            );
            let sep = if uri_for_get.contains('?') { "&" } else { "?" };
            uri_for_get.push_str(sep);
            uri_for_get.push_str("dns=");
            uri_for_get.push_str(&encoded);
            let get_uri = Uri::builder()
                .scheme(Scheme::HTTPS)
                .authority(self.host_header.as_str())
                .path_and_query(uri_for_get.as_str())
                .build()
                .map_err(|e| DnsError::Protocol(format!("DoH GET URI: {e}")))?;
            builder = builder.uri(get_uri);
        }
        let request = builder
            .body(())
            .map_err(|e| DnsError::Protocol(format!("DoH request: {e}")))?;

        let (response, mut send) = match sender.send_request(request, is_get) {
            Ok(v) => v,
            Err(e) => {
                self.invalidate().await;
                return Err(DnsError::Protocol(format!("h2 send_request: {e}")));
            }
        };
        if !is_get {
            send_payload(&mut send, Bytes::from(dns_payload))
                .await
                .map_err(|e| DnsError::Io(format!("h2 send body: {e}")))?;
        }
        let response = match response.await {
            Ok(response) => response,
            Err(e) => {
                self.invalidate().await;
                return Err(DnsError::Protocol(format!("h2 response: {e}")));
            }
        };
        if response.status() != StatusCode::OK {
            return Err(DnsError::Protocol(format!(
                "DoH HTTP status {}",
                response.status()
            )));
        }
        let mut body = response.into_body();
        let mut out = Vec::new();
        while let Some(chunk) = body.data().await {
            let chunk = chunk.map_err(|e| DnsError::Io(format!("h2 body: {e}")))?;
            if out.len() + chunk.len() > 65535 {
                self.invalidate().await;
                return Err(DnsError::Protocol("DoH response body too large".into()));
            }
            out.extend_from_slice(&chunk);
        }
        Ok(out)
    }
}

fn normalize_path(path: String) -> String {
    if path.is_empty() {
        "/dns-query".into()
    } else if path.starts_with('/') {
        path
    } else {
        format!("/{path}")
    }
}

async fn send_payload(send: &mut h2::SendStream<Bytes>, data: Bytes) -> Result<(), h2::Error> {
    let want = data.len();
    if want > 0 {
        send.reserve_capacity(want);
        while send.capacity() < want {
            match std::future::poll_fn(|cx| send.poll_capacity(cx)).await {
                Some(Ok(_)) => {}
                Some(Err(e)) => return Err(e),
                None => break,
            }
        }
    }
    send.send_data(data, true)
}

#[async_trait]
impl Exchange for HttpsDetourTransport {
    async fn exchange(&self, query: &Message) -> Result<Message, DnsError> {
        let payload = query.to_bytes();
        let body = tokio::time::timeout(self.timeout, self.request(payload))
            .await
            .map_err(|_| DnsError::Timeout)??;
        let response = Message::parse(&body).map_err(|e| DnsError::Protocol(e.to_string()))?;
        verify_response(query, &response)?;
        Ok(response)
    }

    fn tag(&self) -> &str {
        &self.tag
    }

    fn kind(&self) -> &'static str {
        "https"
    }

    fn default_timeout(&self) -> Duration {
        self.timeout
    }
}
