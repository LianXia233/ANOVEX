//! DNS over HTTPS (RFC 8484) transport, POST by default with optional GET.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use base64::Engine;

use super::{verify_response, DnsError, Exchange};
use crate::message::Message;

#[derive(Debug)]
pub struct HttpsTransport {
    tag: String,
    url: String,
    client: reqwest::Client,
    method: reqwest::Method,
    timeout: Duration,
    extra_headers: Arc<BTreeMap<String, String>>,
}

impl HttpsTransport {
    pub fn new(
        tag: impl Into<String>,
        url: impl Into<String>,
        timeout: Duration,
        insecure: bool,
        method: Option<&str>,
        extra_headers: Option<BTreeMap<String, String>>,
    ) -> Result<Self, DnsError> {
        let mut builder = reqwest::Client::builder()
            .timeout(timeout)
            .user_agent(concat!("anovex/", env!("CARGO_PKG_VERSION")));
        if insecure {
            builder = builder.danger_accept_invalid_certs(true);
        }
        let client = builder.build().map_err(|e| DnsError::Tls(e.to_string()))?;
        let method = match method.unwrap_or("POST").to_ascii_uppercase().as_str() {
            "GET" => reqwest::Method::GET,
            "POST" => reqwest::Method::POST,
            other => return Err(DnsError::Unsupported(format!("DoH method `{other}`"))),
        };
        Ok(Self {
            tag: tag.into(),
            url: url.into(),
            client,
            method,
            timeout,
            extra_headers: Arc::new(extra_headers.unwrap_or_default()),
        })
    }
}

#[async_trait]
impl Exchange for HttpsTransport {
    async fn exchange(&self, query: &Message) -> Result<Message, DnsError> {
        let bytes = query.to_bytes();
        let request = if self.method == reqwest::Method::GET {
            let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&bytes);
            let sep = if self.url.contains('?') { '&' } else { '?' };
            let url = format!("{}{sep}dns={encoded}", self.url);
            self.client.get(url)
        } else {
            self.client
                .post(&self.url)
                .header(reqwest::header::CONTENT_TYPE, "application/dns-message")
                .body(bytes)
        };
        let mut request = request.header(reqwest::header::ACCEPT, "application/dns-message");
        for (key, value) in self.extra_headers.iter() {
            request = request.header(key.as_str(), value.as_str());
        }
        let response = tokio::time::timeout(self.timeout, request.send())
            .await
            .map_err(|_| DnsError::Timeout)?
            .map_err(|e| {
                if e.is_timeout() {
                    DnsError::Timeout
                } else {
                    DnsError::Io(e.to_string())
                }
            })?;
        if !response.status().is_success() {
            return Err(DnsError::Protocol(format!(
                "DoH HTTP status {}",
                response.status()
            )));
        }
        // A DNS message is at most 65_535 bytes, but `Response::bytes()` buffers the entire
        // body, so a hostile or compromised DoH upstream could make the resolver allocate
        // `timeout x bandwidth` bytes per query (multiplied by retries x candidates). Reject an
        // oversized declared length, then cap what is actually read.
        const MAX_DNS_BODY: usize = 65_535;
        if let Some(len) = response.content_length() {
            if len > MAX_DNS_BODY as u64 {
                return Err(DnsError::Protocol(format!(
                    "DoH response body too large: {len} bytes"
                )));
            }
        }
        let body = tokio::time::timeout(self.timeout, read_capped(response, MAX_DNS_BODY))
            .await
            .map_err(|_| DnsError::Timeout)?
            .map_err(DnsError::Io)?;
        let message = Message::parse(&body).map_err(|e| DnsError::Protocol(e.to_string()))?;
        verify_response(query, &message)?;
        Ok(message)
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

/// Reads a response body chunk by chunk, refusing more than `limit` bytes. `Response::chunk()`
/// is used rather than `bytes_stream()` because the latter needs reqwest's `stream` feature,
/// which this workspace does not enable. A lying `Content-Length` must not let the body grow
/// without bound, so the limit is re-checked as bytes arrive.
async fn read_capped(mut response: reqwest::Response, limit: usize) -> Result<Vec<u8>, String> {
    let mut body: Vec<u8> = Vec::new();
    loop {
        match response.chunk().await.map_err(|e| e.to_string())? {
            Some(chunk) => {
                if body.len() + chunk.len() > limit {
                    return Err(format!("DoH response body exceeds {limit} bytes"));
                }
                body.extend_from_slice(&chunk);
            }
            None => return Ok(body),
        }
    }
}
