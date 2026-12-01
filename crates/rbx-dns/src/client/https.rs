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
            .user_agent(concat!("rustbox/", env!("CARGO_PKG_VERSION")));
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
        let body = tokio::time::timeout(self.timeout, response.bytes())
            .await
            .map_err(|_| DnsError::Timeout)?
            .map_err(|e| DnsError::Io(e.to_string()))?;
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
