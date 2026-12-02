//! DNS transports: UDP, TCP, DoT (TLS), DoH (HTTPS), DoQ (QUIC), DoH3 (HTTP/3).

pub mod h3;
pub mod https;
pub mod https_detour;
pub mod quic;
pub mod quic_detour;
pub mod stream;
pub mod udp;

use std::fmt::Debug;
use std::time::Duration;

use async_trait::async_trait;

use crate::message::{Message, ResponseCode};

#[derive(Debug, Clone, thiserror::Error)]
pub enum DnsError {
    #[error("DNS query timed out")]
    Timeout,
    #[error("I/O error: {0}")]
    Io(String),
    #[error("protocol error: {0}")]
    Protocol(String),
    #[error("upstream returned {0}")]
    Rcode(ResponseCode),
    #[error("no DNS server available: {0}")]
    NoServer(String),
    #[error("unsupported: {0}")]
    Unsupported(String),
    #[error("TLS error: {0}")]
    Tls(String),
}

impl DnsError {
    pub fn is_timeout(&self) -> bool {
        matches!(self, DnsError::Timeout)
    }
}

#[async_trait]
pub trait Exchange: Send + Sync + Debug {
    async fn exchange(&self, query: &Message) -> Result<Message, DnsError>;
    fn tag(&self) -> &str;
    fn kind(&self) -> &'static str;
    fn default_timeout(&self) -> Duration {
        Duration::from_secs(5)
    }
    /// Drops any cached idle connection. Transport-less upstreams (UDP, DoH) keep the default.
    fn reset_pool(&self) {}
}

/// Validates that a response belongs to the query we sent.
pub fn verify_response(query: &Message, response: &Message) -> Result<(), DnsError> {
    if !response.header.is_response() {
        return Err(DnsError::Protocol("response bit is not set".into()));
    }
    if response.header.id != query.header.id {
        return Err(DnsError::Protocol(format!(
            "response id {} does not match query id {}",
            response.header.id, query.header.id
        )));
    }
    if let (Some(q), Some(r)) = (query.question(), response.question()) {
        if q.name != r.name || q.qtype != r.qtype || q.qclass != r.qclass {
            return Err(DnsError::Protocol(
                "response question does not match query".into(),
            ));
        }
    } else if query.question().is_some() {
        return Err(DnsError::Protocol(
            "response is missing the question section".into(),
        ));
    }
    Ok(())
}
