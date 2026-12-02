//! Classic UDP DNS transport with truncation fallback to TCP.

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;

use anovex_common::addr::SocksAddr;
use anovex_common::dial::Dialer;

use super::{verify_response, DnsError, Exchange};
use crate::message::Message;

#[derive(Debug)]
pub struct UdpTransport {
    tag: String,
    server: SocksAddr,
    dialer: Arc<dyn Dialer>,
    timeout: Duration,
    fallback: Option<Arc<dyn Exchange>>,
}

impl UdpTransport {
    pub fn new(
        tag: impl Into<String>,
        server: SocksAddr,
        dialer: Arc<dyn Dialer>,
        timeout: Duration,
        fallback: Option<Arc<dyn Exchange>>,
    ) -> Self {
        Self {
            tag: tag.into(),
            server,
            dialer,
            timeout,
            fallback,
        }
    }
}

#[async_trait]
impl Exchange for UdpTransport {
    async fn exchange(&self, query: &Message) -> Result<Message, DnsError> {
        let socket = self
            .dialer
            .dial_udp(&self.server)
            .await
            .map_err(|e| DnsError::Io(e.to_string()))?;
        let bytes = query.to_bytes();
        socket
            .send(&bytes)
            .await
            .map_err(|e| DnsError::Io(e.to_string()))?;

        let mut buf = vec![0u8; 4096];
        let deadline = tokio::time::Instant::now() + self.timeout;
        loop {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                return Err(DnsError::Timeout);
            }
            let received = match tokio::time::timeout(remaining, socket.recv(&mut buf)).await {
                Ok(Ok(n)) => n,
                Ok(Err(e)) => return Err(DnsError::Io(e.to_string())),
                Err(_) => return Err(DnsError::Timeout),
            };
            let response =
                Message::parse(&buf[..received]).map_err(|e| DnsError::Protocol(e.to_string()))?;
            if response.header.id != query.header.id {
                // Stale datagram from a previous query; keep waiting.
                continue;
            }
            verify_response(query, &response)?;
            if response.truncated() {
                return match &self.fallback {
                    Some(fallback) => {
                        tracing::debug!(server = %self.server, "UDP response truncated, retrying over TCP");
                        fallback.exchange(query).await
                    }
                    None => Err(DnsError::Protocol(
                        "truncated response and no TCP fallback".into(),
                    )),
                };
            }
            return Ok(response);
        }
    }

    fn tag(&self) -> &str {
        &self.tag
    }

    fn kind(&self) -> &'static str {
        "udp"
    }

    fn default_timeout(&self) -> Duration {
        self.timeout
    }
}
