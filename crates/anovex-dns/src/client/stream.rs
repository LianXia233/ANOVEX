//! Connection-oriented DNS transports (TCP and DoT) with a small idle connection pool.

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use parking_lot::Mutex;
use rustls::ClientConfig;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio_rustls::client::TlsStream;
use tokio_rustls::TlsConnector;

use anovex_common::addr::SocksAddr;
use anovex_common::dial::{BoxedStream, StreamConnector};

use super::{verify_response, DnsError, Exchange};
use crate::message::Message;
use crate::tls_client::server_name;

const IDLE_TIMEOUT: Duration = Duration::from_secs(30);

enum Stream {
    Plain(BoxedStream),
    Tls(Box<TlsStream<BoxedStream>>),
}

impl AsyncRead for Stream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Stream::Plain(s) => Pin::new(s).poll_read(cx, buf),
            Stream::Tls(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for Stream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Stream::Plain(s) => Pin::new(s).poll_write(cx, buf),
            Stream::Tls(s) => Pin::new(s.as_mut()).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Stream::Plain(s) => Pin::new(s).poll_flush(cx),
            Stream::Tls(s) => Pin::new(s.as_mut()).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Stream::Plain(s) => Pin::new(s).poll_shutdown(cx),
            Stream::Tls(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
        }
    }
}

/// Maximum number of idle connections kept per upstream so concurrent queries can each reuse
/// their own socket instead of every one of them dialing a new TCP/TLS connection.
const MAX_IDLE_CONNECTIONS: usize = 4;

struct PooledStream {
    stream: Stream,
    idle_since: Instant,
}

#[derive(Clone)]
enum Mode {
    Plain,
    Tls {
        config: Arc<ClientConfig>,
        server_name: String,
    },
}

pub struct StreamTransport {
    tag: String,
    kind: &'static str,
    server: SocksAddr,
    connector: Arc<dyn StreamConnector>,
    timeout: Duration,
    mode: Mode,
    pool: Mutex<Vec<PooledStream>>,
}

impl std::fmt::Debug for StreamTransport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StreamTransport")
            .field("tag", &self.tag)
            .field("kind", &self.kind)
            .field("server", &self.server)
            .finish()
    }
}

impl StreamTransport {
    pub fn tcp(
        tag: impl Into<String>,
        server: SocksAddr,
        connector: Arc<dyn StreamConnector>,
        timeout: Duration,
    ) -> Self {
        Self {
            tag: tag.into(),
            kind: "tcp",
            server,
            connector,
            timeout,
            mode: Mode::Plain,
            pool: Mutex::new(Vec::new()),
        }
    }

    pub fn tls(
        tag: impl Into<String>,
        server: SocksAddr,
        connector: Arc<dyn StreamConnector>,
        timeout: Duration,
        config: Arc<ClientConfig>,
        server_name: impl Into<String>,
    ) -> Self {
        Self {
            tag: tag.into(),
            kind: "tls",
            server,
            connector,
            timeout,
            mode: Mode::Tls {
                config,
                server_name: server_name.into(),
            },
            pool: Mutex::new(Vec::new()),
        }
    }

    async fn connect(&self) -> Result<Stream, DnsError> {
        let tcp = self
            .connector
            .connect(&self.server)
            .await
            .map_err(|e| DnsError::Io(format!("connect to {} failed: {e}", self.server)))?;
        match &self.mode {
            Mode::Plain => Ok(Stream::Plain(tcp)),
            Mode::Tls {
                config,
                server_name: name,
            } => {
                let name = server_name(name).map_err(|e| DnsError::Tls(e.to_string()))?;
                let connector = TlsConnector::from(Arc::clone(config));
                let stream = connector
                    .connect(name, tcp)
                    .await
                    .map_err(|e| DnsError::Tls(format!("TLS handshake failed: {e}")))?;
                Ok(Stream::Tls(Box::new(stream)))
            }
        }
    }

    async fn take_stream(&self) -> Result<Stream, DnsError> {
        // Pop the most recently used fresh connection (LIFO keeps the hot socket warm), drop any
        // expired ones encountered along the way.
        loop {
            let candidate = self.pool.lock().pop();
            match candidate {
                Some(pooled) if pooled.idle_since.elapsed() < IDLE_TIMEOUT => {
                    return Ok(pooled.stream)
                }
                Some(_) => continue,
                None => break,
            }
        }
        self.connect().await
    }

    fn give_back(&self, stream: Stream) {
        let mut pool = self.pool.lock();
        let now = Instant::now();
        // Purge expired idle connections before enforcing the cap.
        pool.retain(|entry| now.duration_since(entry.idle_since) < IDLE_TIMEOUT);
        if pool.len() >= MAX_IDLE_CONNECTIONS {
            // Drop the oldest idle connection to make room.
            pool.remove(0);
        }
        pool.push(PooledStream {
            stream,
            idle_since: now,
        });
    }

    /// Discards all pooled idle connections so the next query re-dials. This is the concrete
    /// effect of the `ResetConnectionPool` recovery action for TCP/DoT upstreams.
    pub fn reset_pool(&self) -> bool {
        !std::mem::take(&mut *self.pool.lock()).is_empty()
    }
}

#[async_trait]
impl Exchange for StreamTransport {
    async fn exchange(&self, query: &Message) -> Result<Message, DnsError> {
        // One retry with a fresh connection covers stale pooled connections.
        let mut last_error = None;
        for attempt in 0..2 {
            let mut stream = match self.take_stream().await {
                Ok(s) => s,
                Err(e) => {
                    last_error = Some(e);
                    continue;
                }
            };
            match exchange_over_stream(&mut stream, query, self.timeout).await {
                Ok(response) => {
                    self.give_back(stream);
                    return Ok(response);
                }
                Err(e) => {
                    // Drop the connection: it may be half-closed or out of sync.
                    last_error = Some(e);
                    if attempt == 1 {
                        break;
                    }
                }
            }
        }
        Err(last_error.unwrap_or_else(|| DnsError::Io("connection failed".into())))
    }

    fn tag(&self) -> &str {
        &self.tag
    }

    fn kind(&self) -> &'static str {
        self.kind
    }

    fn default_timeout(&self) -> Duration {
        self.timeout
    }

    fn reset_pool(&self) {
        let _ = StreamTransport::reset_pool(self);
    }
}

pub async fn exchange_over_stream<S>(
    stream: &mut S,
    query: &Message,
    timeout: Duration,
) -> Result<Message, DnsError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let bytes = query.to_bytes();
    let mut framed = Vec::with_capacity(bytes.len() + 2);
    framed.extend_from_slice(&(bytes.len() as u16).to_be_bytes());
    framed.extend_from_slice(&bytes);

    let io_fut = async {
        stream.write_all(&framed).await?;
        stream.flush().await?;
        let mut len_buf = [0u8; 2];
        stream.read_exact(&mut len_buf).await?;
        let len = u16::from_be_bytes(len_buf) as usize;
        if len < 12 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid DNS response length",
            ));
        }
        let mut body = vec![0u8; len];
        stream.read_exact(&mut body).await?;
        Ok(body)
    };
    let body = match tokio::time::timeout(timeout, io_fut).await {
        Ok(Ok(body)) => body,
        Ok(Err(e)) => return Err(DnsError::Io(e.to_string())),
        Err(_) => return Err(DnsError::Timeout),
    };
    let response = Message::parse(&body).map_err(|e| DnsError::Protocol(e.to_string()))?;
    verify_response(query, &response)?;
    Ok(response)
}
