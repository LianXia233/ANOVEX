//! DNS server: UDP and TCP listeners feeding the engine.

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::Semaphore;
use tokio_util::sync::CancellationToken;

use anovex_common::addr::SocksAddr;

use crate::engine::DnsEngine;
use crate::message::Message;
use crate::router::DnsQueryMeta;

#[derive(Debug, Clone)]
pub struct DnsServerConfig {
    pub listen: SocksAddr,
    pub inbound_tag: String,
    pub udp: bool,
    pub tcp: bool,
    pub max_concurrency: usize,
    pub tcp_idle_timeout: std::time::Duration,
}

impl Default for DnsServerConfig {
    fn default() -> Self {
        Self {
            listen: SocksAddr::unspecified_v4(53),
            inbound_tag: "dns-in".into(),
            udp: true,
            tcp: true,
            max_concurrency: 256,
            tcp_idle_timeout: std::time::Duration::from_secs(30),
        }
    }
}

pub struct DnsServer {
    engine: Arc<DnsEngine>,
    config: DnsServerConfig,
    acceptor: Option<tokio_rustls::TlsAcceptor>,
}

impl DnsServer {
    pub fn new(engine: Arc<DnsEngine>, config: DnsServerConfig) -> Arc<Self> {
        Arc::new(Self {
            engine,
            config,
            acceptor: None,
        })
    }

    /// Enables DNS-over-TLS on the TCP listener (`udp` stays independent).
    pub fn with_tls(
        engine: Arc<DnsEngine>,
        config: DnsServerConfig,
        acceptor: tokio_rustls::TlsAcceptor,
    ) -> Arc<Self> {
        Arc::new(Self {
            engine,
            config,
            acceptor: Some(acceptor),
        })
    }

    /// Runs both listeners until `shutdown` is cancelled.
    pub async fn run(self: Arc<Self>, shutdown: CancellationToken) -> io::Result<()> {
        let addr = self.config.listen.as_socket_addr().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "DNS listen address must be an IP",
            )
        })?;
        let mut tasks: Vec<tokio::task::JoinHandle<io::Result<()>>> = Vec::new();
        if self.config.udp {
            let udp = Arc::new(UdpSocket::bind(addr).await?);
            let server = Arc::clone(&self);
            let token = shutdown.clone();
            tasks.push(tokio::spawn(
                async move { server.serve_udp(udp, token).await },
            ));
        }
        if self.config.tcp && self.acceptor.is_some() {
            let listener = TcpListener::bind(addr).await?;
            let server = Arc::clone(&self);
            let token = shutdown.clone();
            tasks.push(tokio::spawn(async move {
                server.serve_dot(listener, token).await
            }));
        } else if self.config.tcp {
            let listener = TcpListener::bind(addr).await?;
            let server = Arc::clone(&self);
            let token = shutdown.clone();
            tasks.push(tokio::spawn(async move {
                server.serve_tcp(listener, token).await
            }));
        }
        if tasks.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "DNS server has no enabled transport",
            ));
        }
        tracing::info!(
            listen = %addr,
            udp = self.config.udp,
            tcp = self.config.tcp,
            tls = self.acceptor.is_some(),
            "DNS server started"
        );
        let mut result = Ok(());
        for task in tasks {
            match task.await {
                Ok(inner) => {
                    if let Err(e) = inner {
                        result = Err(e);
                    }
                }
                Err(e) => result = Err(io::Error::other(e.to_string())),
            }
        }
        result
    }

    async fn serve_udp(
        self: Arc<Self>,
        socket: Arc<UdpSocket>,
        shutdown: CancellationToken,
    ) -> io::Result<()> {
        let semaphore = Arc::new(Semaphore::new(self.config.max_concurrency));
        let mut buf = vec![0u8; 4096];
        loop {
            tokio::select! {
                _ = shutdown.cancelled() => return Ok(()),
                received = socket.recv_from(&mut buf) => {
                    let (len, peer) = match received {
                        Ok(v) => v,
                        Err(e) => {
                            if is_fatal(&e) { return Err(e); }
                            tracing::debug!(error = %e, "DNS UDP receive error");
                            continue;
                        }
                    };
                    let data = buf[..len].to_vec();
                    let permit = match Arc::clone(&semaphore).acquire_owned().await {
                        Ok(p) => p,
                        Err(_) => return Ok(()),
                    };
                    let server = Arc::clone(&self);
                    let socket = Arc::clone(&socket);
                    tokio::spawn(async move {
                        let _permit = permit;
                        server.handle_udp_packet(&socket, peer, data).await;
                    });
                }
            }
        }
    }

    async fn handle_udp_packet(&self, socket: &UdpSocket, peer: SocketAddr, data: Vec<u8>) {
        let query = match Message::parse(&data) {
            Ok(q) => q,
            Err(e) => {
                tracing::debug!(peer = %peer, error = %e, "dropping malformed DNS packet");
                return;
            }
        };
        let max_size = query.edns_udp_size().min(4096) as usize;
        let meta = DnsQueryMeta {
            domain: None,
            source_ip: Some(peer.ip()),
            source_port: Some(peer.port()),
            inbound: Some(self.config.inbound_tag.as_str()),
            network: Some("udp"),
            query_type: query.question().map(|q| q.qtype.code()),
        };
        let response = self.engine.handle(&query, &meta).await;
        let bytes = truncate_response(response, max_size);
        if let Err(e) = socket.send_to(&bytes, peer).await {
            tracing::debug!(peer = %peer, error = %e, "failed to send DNS response");
        }
    }

    async fn serve_tcp(
        self: Arc<Self>,
        listener: TcpListener,
        shutdown: CancellationToken,
    ) -> io::Result<()> {
        let semaphore = Arc::new(Semaphore::new(self.config.max_concurrency));
        loop {
            tokio::select! {
                _ = shutdown.cancelled() => return Ok(()),
                accepted = listener.accept() => {
                    let (stream, peer) = match accepted {
                        Ok(v) => v,
                        Err(e) => {
                            if is_fatal(&e) { return Err(e); }
                            tracing::debug!(error = %e, "DNS TCP accept error");
                            continue;
                        }
                    };
                    let permit = match Arc::clone(&semaphore).acquire_owned().await {
                        Ok(p) => p,
                        Err(_) => return Ok(()),
                    };
                    let server = Arc::clone(&self);
                    tokio::spawn(async move {
                        let _permit = permit;
                        if let Err(e) = server.handle_tcp_connection(stream, peer).await {
                            tracing::debug!(peer = %peer, error = %e, "DNS TCP connection error");
                        }
                    });
                }
            }
        }
    }

    async fn serve_dot(
        self: Arc<Self>,
        listener: TcpListener,
        shutdown: CancellationToken,
    ) -> io::Result<()> {
        let semaphore = Arc::new(Semaphore::new(self.config.max_concurrency));
        let acceptor = self
            .acceptor
            .clone()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "DNS TLS not configured"))?;
        loop {
            tokio::select! {
                _ = shutdown.cancelled() => return Ok(()),
                accepted = listener.accept() => {
                    let (stream, peer) = match accepted {
                        Ok(v) => v,
                        Err(e) => {
                            if is_fatal(&e) { return Err(e); }
                            tracing::debug!(error = %e, "DNS DoT accept error");
                            continue;
                        }
                    };
                    let permit = match Arc::clone(&semaphore).acquire_owned().await {
                        Ok(p) => p,
                        Err(_) => return Ok(()),
                    };
                    let server = Arc::clone(&self);
                    let acceptor = acceptor.clone();
                    tokio::spawn(async move {
                        let _permit = permit;
                        let tls = match acceptor.accept(stream).await {
                            Ok(tls) => tls,
                            Err(e) => {
                                tracing::debug!(peer = %peer, error = %e, "DNS DoT handshake error");
                                return;
                            }
                        };
                        if let Err(e) = server.handle_dns_stream(tls, peer, "tls").await {
                            tracing::debug!(peer = %peer, error = %e, "DNS DoT connection error");
                        }
                    });
                }
            }
        }
    }

    async fn handle_tcp_connection(&self, stream: TcpStream, peer: SocketAddr) -> io::Result<()> {
        let _ = stream.set_nodelay(true);
        self.handle_dns_stream(stream, peer, "tcp").await
    }

    async fn handle_dns_stream<S>(
        &self,
        mut stream: S,
        peer: SocketAddr,
        network: &'static str,
    ) -> io::Result<()>
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    {
        let idle = self.config.tcp_idle_timeout;
        loop {
            let mut len_buf = [0u8; 2];
            match tokio::time::timeout(idle, stream.read_exact(&mut len_buf)).await {
                Ok(Ok(_)) => {}
                Ok(Err(e)) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(()),
                Ok(Err(e)) => return Err(e),
                Err(_) => return Ok(()),
            }
            let len = u16::from_be_bytes(len_buf) as usize;
            if !(12..=4096).contains(&len) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid DNS message length",
                ));
            }
            let mut body = vec![0u8; len];
            tokio::time::timeout(idle, stream.read_exact(&mut body))
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "DNS TCP read timeout"))??;
            let query = match Message::parse(&body) {
                Ok(q) => q,
                Err(_) => continue,
            };
            let meta = DnsQueryMeta {
                domain: None,
                source_ip: Some(peer.ip()),
                source_port: Some(peer.port()),
                inbound: Some(self.config.inbound_tag.as_str()),
                network: Some(network),
                query_type: query.question().map(|q| q.qtype.code()),
            };
            let response = self.engine.handle(&query, &meta).await;
            let bytes = response.to_bytes();
            let mut framed = Vec::with_capacity(bytes.len() + 2);
            framed.extend_from_slice(&(bytes.len() as u16).to_be_bytes());
            framed.extend_from_slice(&bytes);
            stream.write_all(&framed).await?;
            stream.flush().await?;
        }
    }
}

fn is_fatal(e: &io::Error) -> bool {
    !matches!(
        e.kind(),
        io::ErrorKind::WouldBlock
            | io::ErrorKind::Interrupted
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::TimedOut
    )
}

/// Truncates a response to fit the advertised UDP payload size (RFC 1035 §4.2.2).
pub fn truncate_response(mut message: Message, max_size: usize) -> Vec<u8> {
    let mut bytes = message.to_bytes();
    if bytes.len() <= max_size {
        return bytes;
    }
    message.header.flags |= 0x0200; // TC
    while !message.answers.is_empty() {
        message.answers.pop();
        bytes = message.to_bytes();
        if bytes.len() <= max_size {
            return bytes;
        }
    }
    while message
        .additionals
        .iter()
        .any(|r| r.rtype == crate::record::RecordType::Opt)
        && message.additionals.len() > 1
    {
        message
            .additionals
            .retain(|r| r.rtype != crate::record::RecordType::Opt);
        bytes = message.to_bytes();
        if bytes.len() <= max_size {
            return bytes;
        }
    }
    bytes
}
