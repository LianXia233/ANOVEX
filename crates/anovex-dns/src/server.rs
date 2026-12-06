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
use crate::message::{Message, Record};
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
            if len < 12 {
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

/// Truncates a response to fit the advertised UDP payload size.
///
/// Follows RFC 1035 §4.2.2 (set TC, drop what does not fit), RFC 2181 §9 (drop whole RRsets,
/// never a partial set) and RFC 6891 §6.1.2 (an EDNS OPT record belongs in every response that
/// had EDNS in the request, so it is the last thing to go — only when the question plus OPT
/// alone cannot fit).
pub fn truncate_response(mut message: Message, max_size: usize) -> Vec<u8> {
    let mut bytes = message.to_bytes();
    if bytes.len() <= max_size {
        return bytes;
    }
    message.header.flags |= 0x0200; // TC
    loop {
        let progress = if !message.answers.is_empty() {
            drop_last_rrset(&mut message.answers)
        } else if !message.authorities.is_empty() {
            drop_last_rrset(&mut message.authorities)
        } else if message
            .additionals
            .iter()
            .any(|record| record.rtype != crate::record::RecordType::Opt)
        {
            drop_last_non_opt_additional(&mut message.additionals)
        } else {
            // Only question + OPT left: dropping OPT is better than an oversized datagram.
            let before = message.additionals.len();
            message
                .additionals
                .retain(|record| record.rtype != crate::record::RecordType::Opt);
            before != message.additionals.len()
        };
        bytes = message.to_bytes();
        if bytes.len() <= max_size || !progress {
            return bytes;
        }
    }
}

/// Removes the trailing RRset (same name, type and class) as one unit.
fn drop_last_rrset(records: &mut Vec<Record>) -> bool {
    let Some(last) = records.last() else {
        return false;
    };
    let key = (last.name.clone(), last.rtype, last.class);
    let before = records.len();
    records.retain(|record| (record.name.clone(), record.rtype, record.class) != key);
    records.len() != before
}

/// Removes the trailing non-OPT additional record together with its RRset.
fn drop_last_non_opt_additional(records: &mut Vec<Record>) -> bool {
    let Some(index) = records
        .iter()
        .rposition(|record| record.rtype != crate::record::RecordType::Opt)
    else {
        return false;
    };
    let key = (
        records[index].name.clone(),
        records[index].rtype,
        records[index].class,
    );
    let before = records.len();
    records.retain(|record| (record.name.clone(), record.rtype, record.class) != key);
    records.len() != before
}

#[cfg(test)]
mod truncation_tests {
    use std::net::Ipv4Addr;

    use super::*;
    use crate::message::Record;
    use crate::name::Name;
    use crate::record::{RData, RecordType};

    fn response_with(payloads: usize, opt: bool) -> Message {
        let name = Name::parse("example.com").expect("name");
        let mut message = Message::new_query(0x1234, name.clone(), RecordType::A);
        message.header.set_response(true);
        message.header.set_ra(true);
        for index in 0..payloads {
            message.answers.push(Record {
                name: name.clone(),
                rtype: RecordType::A,
                class: 1,
                ttl: 300,
                rdata: RData::A(Ipv4Addr::new(192, 0, 2, index as u8)),
            });
        }
        if opt {
            message.additionals.push(Record {
                name: Name::root(),
                rtype: RecordType::Opt,
                class: 1232,
                ttl: 0,
                rdata: RData::Opt {
                    options: Vec::new(),
                },
            });
        }
        message
    }

    #[test]
    fn small_response_is_returned_untouched() {
        let message = response_with(1, true);
        let bytes = truncate_response(message, 1232);
        let parsed = Message::parse(&bytes).expect("parse");
        assert!(!parsed.truncated());
        assert_eq!(parsed.answers.len(), 1);
        assert_eq!(parsed.additionals.len(), 1);
    }

    #[test]
    fn truncated_response_keeps_edns_opt_and_sets_tc() {
        let message = response_with(4, true);
        let full = message.to_bytes().len();
        let limit = full - 16;
        let bytes = truncate_response(message, limit);
        assert!(bytes.len() <= limit, "{} > {}", bytes.len(), limit);
        let parsed = Message::parse(&bytes).expect("parse");
        assert!(parsed.truncated(), "TC must be set");
        assert!(
            parsed
                .additionals
                .iter()
                .any(|r| r.rtype == RecordType::Opt),
            "EDNS OPT must survive truncation"
        );
        assert!(parsed.answers.len() < 4, "some answers had to go");
    }

    #[test]
    fn dropping_answers_prefers_whole_rrsets() {
        let name = Name::parse("example.com").expect("name");
        let mut message = response_with(0, true);
        // Two RRsets that share the owner name but differ in type.
        for index in 0..3 {
            message.answers.push(Record {
                name: name.clone(),
                rtype: RecordType::A,
                class: 1,
                ttl: 60,
                rdata: RData::A(Ipv4Addr::new(198, 51, 100, index as u8)),
            });
        }
        message.answers.push(Record {
            name: name.clone(),
            rtype: RecordType::Txt,
            class: 1,
            ttl: 60,
            rdata: RData::Txt(vec!["x".repeat(200)]),
        });
        let limit = message.to_bytes().len() - 1;
        let bytes = truncate_response(message, limit);
        let parsed = Message::parse(&bytes).expect("parse");
        assert!(parsed.truncated());
        // The oversized TXT went away, and the three A records stayed together.
        assert_eq!(parsed.answers.len(), 3);
        assert!(parsed.answers.iter().all(|r| r.rtype == RecordType::A));
        assert!(parsed
            .additionals
            .iter()
            .any(|r| r.rtype == RecordType::Opt));
    }

    #[test]
    fn question_only_response_still_parses() {
        let message = response_with(8, false);
        let bytes = truncate_response(message, 40);
        let parsed = Message::parse(&bytes).expect("parse");
        assert_eq!(parsed.questions.len(), 1);
        assert!(parsed.truncated());
    }
}
