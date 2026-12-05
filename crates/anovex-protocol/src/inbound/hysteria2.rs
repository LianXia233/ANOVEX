//! Hysteria2 inbound: QUIC + HTTP/3 authentication (status 233) + TCP 0x401 + UDP datagram relay.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::Arc;
use std::time::Duration;

use anovex_route::outbound::OutboundUdp;
use async_trait::async_trait;
use bytes::{Buf, BufMut, Bytes};
use quinn::{Connection, Endpoint, ServerConfig};
use tokio::io::AsyncWriteExt;
use tokio::sync::Mutex;
use tokio_util::sync::CancellationToken;

use super::socks::listen_addr;
use super::{open_tcp, open_udp_session, Inbound, InboundContext, InboundError};
use crate::hysteria2::{
    parse_udp_addr, put_varint, random_padding, read_varint, take_bytes, take_varint,
    HysteriaStream, AUTH_STATUS, BYTES_PER_MBPS, FRAME_TYPE_TCP_REQUEST, HYSTERIA_ALPN,
    MAX_ADDR_LEN, MAX_PADDING_LEN,
};

pub struct Hysteria2Inbound {
    tag: String,
    listen: String,
    port: u16,
    passwords: Vec<String>,
    down_bytes_per_sec: u64,
    server_config: ServerConfig,
    timeout: Duration,
}

impl Hysteria2Inbound {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        tag: impl Into<String>,
        listen: impl Into<String>,
        port: u16,
        passwords: Vec<String>,
        down_mbps: u32,
        cert_pem: &str,
        key_pem: &str,
        alpn: Vec<String>,
        timeout: Duration,
    ) -> Result<Self, InboundError> {
        let alpn = if alpn.is_empty() {
            vec![HYSTERIA_ALPN.to_string()]
        } else {
            alpn
        };
        let rustls_config = crate::tls_server::server_config(cert_pem, key_pem, &alpn)
            .map_err(|e| InboundError::Invalid(format!("hysteria2 TLS config: {e}")))?;
        let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(rustls_config)
            .map_err(|e| InboundError::Invalid(format!("hysteria2 QUIC crypto: {e}")))?;
        let mut server_config = ServerConfig::with_crypto(Arc::new(crypto));
        let mut transport = quinn::TransportConfig::default();
        transport.datagram_receive_buffer_size(Some(65536));
        server_config.transport_config(Arc::new(transport));

        Ok(Self {
            tag: tag.into(),
            listen: listen.into(),
            port,
            passwords,
            down_bytes_per_sec: u64::from(down_mbps) * BYTES_PER_MBPS,
            server_config,
            timeout,
        })
    }

    fn verify_password(&self, candidate: &str) -> bool {
        let cand = candidate.as_bytes();
        let mut matched = false;
        for pw in &self.passwords {
            let expected = pw.as_bytes();
            if cand.len() == expected.len() {
                let mut diff = 0u8;
                for (a, b) in cand.iter().zip(expected.iter()) {
                    diff |= a ^ b;
                }
                if diff == 0 {
                    matched = true;
                }
            }
        }
        matched
    }
}

#[async_trait]
impl Inbound for Hysteria2Inbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn kind(&self) -> &'static str {
        "hysteria2"
    }

    async fn start(
        self: Arc<Self>,
        ctx: Arc<InboundContext>,
        shutdown: CancellationToken,
    ) -> Result<(), InboundError> {
        let addr: SocketAddr = listen_addr(&self.listen, self.port)?;
        let endpoint = Endpoint::server(self.server_config.clone(), addr).map_err(|source| {
            InboundError::Bind {
                addr: addr.to_string(),
                source,
            }
        })?;
        tracing::info!(tag = %self.tag, %addr, "hysteria2 inbound listening");

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = shutdown.cancelled() => {
                        endpoint.close(0u32.into(), b"shutdown");
                        break;
                    }
                    incoming = endpoint.accept() => {
                        let Some(incoming) = incoming else { break };
                        let me = Arc::clone(&self);
                        let ctx = Arc::clone(&ctx);
                        let conn_shutdown = shutdown.child_token();
                        tokio::spawn(async move {
                            let peer = incoming.remote_address();
                            let Ok(conn) = incoming.await else { return };
                            if let Err(e) = me.handle_connection(conn, peer, ctx, conn_shutdown).await {
                                tracing::debug!(error = %e, %peer, "hysteria2 connection ended");
                            }
                        });
                    }
                }
            }
        });
        Ok(())
    }
}

impl Hysteria2Inbound {
    async fn handle_connection(
        self: Arc<Self>,
        conn: Connection,
        peer: SocketAddr,
        ctx: Arc<InboundContext>,
        shutdown: CancellationToken,
    ) -> Result<(), InboundError> {
        let mut h3_conn: h3::server::Connection<_, Bytes> =
            h3::server::Connection::new(h3_quinn::Connection::new(conn.clone()))
                .await
                .map_err(|e| InboundError::Protocol(format!("hysteria2 h3 handshake: {e}")))?;

        let auth_ok = tokio::time::timeout(self.timeout, async {
            let Some(resolver) = h3_conn
                .accept()
                .await
                .map_err(|e| InboundError::Protocol(format!("hysteria2 h3 accept: {e}")))?
            else {
                return Err(InboundError::Protocol(
                    "hysteria2 h3 closed before auth".into(),
                ));
            };
            let (req, mut stream) = resolver
                .resolve_request()
                .await
                .map_err(|e| InboundError::Protocol(format!("hysteria2 h3 resolve: {e}")))?;

            let is_auth_req = req.method() == http::Method::POST && req.uri().path() == "/auth";
            let presented = req
                .headers()
                .get("hysteria-auth")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");

            if !is_auth_req || !self.verify_password(presented) {
                let resp = http::Response::builder()
                    .status(http::StatusCode::NOT_FOUND)
                    .body(())
                    .map_err(|e| InboundError::Protocol(e.to_string()))?;
                let _ = stream.send_response(resp).await;
                let _ = stream.finish().await;
                return Ok(false);
            }

            let cc_rx = if self.down_bytes_per_sec == 0 {
                "auto".to_string()
            } else {
                self.down_bytes_per_sec.to_string()
            };
            let resp = http::Response::builder()
                .status(AUTH_STATUS)
                .header("hysteria-udp", "true")
                .header("hysteria-cc-rx", cc_rx)
                .header("hysteria-padding", random_padding(32))
                .body(())
                .map_err(|e| InboundError::Protocol(e.to_string()))?;
            stream
                .send_response(resp)
                .await
                .map_err(|e| InboundError::Protocol(format!("hysteria2 auth response: {e}")))?;
            stream
                .finish()
                .await
                .map_err(|e| InboundError::Protocol(format!("hysteria2 auth finish: {e}")))?;
            Ok(true)
        })
        .await
        .map_err(|_| InboundError::Protocol("hysteria2 auth timeout".into()))??;

        if !auth_ok {
            conn.close(0u32.into(), b"unauthorized");
            return Err(InboundError::Protocol(
                "hysteria2 authentication failed".into(),
            ));
        }

        // The h3 accept loop and `conn.accept_bi()` compete for the same QUIC streams. Once
        // authentication is done, stop accepting HTTP/3 requests, but keep the h3 connection
        // object alive: dropping it can tear down the shared QUIC connection.
        let h3_guard = tokio::spawn(async move {
            let _keep_alive = h3_conn;
            std::future::pending::<()>().await;
        });

        let udp_conn = conn.clone();
        let udp_ctx = Arc::clone(&ctx);
        let udp_shutdown = shutdown.clone();
        let udp_task = tokio::spawn(async move {
            Self::serve_udp(udp_conn, peer, udp_ctx, udp_shutdown).await;
        });

        loop {
            tokio::select! {
                _ = shutdown.cancelled() => break,
                bi = conn.accept_bi() => {
                    let Ok((send, recv)) = bi else { break };
                    let ctx = Arc::clone(&ctx);
                    let timeout = self.timeout;
                    tokio::spawn(async move {
                        if let Err(e) = Self::handle_tcp_stream(send, recv, peer, ctx, timeout).await {
                            tracing::debug!(error = %e, %peer, "hysteria2 tcp stream ended");
                        }
                    });
                }
            }
        }

        udp_task.abort();
        h3_guard.abort();
        Ok(())
    }

    async fn handle_tcp_stream(
        mut send: quinn::SendStream,
        mut recv: quinn::RecvStream,
        peer: SocketAddr,
        ctx: Arc<InboundContext>,
        timeout: Duration,
    ) -> Result<(), InboundError> {
        let target = tokio::time::timeout(timeout, async {
            let frame_type = read_varint(&mut recv).await?;
            if frame_type != FRAME_TYPE_TCP_REQUEST {
                return Err(InboundError::Protocol(format!(
                    "hysteria2 unexpected frame type 0x{frame_type:x}"
                )));
            }
            let addr_len = read_varint(&mut recv).await?;
            if addr_len == 0 || addr_len > MAX_ADDR_LEN {
                return Err(InboundError::Protocol(
                    "hysteria2 invalid TCPRequest addr length".into(),
                ));
            }
            let mut addr_buf = vec![0u8; addr_len as usize];
            recv.read_exact(&mut addr_buf)
                .await
                .map_err(|e| InboundError::Protocol(format!("hysteria2 addr read: {e}")))?;
            let addr_str = std::str::from_utf8(&addr_buf)
                .map_err(|_| InboundError::Protocol("hysteria2 addr not UTF-8".into()))?;
            let target = parse_udp_addr(addr_str).map_err(|e| {
                InboundError::Protocol(format!("hysteria2 bad addr `{addr_str}`: {e}"))
            })?;
            let pad_len = read_varint(&mut recv).await?;
            if pad_len > MAX_PADDING_LEN {
                return Err(InboundError::Protocol(
                    "hysteria2 TCPRequest padding too long".into(),
                ));
            }
            if pad_len > 0 {
                let mut pad = vec![0u8; pad_len as usize];
                recv.read_exact(&mut pad)
                    .await
                    .map_err(|e| InboundError::Protocol(format!("hysteria2 padding read: {e}")))?;
            }
            Ok(target)
        })
        .await
        .map_err(|_| InboundError::Protocol("hysteria2 TCPRequest timeout".into()))??;

        match open_tcp(&ctx, &target, peer, "tcp").await {
            Ok(mut outbound) => {
                let mut resp = Vec::with_capacity(4);
                resp.push(0u8); // status ok
                put_varint(&mut resp, 0); // msg len
                put_varint(&mut resp, 0); // pad len
                send.write_all(&resp).await.map_err(|e| {
                    InboundError::Protocol(format!("hysteria2 TCPResponse write: {e}"))
                })?;

                let mut client = HysteriaStream { recv, send };
                let _ = tokio::io::copy_bidirectional(&mut client, &mut outbound).await;
                let _ = outbound.shutdown().await;
                Ok(())
            }
            Err(err) => {
                let msg = err.to_string();
                let msg_bytes = &msg.as_bytes()[..msg.len().min(512)];
                let mut resp = Vec::with_capacity(msg_bytes.len() + 8);
                resp.push(1u8); // error status
                put_varint(&mut resp, msg_bytes.len() as u64);
                resp.extend_from_slice(msg_bytes);
                put_varint(&mut resp, 0);
                let _ = send.write_all(&resp).await;
                let _ = send.finish();
                Err(err)
            }
        }
    }

    async fn serve_udp(
        conn: Connection,
        peer: SocketAddr,
        ctx: Arc<InboundContext>,
        shutdown: CancellationToken,
    ) {
        type UdpSessionMap = Arc<Mutex<HashMap<u32, Arc<dyn OutboundUdp>>>>;
        let sessions: UdpSessionMap = Arc::new(Mutex::new(HashMap::new()));
        let mut tasks: Vec<tokio::task::JoinHandle<()>> = Vec::new();
        // Authenticated clients can mint arbitrary session ids; cap both maps so a single peer
        // cannot exhaust memory or task slots.
        const MAX_SESSIONS: usize = 1024;
        const MAX_FRAGMENT_SETS: usize = 1024;
        struct Frag {
            parts: Vec<Option<Vec<u8>>>,
            updated: std::time::Instant,
        }
        let mut fragments: HashMap<(u32, u16), Frag> = HashMap::new();

        loop {
            let datagram = tokio::select! {
                _ = shutdown.cancelled() => break,
                d = conn.read_datagram() => match d {
                    Ok(d) => d,
                    Err(_) => break,
                }
            };
            let mut cursor = &datagram[..];
            if cursor.len() < 8 {
                continue;
            }
            let session_id = cursor.get_u32();
            let packet_id = cursor.get_u16();
            let frag_id = cursor.get_u8();
            let frag_count = cursor.get_u8();
            let Ok(addr_len) = take_varint(&mut cursor) else {
                continue;
            };
            if addr_len == 0 || addr_len > MAX_ADDR_LEN {
                continue;
            }
            let Ok(addr_bytes) = take_bytes(&mut cursor, addr_len as usize) else {
                continue;
            };
            let Ok(addr_str) = std::str::from_utf8(addr_bytes) else {
                continue;
            };
            let Ok(target) = parse_udp_addr(addr_str) else {
                continue;
            };
            let payload = cursor;
            // Reassemble fragmented UDP datagrams (large DNS answers, QUIC, ...) before dispatch.
            let assembled: Option<Vec<u8>> = if frag_count <= 1 {
                Some(payload.to_vec())
            } else {
                if frag_id >= frag_count {
                    continue;
                }
                let now = std::time::Instant::now();
                fragments.retain(|_, f| {
                    now.duration_since(f.updated) < std::time::Duration::from_secs(30)
                });
                if fragments.len() > MAX_FRAGMENT_SETS {
                    fragments.clear();
                }
                let entry = fragments
                    .entry((session_id, packet_id))
                    .or_insert_with(|| Frag {
                        parts: vec![None; frag_count as usize],
                        updated: now,
                    });
                if entry.parts.len() != frag_count as usize {
                    entry.parts = vec![None; frag_count as usize];
                }
                entry.parts[frag_id as usize] = Some(payload.to_vec());
                entry.updated = now;
                if entry.parts.iter().all(|p| p.is_some()) {
                    let finished = fragments.remove(&(session_id, packet_id)).unwrap();
                    let mut joined = Vec::new();
                    for part in finished.parts.into_iter().flatten() {
                        joined.extend_from_slice(&part);
                    }
                    Some(joined)
                } else {
                    None
                }
            };
            let Some(payload) = assembled else {
                continue;
            };

            // Drop new session ids once the table is full; existing sessions keep working.
            if sessions.lock().await.len() >= MAX_SESSIONS
                && !sessions.lock().await.contains_key(&session_id)
            {
                continue;
            }

            let udp_session = {
                let existing = sessions.lock().await.get(&session_id).cloned();
                if let Some(s) = existing {
                    s
                } else {
                    let Ok(opened) = open_udp_session(&ctx, &target, peer).await else {
                        continue;
                    };
                    let shared: Arc<dyn OutboundUdp> = Arc::from(opened);
                    sessions
                        .lock()
                        .await
                        .insert(session_id, Arc::clone(&shared));

                    let recv_session = Arc::clone(&shared);
                    let recv_conn = conn.clone();
                    let recv_sessions = Arc::clone(&sessions);
                    let udp_timeout = ctx.udp_timeout;
                    let recv_shutdown = shutdown.clone();
                    tasks.push(tokio::spawn(async move {
                        let mut buf = vec![0u8; 65535];
                        let pkt_id = AtomicU16::new(0);
                        loop {
                            let res = tokio::select! {
                                _ = recv_shutdown.cancelled() => break,
                                r = tokio::time::timeout(udp_timeout, recv_session.recv_from(&mut buf)) => r,
                            };
                            match res {
                                Ok(Ok((n, src))) => {
                                    let addr = format!("{}:{}", src.host_string(), src.port());
                                    let mut out = Vec::with_capacity(16 + addr.len() + n);
                                    out.put_u32(session_id);
                                    out.put_u16(pkt_id.fetch_add(1, Ordering::Relaxed));
                                    out.put_u8(0);
                                    out.put_u8(1);
                                    put_varint(&mut out, addr.len() as u64);
                                    out.extend_from_slice(addr.as_bytes());
                                    out.extend_from_slice(&buf[..n]);
                                    if recv_conn.send_datagram(Bytes::from(out)).is_err() {
                                        break;
                                    }
                                }
                                _ => break,
                            }
                        }
                        recv_sessions.lock().await.remove(&session_id);
                    }));
                    shared
                }
            };

            let _ = udp_session.send_to(&payload, &target).await;
            if tasks.len() > MAX_SESSIONS * 2 {
                tasks.retain(|t| !t.is_finished());
            }
        }

        for t in tasks {
            t.abort();
        }
    }
}
