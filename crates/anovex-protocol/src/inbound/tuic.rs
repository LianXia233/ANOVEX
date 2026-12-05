//! TUIC v5 inbound: QUIC + TLS keying-material exporter auth + TCP bi-stream + UDP native/UoT relay.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::Arc;
use std::time::Duration;

use anovex_common::addr::SocksAddr;
use anovex_route::outbound::OutboundUdp;
use async_trait::async_trait;
use quinn::{Connection, Endpoint, RecvStream, ServerConfig};
use tokio::io::AsyncWriteExt;
use tokio::sync::Mutex;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use super::socks::listen_addr;
use super::{open_tcp, open_udp_session, Inbound, InboundContext, InboundError};
use crate::tuic::{
    build_packet_bytes, parse_packet_bytes, Fragment, TuicStream, ATTR_FQDN, ATTR_IPV4, ATTR_IPV6,
    ATTR_NONE, CMD_AUTHENTICATE, CMD_CONNECT, CMD_DISSOCIATE, CMD_HEARTBEAT, CMD_PACKET, TUIC_ALPN,
    VERSION,
};

struct UdpAssoc {
    session: Arc<dyn OutboundUdp>,
    fragments: HashMap<u16, Fragment>,
    recv_task: JoinHandle<()>,
}

type AssocMap = Arc<Mutex<HashMap<u16, UdpAssoc>>>;

pub struct TuicInbound {
    tag: String,
    listen: String,
    port: u16,
    users: Vec<([u8; 16], String)>,
    auth_timeout: Duration,
    server_config: ServerConfig,
}

impl TuicInbound {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        tag: impl Into<String>,
        listen: impl Into<String>,
        port: u16,
        users: Vec<([u8; 16], String)>,
        congestion: Option<String>,
        auth_timeout: Duration,
        cert_pem: &str,
        key_pem: &str,
        alpn: Vec<String>,
    ) -> Result<Self, InboundError> {
        let alpn = if alpn.is_empty() {
            vec![TUIC_ALPN.to_string()]
        } else {
            alpn
        };
        let rustls_config = crate::tls_server::server_config(cert_pem, key_pem, &alpn)
            .map_err(|e| InboundError::Invalid(format!("tuic TLS config: {e}")))?;
        let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(rustls_config)
            .map_err(|e| InboundError::Invalid(format!("tuic QUIC crypto: {e}")))?;
        let mut server_config = ServerConfig::with_crypto(Arc::new(crypto));
        let mut transport = quinn::TransportConfig::default();
        transport.datagram_receive_buffer_size(Some(65536));
        match congestion.as_deref() {
            Some("new_reno") => {
                transport.congestion_controller_factory(Arc::new(
                    quinn::congestion::NewRenoConfig::default(),
                ));
            }
            Some("bbr") => {
                transport.congestion_controller_factory(Arc::new(
                    quinn::congestion::BbrConfig::default(),
                ));
            }
            _ => {}
        }
        server_config.transport_config(Arc::new(transport));

        Ok(Self {
            tag: tag.into(),
            listen: listen.into(),
            port,
            users,
            auth_timeout,
            server_config,
        })
    }

    fn verify_token(&self, conn: &Connection, uuid_bytes: &[u8; 16], token: &[u8; 32]) -> bool {
        let mut matched = false;
        for (expected_uuid, password) in &self.users {
            if expected_uuid != uuid_bytes {
                continue;
            }
            let mut expected_token = [0u8; 32];
            if conn
                .export_keying_material(&mut expected_token, expected_uuid, password.as_bytes())
                .is_err()
            {
                continue;
            }
            let mut diff = 0u8;
            for (a, b) in expected_token.iter().zip(token.iter()) {
                diff |= a ^ b;
            }
            if diff == 0 {
                matched = true;
            }
        }
        matched
    }
}

#[async_trait]
impl Inbound for TuicInbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn kind(&self) -> &'static str {
        "tuic"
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
        tracing::info!(tag = %self.tag, %addr, "tuic inbound listening");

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
                                tracing::debug!(error = %e, %peer, "tuic connection ended");
                            }
                        });
                    }
                }
            }
        });
        Ok(())
    }
}

impl TuicInbound {
    async fn handle_connection(
        self: Arc<Self>,
        conn: Connection,
        peer: SocketAddr,
        ctx: Arc<InboundContext>,
        shutdown: CancellationToken,
    ) -> Result<(), InboundError> {
        // 1. Authenticate via unidirectional stream: [0x05][0x00][UUID:16][TOKEN:32].
        let auth_ok = tokio::time::timeout(self.auth_timeout, async {
            let mut recv = conn
                .accept_uni()
                .await
                .map_err(|e| InboundError::Protocol(format!("tuic auth accept_uni: {e}")))?;
            let mut buf = [0u8; 50];
            recv.read_exact(&mut buf)
                .await
                .map_err(|e| InboundError::Protocol(format!("tuic auth read: {e}")))?;
            if buf[0] != VERSION || buf[1] != CMD_AUTHENTICATE {
                return Ok::<bool, InboundError>(false);
            }
            let mut uuid_bytes = [0u8; 16];
            uuid_bytes.copy_from_slice(&buf[2..18]);
            let mut token = [0u8; 32];
            token.copy_from_slice(&buf[18..50]);
            Ok(self.verify_token(&conn, &uuid_bytes, &token))
        })
        .await
        .map_err(|_| InboundError::Protocol("tuic auth timeout".into()))??;

        if !auth_ok {
            conn.close(0u32.into(), b"unauthorized");
            return Err(InboundError::Protocol("tuic authentication failed".into()));
        }

        let assocs: AssocMap = Arc::new(Mutex::new(HashMap::new()));

        // 2. Native QUIC datagram UDP relay + heartbeat loop.
        let dg_conn = conn.clone();
        let dg_ctx = Arc::clone(&ctx);
        let dg_assocs = Arc::clone(&assocs);
        let dg_shutdown = shutdown.clone();
        let dg_task = tokio::spawn(async move {
            loop {
                let datagram = tokio::select! {
                    _ = dg_shutdown.cancelled() => break,
                    d = dg_conn.read_datagram() => match d {
                        Ok(d) => d,
                        Err(_) => break,
                    }
                };
                Self::handle_udp_frame(
                    &datagram,
                    false,
                    &dg_conn,
                    peer,
                    &dg_ctx,
                    &dg_assocs,
                    &dg_shutdown,
                )
                .await;
            }
        });

        // 3. UoT (unidirectional stream) UDP relay + dissociate loop.
        let uni_conn = conn.clone();
        let uni_ctx = Arc::clone(&ctx);
        let uni_assocs = Arc::clone(&assocs);
        let uni_shutdown = shutdown.clone();
        let uni_task = tokio::spawn(async move {
            loop {
                let mut recv = tokio::select! {
                    _ = uni_shutdown.cancelled() => break,
                    u = uni_conn.accept_uni() => match u {
                        Ok(u) => u,
                        Err(_) => break,
                    }
                };
                let conn = uni_conn.clone();
                let ctx = Arc::clone(&uni_ctx);
                let assocs = Arc::clone(&uni_assocs);
                let shutdown = uni_shutdown.clone();
                tokio::spawn(async move {
                    let Ok(bytes) = recv.read_to_end(64 * 1024).await else {
                        return;
                    };
                    Self::handle_udp_frame(&bytes, true, &conn, peer, &ctx, &assocs, &shutdown)
                        .await;
                });
            }
        });

        // 4. TCP relay over bidirectional streams: [0x05][0x01][ADDR].
        loop {
            tokio::select! {
                _ = shutdown.cancelled() => break,
                bi = conn.accept_bi() => {
                    let Ok((send, recv)) = bi else { break };
                    let ctx = Arc::clone(&ctx);
                    let timeout = self.auth_timeout;
                    tokio::spawn(async move {
                        if let Err(e) = Self::handle_tcp_stream(send, recv, peer, ctx, timeout).await {
                            tracing::debug!(error = %e, %peer, "tuic tcp stream ended");
                        }
                    });
                }
            }
        }

        dg_task.abort();
        uni_task.abort();
        let mut map = assocs.lock().await;
        for (_, assoc) in map.drain() {
            assoc.recv_task.abort();
        }
        Ok(())
    }

    async fn handle_tcp_stream(
        send: quinn::SendStream,
        mut recv: RecvStream,
        peer: SocketAddr,
        ctx: Arc<InboundContext>,
        timeout: Duration,
    ) -> Result<(), InboundError> {
        let target = tokio::time::timeout(timeout, async {
            let mut head = [0u8; 2];
            recv.read_exact(&mut head)
                .await
                .map_err(|e| InboundError::Protocol(format!("tuic tcp header: {e}")))?;
            if head[0] != VERSION || head[1] != CMD_CONNECT {
                return Err(InboundError::Protocol(format!(
                    "tuic unexpected tcp command: {:02x} {:02x}",
                    head[0], head[1]
                )));
            }
            read_tuic_addr(&mut recv).await
        })
        .await
        .map_err(|_| InboundError::Protocol("tuic tcp header timeout".into()))??;

        let mut outbound = open_tcp(&ctx, &target, peer, "tcp").await?;
        let mut client = TuicStream { recv, send };
        let _ = tokio::io::copy_bidirectional(&mut client, &mut outbound).await;
        let _ = outbound.shutdown().await;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    async fn handle_udp_frame(
        frame: &[u8],
        uot: bool,
        conn: &Connection,
        peer: SocketAddr,
        ctx: &Arc<InboundContext>,
        assocs: &AssocMap,
        shutdown: &CancellationToken,
    ) {
        if frame.len() < 2 || frame[0] != VERSION {
            return;
        }
        match frame[1] {
            CMD_HEARTBEAT => {}
            CMD_DISSOCIATE if frame.len() >= 4 => {
                let assoc_id = u16::from_be_bytes([frame[2], frame[3]]);
                if let Some(assoc) = assocs.lock().await.remove(&assoc_id) {
                    assoc.recv_task.abort();
                }
            }
            CMD_PACKET if frame.len() >= 4 => {
                let assoc_id = u16::from_be_bytes([frame[2], frame[3]]);
                // Ensure an association exists so we can reassemble fragments and send.
                let (session, parsed) = {
                    let mut map = assocs.lock().await;
                    if let Some(assoc) = map.get_mut(&assoc_id) {
                        let parsed = parse_packet_bytes(frame, assoc_id, &mut assoc.fragments);
                        (Arc::clone(&assoc.session), parsed)
                    } else {
                        let mut fresh_frags = HashMap::new();
                        let parsed = parse_packet_bytes(frame, assoc_id, &mut fresh_frags);
                        let target_hint = match &parsed {
                            Ok(Some((_, dst))) => dst.clone(),
                            _ => SocksAddr::unspecified_v4(0),
                        };
                        drop(map);
                        // Authenticated clients can mint arbitrary assoc ids; cap the table so a
                        // single peer cannot exhaust memory or outbound UDP sessions.
                        const MAX_ASSOCS: usize = 1024;
                        if assocs.lock().await.len() >= MAX_ASSOCS {
                            return;
                        }
                        let Ok(opened) = open_udp_session(ctx, &target_hint, peer).await else {
                            return;
                        };
                        let shared: Arc<dyn OutboundUdp> = Arc::from(opened);
                        let recv_session = Arc::clone(&shared);
                        let recv_conn = conn.clone();
                        let recv_assocs = Arc::clone(assocs);
                        let udp_timeout = ctx.udp_timeout;
                        let recv_shutdown = shutdown.clone();
                        let recv_task = tokio::spawn(async move {
                            let mut buf = vec![0u8; 65535];
                            let pkt_id = AtomicU16::new(0);
                            loop {
                                let res = tokio::select! {
                                    _ = recv_shutdown.cancelled() => break,
                                    r = tokio::time::timeout(udp_timeout, recv_session.recv_from(&mut buf)) => r,
                                };
                                match res {
                                    Ok(Ok((n, src))) => {
                                        let id = pkt_id.fetch_add(1, Ordering::Relaxed);
                                        let Ok(pkt) =
                                            build_packet_bytes(assoc_id, id, &buf[..n], &src)
                                        else {
                                            continue;
                                        };
                                        if uot {
                                            let Ok(mut uni) = recv_conn.open_uni().await else {
                                                break;
                                            };
                                            if uni.write_all(&pkt).await.is_err() {
                                                break;
                                            }
                                            let _ = uni.finish();
                                        } else if recv_conn.send_datagram(pkt).is_err() {
                                            break;
                                        }
                                    }
                                    _ => break,
                                }
                            }
                            recv_assocs.lock().await.remove(&assoc_id);
                        });
                        let mut map = assocs.lock().await;
                        map.insert(
                            assoc_id,
                            UdpAssoc {
                                session: Arc::clone(&shared),
                                fragments: fresh_frags,
                                recv_task,
                            },
                        );
                        (shared, parsed)
                    }
                };
                if let Ok(Some((payload, target))) = parsed {
                    let _ = session.send_to(&payload, &target).await;
                }
            }
            _ => {}
        }
    }
}

async fn read_tuic_addr(recv: &mut RecvStream) -> Result<SocksAddr, InboundError> {
    let mut attr = [0u8; 1];
    recv.read_exact(&mut attr)
        .await
        .map_err(|e| InboundError::Protocol(format!("tuic addr type: {e}")))?;
    let host = match attr[0] {
        ATTR_IPV4 => {
            let mut octets = [0u8; 4];
            recv.read_exact(&mut octets)
                .await
                .map_err(|e| InboundError::Protocol(format!("tuic ipv4: {e}")))?;
            Some(IpAddr::V4(Ipv4Addr::from(octets)))
        }
        ATTR_IPV6 => {
            let mut octets = [0u8; 16];
            recv.read_exact(&mut octets)
                .await
                .map_err(|e| InboundError::Protocol(format!("tuic ipv6: {e}")))?;
            Some(IpAddr::V6(Ipv6Addr::from(octets)))
        }
        ATTR_FQDN => {
            let mut len = [0u8; 1];
            recv.read_exact(&mut len)
                .await
                .map_err(|e| InboundError::Protocol(format!("tuic fqdn len: {e}")))?;
            let mut domain_buf = vec![0u8; len[0] as usize];
            recv.read_exact(&mut domain_buf)
                .await
                .map_err(|e| InboundError::Protocol(format!("tuic fqdn: {e}")))?;
            let domain = std::str::from_utf8(&domain_buf)
                .map_err(|_| InboundError::Protocol("tuic fqdn not utf-8".into()))?;
            let mut port = [0u8; 2];
            recv.read_exact(&mut port)
                .await
                .map_err(|e| InboundError::Protocol(format!("tuic port: {e}")))?;
            return Ok(SocksAddr::new_domain(domain, u16::from_be_bytes(port)));
        }
        ATTR_NONE => None,
        other => {
            return Err(InboundError::Protocol(format!(
                "tuic unknown address type 0x{other:02x}"
            )));
        }
    };
    let mut port = [0u8; 2];
    recv.read_exact(&mut port)
        .await
        .map_err(|e| InboundError::Protocol(format!("tuic port: {e}")))?;
    let port = u16::from_be_bytes(port);
    match host {
        Some(ip) => Ok(SocksAddr::new_ip(ip, port)),
        None => Ok(SocksAddr::new_domain("", port)),
    }
}
