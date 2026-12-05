//! SOCKS5 inbound: RFC 1928 + RFC 1929 username/password, CONNECT and UDP ASSOCIATE.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use anovex_common::addr::SocksAddr;
use async_trait::async_trait;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio_util::sync::CancellationToken;

use super::{open_tcp_sniffed, peer_of, secure_eq, Inbound, InboundContext, InboundError};

const MAX_UDP_PACKET: usize = 64 * 1024;

pub struct SocksInbound {
    tag: String,
    listen: String,
    port: u16,
    users: Vec<(String, String)>,
    #[allow(dead_code)] // negotiated UDP idle timeout: reserved for association expiry
    udp_timeout: Duration,
}

impl SocksInbound {
    pub fn new(
        tag: impl Into<String>,
        listen: impl Into<String>,
        port: u16,
        users: Vec<(String, String)>,
        #[allow(dead_code)] // negotiated UDP idle timeout: reserved for association expiry
        udp_timeout: Duration,
    ) -> Self {
        Self {
            tag: tag.into(),
            listen: listen.into(),
            port,
            users,
            udp_timeout,
        }
    }
}

#[async_trait]
impl Inbound for SocksInbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn kind(&self) -> &'static str {
        "socks"
    }

    async fn start(
        self: Arc<Self>,
        ctx: Arc<InboundContext>,
        shutdown: CancellationToken,
    ) -> Result<(), InboundError> {
        let addr = listen_addr(&self.listen, self.port)?;
        let listener = TcpListener::bind(addr)
            .await
            .map_err(|source| InboundError::Bind {
                addr: addr.to_string(),
                source,
            })?;
        tracing::info!(tag = %self.tag, %addr, "socks inbound listening");
        let me = Arc::clone(&self);
        let mut scoped = (*ctx).clone();
        scoped.auth_users = self.users.clone();
        let ctx_for_task = Arc::new(scoped);
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = shutdown.cancelled() => break,
                    accepted = listener.accept() => {
                        match accepted {
                            Ok((stream, peer)) => {
                                let me = Arc::clone(&me);
                                let ctx = Arc::clone(&ctx_for_task);
                                tokio::spawn(async move {
                                    ctx.counters.connection_opened();
                                    let result = handle(stream, &ctx).await;
                                    if let Err(e) = result {
                                        tracing::debug!(tag = %me.tag, %peer, error = %e, "socks connection ended");
                                    }
                                    ctx.counters.connection_closed();
                                });
                            }
                            Err(e) => tracing::warn!(tag = %me.tag, error = %e, "accept failed"),
                        }
                    }
                }
            }
            tracing::info!(tag = %me.tag, "socks inbound stopped");
        });
        Ok(())
    }
}

pub(crate) async fn handle_mixed(
    stream: TcpStream,
    ctx: &InboundContext,
) -> Result<(), InboundError> {
    handle(stream, ctx).await
}

pub(crate) async fn handle(
    mut stream: TcpStream,
    ctx: &InboundContext,
) -> Result<(), InboundError> {
    let peer = peer_of(&stream);

    let (cmd, target) = tokio::time::timeout(Duration::from_secs(15), async {
        // Greeting.
        let mut header = [0u8; 2];
        stream.read_exact(&mut header).await?;
        if header[0] != 5 {
            return Err(InboundError::Protocol(format!(
                "unsupported socks version {}",
                header[0]
            )));
        }
        let nmethods = header[1] as usize;
        if nmethods == 0 {
            return Err(InboundError::Protocol(
                "no authentication methods offered".into(),
            ));
        }
        let mut methods = vec![0u8; nmethods];
        stream.read_exact(&mut methods).await?;

        let require_auth = !ctx.credentials().is_empty();
        let chosen = if require_auth {
            0x02
        } else if methods.contains(&0x00) {
            0x00
        } else {
            let _ = reject(&mut stream, 0xFF).await;
            return Err(InboundError::Protocol(
                "no acceptable authentication method".into(),
            ));
        };
        stream.write_all(&[5, chosen]).await?;

        if chosen == 0x02 {
            authenticate(&mut stream, ctx).await?;
        }

        // Request.
        let mut req = [0u8; 4];
        stream.read_exact(&mut req).await?;
        if req[0] != 5 {
            return Err(InboundError::Protocol("invalid request version".into()));
        }
        let cmd = req[1];
        let target = read_target(&mut stream, req[3]).await?;
        Ok::<_, InboundError>((cmd, target))
    })
    .await
    .map_err(|_| InboundError::Protocol("socks handshake timeout".into()))??;

    match cmd {
        0x01 => {
            let remote = match open_tcp_sniffed(ctx, &target, peer, "tcp", &mut stream).await {
                Ok(stream) => stream,
                Err(e) => {
                    let rep = match e {
                        InboundError::Route(_) => 0x04,
                        _ => 0x01,
                    };
                    reply(&mut stream, rep, SocksAddr::unspecified_v4(0)).await?;
                    return Err(e);
                }
            };
            // The outbound may be a boxed framed stream (Shadowsocks, ...) with no local address
            // accessor; SOCKS clients accept 0.0.0.0:0 meaning "unknown".
            reply(&mut stream, 0x00, SocksAddr::unspecified_v4(0)).await?;
            relay(stream, remote).await?;
            Ok(())
        }
        0x03 => udp_associate(stream, ctx, peer, target).await,
        _ => {
            reply(&mut stream, 0x07, SocksAddr::unspecified_v4(0)).await?;
            Err(InboundError::Unsupported(format!("socks command {cmd}")))
        }
    }
}

async fn authenticate(stream: &mut TcpStream, ctx: &InboundContext) -> Result<(), InboundError> {
    let mut ver = [0u8; 1];
    stream.read_exact(&mut ver).await?;
    if ver[0] != 1 {
        return Err(InboundError::Protocol(
            "unsupported username/password version".into(),
        ));
    }
    let mut ulen = [0u8; 1];
    stream.read_exact(&mut ulen).await?;
    let mut user = vec![0u8; ulen[0] as usize];
    stream.read_exact(&mut user).await?;
    let mut plen = [0u8; 1];
    stream.read_exact(&mut plen).await?;
    let mut pass = vec![0u8; plen[0] as usize];
    stream.read_exact(&mut pass).await?;

    let user = String::from_utf8_lossy(&user).to_string();
    let pass = String::from_utf8_lossy(&pass).to_string();
    let ok = ctx
        .credentials()
        .iter()
        .any(|(u, p)| secure_eq(u, &user) && secure_eq(p, &pass));
    stream.write_all(&[1, if ok { 0 } else { 1 }]).await?;
    if ok {
        Ok(())
    } else {
        Err(InboundError::Protocol("authentication failed".into()))
    }
}

async fn read_target(stream: &mut TcpStream, atyp: u8) -> Result<SocksAddr, InboundError> {
    let mut port = [0u8; 2];
    match atyp {
        0x01 => {
            let mut octets = [0u8; 4];
            stream.read_exact(&mut octets).await?;
            stream.read_exact(&mut port).await?;
            Ok(SocksAddr::new_ip(
                IpAddr::V4(Ipv4Addr::from(octets)),
                u16::from_be_bytes(port),
            ))
        }
        0x03 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).await?;
            let mut name = vec![0u8; len[0] as usize];
            stream.read_exact(&mut name).await?;
            stream.read_exact(&mut port).await?;
            Ok(SocksAddr::new_domain(
                String::from_utf8_lossy(&name).to_string(),
                u16::from_be_bytes(port),
            ))
        }
        0x04 => {
            let mut octets = [0u8; 16];
            stream.read_exact(&mut octets).await?;
            stream.read_exact(&mut port).await?;
            Ok(SocksAddr::new_ip(
                IpAddr::V6(Ipv6Addr::from(octets)),
                u16::from_be_bytes(port),
            ))
        }
        other => Err(InboundError::Protocol(format!(
            "unknown address type {other}"
        ))),
    }
}

async fn reject(stream: &mut TcpStream, method: u8) -> Result<(), InboundError> {
    let _ = stream.write_all(&[5, method]).await;
    Err(InboundError::Protocol(
        "no acceptable authentication method".into(),
    ))
}

async fn reply(stream: &mut TcpStream, rep: u8, bnd: SocksAddr) -> Result<(), InboundError> {
    let mut buf = vec![5u8, rep, 0];
    match &bnd {
        SocksAddr::Ip(IpAddr::V4(ip), port) => {
            buf.push(1);
            buf.extend_from_slice(&ip.octets());
            buf.extend_from_slice(&port.to_be_bytes());
        }
        SocksAddr::Ip(IpAddr::V6(ip), port) => {
            buf.push(4);
            buf.extend_from_slice(&ip.octets());
            buf.extend_from_slice(&port.to_be_bytes());
        }
        SocksAddr::Domain(domain, port) => {
            buf.push(3);
            buf.push(domain.len() as u8);
            buf.extend_from_slice(domain.as_bytes());
            buf.extend_from_slice(&port.to_be_bytes());
        }
    }
    stream.write_all(&buf).await?;
    Ok(())
}

async fn relay(
    mut client: TcpStream,
    mut remote: Box<dyn anovex_route::outbound::OutboundStream>,
) -> Result<(), InboundError> {
    tokio::io::copy_bidirectional(&mut client, &mut remote).await?;
    Ok(())
}

async fn udp_associate(
    mut stream: TcpStream,
    ctx: &InboundContext,
    peer: SocketAddr,
    requested: SocksAddr,
) -> Result<(), InboundError> {
    let bind_ip = match requested.ip() {
        Some(ip) if !ip.is_unspecified() => ip,
        _ => match stream.local_addr() {
            Ok(local) => local.ip(),
            Err(_) => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        },
    };
    let socket = UdpSocket::bind(SocketAddr::new(bind_ip, 0)).await?;
    let local = socket.local_addr()?;
    reply(
        &mut stream,
        0x00,
        SocksAddr::new_ip(local.ip(), local.port()),
    )
    .await?;
    let socket = Arc::new(socket);

    // One outbound UDP session carries datagrams for every destination, which is what proxy
    // transports (Shadowsocks, ... ) require. A reader task forwards replies back to the client.
    let session = match super::open_udp_session(ctx, &requested, peer).await {
        Ok(s) => Arc::new(s),
        Err(e) => {
            tracing::debug!(error = %e, "udp associate outbound has no UDP support");
            return Ok(());
        }
    };

    // SOCKS UDP replies must go to the address that actually sent the datagram, which is often
    // a different ephemeral port than the TCP control connection's peer.
    let udp_client: Arc<tokio::sync::Mutex<Option<SocketAddr>>> =
        Arc::new(tokio::sync::Mutex::new(if peer.ip().is_unspecified() {
            None
        } else {
            Some(peer)
        }));
    let reader_session = Arc::clone(&session);
    let reader_sock = Arc::clone(&socket);
    let reader_client = Arc::clone(&udp_client);
    let reader = tokio::spawn(async move {
        let mut reply_buf = vec![0u8; MAX_UDP_PACKET];
        loop {
            match reader_session.recv_from(&mut reply_buf).await {
                Ok((n, source)) if n > 0 => {
                    let client = reader_client.lock().await;
                    let Some(client) = *client else {
                        continue;
                    };
                    let header = encode_udp_header(&source);
                    let mut packet = Vec::with_capacity(header.len() + n);
                    packet.extend_from_slice(&header);
                    packet.extend_from_slice(&reply_buf[..n]);
                    let _ = reader_sock.send_to(&packet, client).await;
                }
                _ => break,
            }
        }
    });

    let idle = ctx.udp_timeout.max(Duration::from_secs(1));
    let mut buf = vec![0u8; MAX_UDP_PACKET];
    loop {
        let received = tokio::time::timeout(idle, socket.recv_from(&mut buf)).await;
        let (len, from) = match received {
            Err(_) => break,
            Ok(Err(e)) => return Err(InboundError::Io(e)),
            Ok(Ok(v)) => v,
        };
        if peer.ip() != IpAddr::V4(Ipv4Addr::UNSPECIFIED) && from.ip() != peer.ip() {
            tracing::debug!(%from, "dropping udp packet from unexpected peer");
            continue;
        }
        *udp_client.lock().await = Some(from);
        match parse_udp_header(&buf[..len]) {
            Ok((dest, payload, frag)) => {
                if frag != 0 {
                    continue;
                }
                if let Err(e) = session.send_to(payload, &dest).await {
                    tracing::debug!(target = %dest, error = %e, "udp send failed");
                }
            }
            Err(e) => tracing::debug!(error = %e, "invalid socks udp packet"),
        }
    }
    reader.abort();
    Ok(())
}

fn parse_udp_header(buf: &[u8]) -> Result<(SocksAddr, &[u8], u8), InboundError> {
    if buf.len() < 4 {
        return Err(InboundError::Protocol("udp packet too short".into()));
    }
    let frag = buf[2];
    let atyp = buf[3];
    match atyp {
        0x01 => {
            // RSV(2) FRAG(1) ATYP(1) IPv4(4) PORT(2) = 10 bytes before payload.
            if buf.len() < 10 {
                return Err(InboundError::Protocol("short ipv4 udp packet".into()));
            }
            let ip = Ipv4Addr::new(buf[4], buf[5], buf[6], buf[7]);
            let port = u16::from_be_bytes([buf[8], buf[9]]);
            let payload = &buf[10..];
            Ok((SocksAddr::new_ip(IpAddr::V4(ip), port), payload, frag))
        }
        0x03 => {
            let len = buf[4] as usize;
            if buf.len() < 5 + len + 2 {
                return Err(InboundError::Protocol("short domain udp packet".into()));
            }
            let domain = String::from_utf8_lossy(&buf[5..5 + len]).to_string();
            let port = u16::from_be_bytes([buf[5 + len], buf[5 + len + 1]]);
            let payload = &buf[7 + len..];
            Ok((SocksAddr::new_domain(domain, port), payload, frag))
        }
        0x04 => {
            // RSV(2) FRAG(1) ATYP(1) IPv6(16) PORT(2) = 22 bytes before payload.
            if buf.len() < 22 {
                return Err(InboundError::Protocol("short ipv6 udp packet".into()));
            }
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&buf[4..20]);
            let ip = Ipv6Addr::from(octets);
            let port = u16::from_be_bytes([buf[20], buf[21]]);
            let payload = &buf[22..];
            Ok((SocksAddr::new_ip(IpAddr::V6(ip), port), payload, frag))
        }
        other => Err(InboundError::Protocol(format!(
            "unknown udp address type {other}"
        ))),
    }
}

fn encode_udp_header(target: &SocksAddr) -> Vec<u8> {
    let mut buf = vec![0u8, 0u8, 0u8];
    match target {
        SocksAddr::Ip(IpAddr::V4(ip), port) => {
            buf.push(1);
            buf.extend_from_slice(&ip.octets());
            buf.extend_from_slice(&port.to_be_bytes());
        }
        SocksAddr::Ip(IpAddr::V6(ip), port) => {
            buf.push(4);
            buf.extend_from_slice(&ip.octets());
            buf.extend_from_slice(&port.to_be_bytes());
        }
        SocksAddr::Domain(domain, port) => {
            buf.push(3);
            buf.push(domain.len() as u8);
            buf.extend_from_slice(domain.as_bytes());
            buf.extend_from_slice(&port.to_be_bytes());
        }
    }
    buf
}

pub fn listen_addr(listen: &str, port: u16) -> Result<SocketAddr, InboundError> {
    if let Ok(addr) = listen.parse::<SocketAddr>() {
        return Ok(addr);
    }
    let host = listen.trim();
    if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
    .parse()
    .map_err(|e| InboundError::Invalid(format!("invalid listen address `{listen}:{port}`: {e}")))
}

#[cfg(test)]
mod udp_header_tests {
    use super::*;

    #[test]
    fn rejects_truncated_ipv4_and_ipv6_udp_headers() {
        // 8/9 bytes used to pass the old check and then index buf[8]/buf[9].
        for len in 0..10 {
            let buf = vec![0u8; len];
            assert!(
                parse_udp_header(&buf).is_err(),
                "IPv4 header of {len} bytes must be rejected"
            );
        }
        let mut v4 = vec![0u8; 10];
        v4[3] = 1;
        v4[8] = 0x14;
        v4[9] = 0xe9;
        assert!(parse_udp_header(&v4).is_ok());

        for len in 0..22 {
            let mut buf = vec![0u8; len];
            if len >= 4 {
                buf[3] = 4;
            }
            assert!(
                parse_udp_header(&buf).is_err(),
                "IPv6 header of {len} bytes must be rejected"
            );
        }
        let mut v6 = vec![0u8; 22];
        v6[3] = 4;
        v6[20] = 0x00;
        v6[21] = 0x35;
        assert!(parse_udp_header(&v6).is_ok());
    }
}
