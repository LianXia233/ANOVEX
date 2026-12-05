//! SOCKS5 and HTTP CONNECT outbound clients, so anovex can chain to another instance or any
//! standard proxy without delegating to an external core.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use anovex_common::addr::SocksAddr;
use anovex_common::dial::{Dialer, DomainResolver};
use anovex_dns::engine::DnsEngine;
use anovex_route::outbound::{Outbound, OutboundError, OutboundKind, OutboundTarget, OutboundUdp};
use async_trait::async_trait;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};

pub struct Socks5Outbound {
    tag: String,
    server: SocksAddr,
    dialer: Arc<dyn Dialer>,
    username: Option<String>,
    password: Option<String>,
}

impl Socks5Outbound {
    pub fn new(
        tag: impl Into<String>,
        server: SocksAddr,
        dns: Option<Arc<DnsEngine>>,
        username: Option<String>,
        password: Option<String>,
    ) -> Self {
        let _ = dns;
        Self {
            tag: tag.into(),
            server,
            dialer: anovex_common::dial::DirectDialer::new("socks-out", Duration::from_secs(10)),
            username,
            password,
        }
    }

    /// Scopes this outbound's own server-domain resolution to the proxy-server nameserver.
    pub fn with_resolver(mut self, resolver: Option<Arc<dyn DomainResolver>>) -> Self {
        match resolver {
            Some(resolver) => {
                self.dialer = anovex_common::dial::DirectDialer::new_with_resolver(
                    "socks-out",
                    Duration::from_secs(10),
                    resolver,
                );
            }
            // No profile nameserver: fail closed instead of leaking the node domain to the
            // system resolver (cross-profile leakage / possible proxy loop).
            None => {
                self.dialer = anovex_common::dial::DirectDialer::new_strict(
                    "socks-out",
                    Duration::from_secs(10),
                );
            }
        }
        self
    }

    /// Dials the SOCKS server and completes the method negotiation (RFC 1928 §3 + RFC 1929).
    /// Both CONNECT and UDP ASSOCIATE share this prefix.
    async fn handshake(&self) -> Result<TcpStream, OutboundError> {
        let mut stream = self
            .dialer
            .dial_tcp(&self.server)
            .await
            .map_err(OutboundError::Io)?;

        // Only offer username/password when credentials exist; never offer an empty auth pair.
        let methods: &[u8] = if self.username.is_some() {
            &[0x00, 0x02]
        } else {
            &[0x00]
        };
        let mut greeting = vec![5u8, methods.len() as u8];
        greeting.extend_from_slice(methods);
        stream.write_all(&greeting).await?;

        let mut reply = [0u8; 2];
        stream.read_exact(&mut reply).await?;
        if reply[0] != 5 {
            return Err(OutboundError::Invalid(
                "socks server replied with wrong version".into(),
            ));
        }
        match reply[1] {
            0x00 => {}
            0x02 => {
                let user = self.username.clone().unwrap_or_default();
                let pass = self.password.clone().unwrap_or_default();
                if user.len() > 255 || pass.len() > 255 {
                    return Err(OutboundError::Invalid(
                        "socks credentials exceed 255 bytes".into(),
                    ));
                }
                let mut auth = vec![1u8, user.len() as u8];
                auth.extend_from_slice(user.as_bytes());
                auth.push(pass.len() as u8);
                auth.extend_from_slice(pass.as_bytes());
                stream.write_all(&auth).await?;
                let mut status = [0u8; 2];
                stream.read_exact(&mut status).await?;
                if status[1] != 0 {
                    return Err(OutboundError::Invalid(
                        "socks authentication rejected".into(),
                    ));
                }
            }
            0xFF => {
                return Err(OutboundError::Invalid(
                    "socks server rejected all methods".into(),
                ))
            }
            other => {
                return Err(OutboundError::Invalid(format!(
                    "socks method {other} not offered"
                )))
            }
        }
        Ok(stream)
    }
}

/// Encodes a SOCKS5 UDP request header (RFC 1928 §7) followed by `payload`:
/// `RSV(2) FRAG(1) ATYP(1) DST.ADDR DST.PORT DATA`.
fn encode_udp_datagram(target: &SocksAddr, payload: &[u8]) -> Result<Vec<u8>, OutboundError> {
    let mut out = Vec::with_capacity(4 + 1 + 255 + 2 + payload.len());
    out.extend_from_slice(&[0x00, 0x00, 0x00]); // RSV RSV FRAG=0 (no fragmentation)
    match target {
        SocksAddr::Domain(domain, port) => {
            if domain.len() > 255 {
                return Err(OutboundError::Invalid(
                    "socks udp domain exceeds 255 bytes".into(),
                ));
            }
            out.push(0x03);
            out.push(domain.len() as u8);
            out.extend_from_slice(domain.as_bytes());
            out.extend_from_slice(&port.to_be_bytes());
        }
        SocksAddr::Ip(std::net::IpAddr::V4(v4), port) => {
            out.push(0x01);
            out.extend_from_slice(&v4.octets());
            out.extend_from_slice(&port.to_be_bytes());
        }
        SocksAddr::Ip(std::net::IpAddr::V6(v6), port) => {
            out.push(0x04);
            out.extend_from_slice(&v6.octets());
            out.extend_from_slice(&port.to_be_bytes());
        }
    }
    out.extend_from_slice(payload);
    Ok(out)
}

/// Parses the UDP request header at the start of `buf`, returning the payload offset and the
/// origin address. Bounds checks are pre-computed per address family (the classic 8/10/22 byte
/// minimums) so a truncated datagram can never index out of range.
fn decode_udp_datagram(buf: &[u8]) -> Result<(usize, SocksAddr), OutboundError> {
    if buf.len() < 4 {
        return Err(OutboundError::Invalid("socks udp header truncated".into()));
    }
    if buf[0] != 0 || buf[1] != 0 {
        return Err(OutboundError::Invalid(
            "socks udp reserved bytes set".into(),
        ));
    }
    if buf[2] != 0 {
        return Err(OutboundError::Invalid(format!(
            "socks udp fragment {} is not supported",
            buf[2]
        )));
    }
    match buf[3] {
        1 => {
            if buf.len() < 10 {
                return Err(OutboundError::Invalid("socks udp ipv4 truncated".into()));
            }
            let ip = std::net::Ipv4Addr::new(buf[4], buf[5], buf[6], buf[7]);
            let port = u16::from_be_bytes([buf[8], buf[9]]);
            Ok((10, SocksAddr::new_ip(ip.into(), port)))
        }
        4 => {
            if buf.len() < 22 {
                return Err(OutboundError::Invalid("socks udp ipv6 truncated".into()));
            }
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&buf[4..20]);
            let ip = std::net::Ipv6Addr::from(octets);
            let port = u16::from_be_bytes([buf[20], buf[21]]);
            Ok((22, SocksAddr::new_ip(ip.into(), port)))
        }
        3 => {
            if buf.len() < 5 {
                return Err(OutboundError::Invalid("socks udp domain truncated".into()));
            }
            let len = buf[4] as usize;
            if len == 0 {
                return Err(OutboundError::Invalid("socks udp empty domain".into()));
            }
            if buf.len() < 5 + len + 2 {
                return Err(OutboundError::Invalid("socks udp domain truncated".into()));
            }
            let domain = std::str::from_utf8(&buf[5..5 + len])
                .map_err(|_| OutboundError::Invalid("socks udp domain is not utf-8".into()))?;
            let port = u16::from_be_bytes([buf[5 + len], buf[6 + len]]);
            Ok((7 + len, SocksAddr::new_domain(domain, port)))
        }
        other => Err(OutboundError::Invalid(format!(
            "socks udp atyp {other} is not supported"
        ))),
    }
}

/// Reads the reply to a SOCKS request and returns the bound address, consuming exactly the
/// declared address bytes (ATYP-driven lengths, same as the CONNECT path).
async fn read_socks_reply(stream: &mut TcpStream) -> Result<SocksAddr, OutboundError> {
    let mut head = [0u8; 4];
    stream.read_exact(&mut head).await?;
    if head[1] != 0 {
        return Err(OutboundError::Invalid(format!(
            "socks request failed with code {}",
            head[1]
        )));
    }
    match head[3] {
        1 => {
            let mut rest = [0u8; 6];
            stream.read_exact(&mut rest).await?;
            let ip = std::net::Ipv4Addr::new(rest[0], rest[1], rest[2], rest[3]);
            let port = u16::from_be_bytes([rest[4], rest[5]]);
            Ok(SocksAddr::new_ip(ip.into(), port))
        }
        3 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).await?;
            let mut rest = vec![0u8; len[0] as usize + 2];
            stream.read_exact(&mut rest).await?;
            let domain = std::str::from_utf8(&rest[..len[0] as usize]).unwrap_or_default();
            let port = u16::from_be_bytes([rest[len[0] as usize], rest[len[0] as usize + 1]]);
            Ok(SocksAddr::new_domain(domain, port))
        }
        4 => {
            let mut rest = [0u8; 18];
            stream.read_exact(&mut rest).await?;
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&rest[..16]);
            let ip = std::net::Ipv6Addr::from(octets);
            let port = u16::from_be_bytes([rest[16], rest[17]]);
            Ok(SocksAddr::new_ip(ip.into(), port))
        }
        other => Err(OutboundError::Invalid(format!("socks reply atyp {other}"))),
    }
}

/// A live SOCKS5 UDP association (RFC 1928 §7).
///
/// The association owns two things: the UDP socket connected to the server's relay endpoint, and
/// the TCP control connection that the RFC requires to stay open for the association's lifetime.
/// A reader task watches the control connection and flips `closed` when the server tears the
/// association down, so `send_to`/`recv_from` fail fast instead of blocking on a dead relay.
pub struct Socks5UdpSession {
    udp: UdpSocket,
    closed: Arc<AtomicBool>,
    // Held only to keep the association alive; the reader task owns the read half.
    _control: tokio::net::tcp::OwnedWriteHalf,
    monitor: tokio::task::JoinHandle<()>,
}

impl Drop for Socks5UdpSession {
    fn drop(&mut self) {
        self.monitor.abort();
    }
}

impl Socks5UdpSession {
    fn check_alive(&self) -> Result<(), OutboundError> {
        if self.closed.load(Ordering::Relaxed) {
            return Err(OutboundError::Invalid(
                "socks udp association closed by server".into(),
            ));
        }
        Ok(())
    }
}

#[async_trait]
impl OutboundUdp for Socks5UdpSession {
    async fn send_to(&self, data: &[u8], target: &SocksAddr) -> Result<(), OutboundError> {
        self.check_alive()?;
        let datagram = encode_udp_datagram(target, data)?;
        self.udp.send(&datagram).await?;
        Ok(())
    }

    async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, SocksAddr), OutboundError> {
        // Use a scratch buffer large enough for the header plus a full datagram, then move the
        // payload to the caller's buffer. `recv` would silently truncate; a truncated datagram is
        // worse than a dropped one because the header offsets stay valid but the payload is short.
        let mut scratch = vec![0u8; 65_535 + 262];
        loop {
            self.check_alive()?;
            let n = self.udp.recv(&mut scratch).await?;
            match decode_udp_datagram(&scratch[..n]) {
                Ok((offset, source)) => {
                    let payload_len = n - offset;
                    if payload_len > buf.len() {
                        // Caller buffer too small: report what fits rather than corrupting state.
                        let copy = buf.len();
                        buf[..copy].copy_from_slice(&scratch[offset..offset + copy]);
                        return Ok((copy, source));
                    }
                    buf[..payload_len].copy_from_slice(&scratch[offset..n]);
                    return Ok((payload_len, source));
                }
                // A fragmented or malformed datagram must not kill the association: drop it and
                // keep reading, matching sing-box's behaviour.
                Err(err) => {
                    tracing::debug!(error = %err, "dropping malformed socks udp datagram");
                    continue;
                }
            }
        }
    }
}

#[async_trait]
impl Outbound for Socks5Outbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn kind(&self) -> OutboundKind {
        OutboundKind::Proxy
    }

    async fn connect(
        &self,
        target: &OutboundTarget,
    ) -> Result<Box<dyn anovex_route::outbound::OutboundStream>, OutboundError> {
        let mut stream = self.handshake().await?;

        let mut request = vec![5u8, 1, 0];
        match (&target.domain, target.addr) {
            (Some(domain), _) => {
                request.push(3);
                request.push(domain.len() as u8);
                request.extend_from_slice(domain.as_bytes());
                request.extend_from_slice(&target.port.to_be_bytes());
            }
            (None, Some(addr)) => match addr {
                std::net::SocketAddr::V4(v4) => {
                    request.push(1);
                    request.extend_from_slice(&v4.ip().octets());
                    request.extend_from_slice(&target.port.to_be_bytes());
                }
                std::net::SocketAddr::V6(v6) => {
                    request.push(4);
                    request.extend_from_slice(&v6.ip().octets());
                    request.extend_from_slice(&target.port.to_be_bytes());
                }
            },
            (None, None) => return Err(OutboundError::Invalid("target has no address".into())),
        }
        stream.write_all(&request).await?;

        let _bound = read_socks_reply(&mut stream).await?;
        Ok(Box::new(stream))
    }

    /// UDP ASSOCIATE (RFC 1928 §7). The TCP connection is the association's control channel and
    /// must stay open; the returned session frames every datagram with a SOCKS5 UDP header so a
    /// single association can carry traffic to arbitrary destinations.
    async fn connect_udp_session(&self) -> Result<Box<dyn OutboundUdp>, OutboundError> {
        let mut control = self.handshake().await?;
        // DST.ADDR/DST.PORT describe where the *client* will send from; all-zero means "any".
        control.write_all(&[5u8, 3, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
        let bound = read_socks_reply(&mut control).await?;
        // The address we actually connected to, used when the server answers with an unspecified
        // relay address (the common 0.0.0.0 case). Avoids re-resolving a server domain.
        let peer_ip = control.peer_addr().ok().map(|addr| addr.ip());

        let relay = match bound {
            // Some servers answer with 0.0.0.0:port, meaning "the address you connected to".
            SocksAddr::Ip(ip, port) if ip.is_unspecified() => match peer_ip {
                Some(ip) => SocksAddr::new_ip(ip, port),
                None => {
                    return Err(OutboundError::Invalid(
                        "socks server returned an unspecified udp relay address".into(),
                    ))
                }
            },
            other => other,
        };
        if relay.port() == 0 {
            return Err(OutboundError::Invalid(
                "socks server returned port 0 for udp associate".into(),
            ));
        }

        let udp = if relay.is_ip() && relay.ip().map(|ip| ip.is_ipv6()).unwrap_or(false) {
            UdpSocket::bind("[::]:0").await?
        } else {
            UdpSocket::bind("0.0.0.0:0").await?
        };
        let relay_addr = match relay.as_socket_addr() {
            Some(addr) => addr,
            None => {
                // A domain relay must be resolved with the same resolver as the server, never the
                // system one. Reuse the dialer's UDP path when available.
                return Err(OutboundError::Invalid(format!(
                    "socks udp relay `{relay}` is a domain; servers must return an IP"
                )));
            }
        };
        udp.connect(relay_addr).await?;

        let closed = Arc::new(AtomicBool::new(false));
        let (mut read_half, write_half) = control.into_split();
        let flag = Arc::clone(&closed);
        // The RFC has the server keep the TCP connection open for the association lifetime; EOF
        // means the association is gone even though the UDP socket stays writable.
        let monitor = tokio::spawn(async move {
            let mut discard = [0u8; 256];
            loop {
                match read_half.read(&mut discard).await {
                    Ok(0) => break,
                    Ok(_) => {}
                    Err(_) => break,
                }
            }
            flag.store(true, Ordering::Relaxed);
        });

        tracing::debug!(relay = %relay_addr, tag = %self.tag, "socks udp association established");
        Ok(Box::new(Socks5UdpSession {
            udp,
            closed,
            _control: write_half,
            monitor,
        }))
    }
}

pub struct HttpOutbound {
    tag: String,
    server: SocksAddr,
    dialer: Arc<dyn Dialer>,
    connect_timeout: Duration,
    username: Option<String>,
    password: Option<String>,
}

impl HttpOutbound {
    pub fn new(
        tag: impl Into<String>,
        server: SocksAddr,
        username: Option<String>,
        password: Option<String>,
        connect_timeout: Duration,
    ) -> Self {
        Self {
            tag: tag.into(),
            server,
            dialer: anovex_common::dial::DirectDialer::new("http-out", connect_timeout),
            connect_timeout,
            username,
            password,
        }
    }

    /// Scopes this outbound's own server-domain resolution to the proxy-server nameserver.
    pub fn with_resolver(mut self, resolver: Option<Arc<dyn DomainResolver>>) -> Self {
        match resolver {
            Some(resolver) => {
                self.dialer = anovex_common::dial::DirectDialer::new_with_resolver(
                    "http-out",
                    self.connect_timeout,
                    resolver,
                );
            }
            // No profile nameserver: fail closed instead of leaking the node domain to the
            // system resolver (cross-profile leakage / possible proxy loop).
            None => {
                self.dialer =
                    anovex_common::dial::DirectDialer::new_strict("http-out", self.connect_timeout);
            }
        }
        self
    }
}

#[async_trait]
impl Outbound for HttpOutbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn kind(&self) -> OutboundKind {
        OutboundKind::Proxy
    }

    async fn connect(
        &self,
        target: &OutboundTarget,
    ) -> Result<Box<dyn anovex_route::outbound::OutboundStream>, OutboundError> {
        let mut stream = self
            .dialer
            .dial_tcp(&self.server)
            .await
            .map_err(OutboundError::Io)?;
        // Real-IP DNS / TUN targets arrive as IPs, not domains. Requiring a domain made the
        // HTTP CONNECT outbound unusable outside domain-based routing.
        let host = match (&target.domain, target.addr) {
            (Some(domain), _) => domain.clone(),
            (None, Some(addr)) => addr.ip().to_string(),
            (None, None) => {
                return Err(OutboundError::Invalid(
                    "http CONNECT requires a host or address".into(),
                ))
            }
        };
        let authority = if host.parse::<std::net::Ipv6Addr>().is_ok() {
            format!("[{host}]:{}", target.port)
        } else {
            format!("{host}:{}", target.port)
        };
        let mut request = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n");
        if let Some(user) = &self.username {
            use base64::Engine;
            let pass = self.password.clone().unwrap_or_default();
            let token = base64::engine::general_purpose::STANDARD.encode(format!("{user}:{pass}"));
            request.push_str(&format!("Proxy-Authorization: Basic {token}\r\n"));
        }
        request.push_str("Proxy-Connection: keep-alive\r\n\r\n");
        stream.write_all(request.as_bytes()).await?;

        let mut buf = Vec::new();
        let mut chunk = [0u8; 256];
        loop {
            let n = stream.read(&mut chunk).await?;
            if n == 0 {
                return Err(OutboundError::Invalid("proxy closed during CONNECT".into()));
            }
            buf.extend_from_slice(&chunk[..n]);
            if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                break;
            }
            if buf.len() > 16 * 1024 {
                return Err(OutboundError::Invalid("CONNECT response too large".into()));
            }
        }
        let line = String::from_utf8_lossy(&buf);
        let status = line
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse::<u16>().ok())
            .ok_or_else(|| OutboundError::Invalid("invalid CONNECT response".into()))?;
        if !(200..300).contains(&status) {
            return Err(OutboundError::Invalid(format!(
                "proxy CONNECT failed with {status}"
            )));
        }
        Ok(Box::new(stream))
    }

    async fn connect_udp(&self, _target: &OutboundTarget) -> Result<UdpSocket, OutboundError> {
        Err(OutboundError::NotSupported(format!(
            "http outbound `{}` does not support UDP",
            self.tag
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn socks_udp_header_roundtrips_all_address_families() {
        let cases = [
            SocksAddr::new_ip(Ipv4Addr::new(127, 0, 0, 1).into(), 53),
            SocksAddr::new_ip(Ipv6Addr::LOCALHOST.into(), 443),
            SocksAddr::new_domain("example.com", 8443),
        ];
        for target in cases {
            let datagram = encode_udp_datagram(&target, b"payload").unwrap();
            // RSV/RSV/FRAG then ATYP, then address, then port.
            assert_eq!(&datagram[..3], &[0, 0, 0]);
            let (offset, decoded) = decode_udp_datagram(&datagram).unwrap();
            assert_eq!(decoded, target);
            assert_eq!(&datagram[offset..], b"payload");
        }
    }

    #[test]
    fn socks_udp_header_rejects_fragments_and_truncation() {
        // FRAG != 0: a split datagram cannot be reassembled here, so it must be rejected.
        let mut fragmented =
            encode_udp_datagram(&SocksAddr::new_ip(Ipv4Addr::LOCALHOST.into(), 53), b"x").unwrap();
        fragmented[2] = 1;
        assert!(decode_udp_datagram(&fragmented).is_err());

        // Truncated IPv4 body (header claims ATYP=1 but stops before the port).
        assert!(decode_udp_datagram(&[0, 0, 0, 1, 127, 0, 0, 1]).is_err());
        // Truncated IPv6 body.
        assert!(decode_udp_datagram(&[0, 0, 0, 4, 0, 0]).is_err());
        // Domain length that runs past the buffer.
        assert!(decode_udp_datagram(&[0, 0, 0, 3, 5, b'a', b'b']).is_err());
        // Unknown ATYP.
        assert!(decode_udp_datagram(&[0, 0, 0, 9, 1, 2, 3, 4, 0, 1]).is_err());
        // Non-zero reserved bytes.
        assert!(decode_udp_datagram(&[1, 0, 0, 1, 127, 0, 0, 1, 0, 53]).is_err());
    }

    #[test]
    fn socks_udp_domain_over_255_bytes_is_rejected() {
        let long = "a".repeat(256);
        let err = encode_udp_datagram(&SocksAddr::new_domain(long, 80), b"x");
        assert!(err.is_err());
    }
}
