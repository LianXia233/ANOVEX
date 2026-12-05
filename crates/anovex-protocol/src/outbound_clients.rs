//! SOCKS5 and HTTP CONNECT outbound clients, so anovex can chain to another instance or any
//! standard proxy without delegating to an external core.

use std::sync::Arc;
use std::time::Duration;

use anovex_common::addr::SocksAddr;
use anovex_common::dial::{Dialer, DomainResolver};
use anovex_dns::engine::DnsEngine;
use anovex_route::outbound::{Outbound, OutboundError, OutboundKind, OutboundTarget};
use async_trait::async_trait;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket;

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
        let mut stream = self
            .dialer
            .dial_tcp(&self.server)
            .await
            .map_err(OutboundError::Io)?;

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

        let mut head = [0u8; 4];
        stream.read_exact(&mut head).await?;
        if head[1] != 0 {
            return Err(OutboundError::Invalid(format!(
                "socks connect failed with code {}",
                head[1]
            )));
        }
        match head[3] {
            1 => {
                let mut rest = [0u8; 6];
                stream.read_exact(&mut rest).await?;
            }
            3 => {
                let mut len = [0u8; 1];
                stream.read_exact(&mut len).await?;
                let mut rest = vec![0u8; len[0] as usize + 2];
                stream.read_exact(&mut rest).await?;
            }
            4 => {
                let mut rest = [0u8; 18];
                stream.read_exact(&mut rest).await?;
            }
            other => return Err(OutboundError::Invalid(format!("socks reply atyp {other}"))),
        }
        Ok(Box::new(stream))
    }

    async fn connect_udp(&self, _target: &OutboundTarget) -> Result<UdpSocket, OutboundError> {
        Err(OutboundError::NotSupported(format!(
            "socks outbound `{}` UDP associate is not implemented yet",
            self.tag
        )))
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
