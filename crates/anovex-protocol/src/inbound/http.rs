//! HTTP proxy inbound: CONNECT tunnels and absolute-form forwarding (HTTP/1.1).

use std::sync::Arc;

use anovex_common::addr::SocksAddr;
use async_trait::async_trait;
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream};
use tokio_util::sync::CancellationToken;

use super::{open_tcp, peer_of, read_headers, secure_eq, Inbound, InboundContext, InboundError};

pub struct HttpInbound {
    tag: String,
    listen: String,
    port: u16,
    users: Vec<(String, String)>,
}

impl HttpInbound {
    pub fn new(
        tag: impl Into<String>,
        listen: impl Into<String>,
        port: u16,
        users: Vec<(String, String)>,
    ) -> Self {
        Self {
            tag: tag.into(),
            listen: listen.into(),
            port,
            users,
        }
    }
}

#[async_trait]
impl Inbound for HttpInbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn kind(&self) -> &'static str {
        "http"
    }

    async fn start(
        self: Arc<Self>,
        ctx: Arc<InboundContext>,
        shutdown: CancellationToken,
    ) -> Result<(), InboundError> {
        let addr = super::socks::listen_addr(&self.listen, self.port)?;
        let listener = TcpListener::bind(addr)
            .await
            .map_err(|source| InboundError::Bind {
                addr: addr.to_string(),
                source,
            })?;
        tracing::info!(tag = %self.tag, %addr, "http inbound listening");
        let me = Arc::clone(&self);
        let mut scoped = (*ctx).clone();
        scoped.auth_users = self.users.clone();
        let ctx = Arc::new(scoped);
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = shutdown.cancelled() => break,
                    accepted = listener.accept() => {
                        match accepted {
                            Ok((stream, peer)) => {
                                let ctx = Arc::clone(&ctx);
                                let me_task = Arc::clone(&me);
                                tokio::spawn(async move {
                                    ctx.counters.connection_opened();
                                    if let Err(e) = handle(stream, &ctx).await {
                                        tracing::debug!(tag = %me_task.tag, %peer, error = %e, "http connection ended");
                                    }
                                    ctx.counters.connection_closed();
                                });
                            }
                            Err(e) => tracing::warn!(tag = %me.tag, error = %e, "accept failed"),
                        }
                    }
                }
            }
            tracing::info!(tag = %me.tag, "http inbound stopped");
        });
        Ok(())
    }
}

pub(crate) async fn handle(
    mut stream: TcpStream,
    ctx: &InboundContext,
) -> Result<(), InboundError> {
    let peer = peer_of(&stream);
    let (head, early_body) = tokio::time::timeout(
        std::time::Duration::from_secs(15),
        read_headers(&mut stream, 64 * 1024),
    )
    .await
    .map_err(|_| InboundError::Protocol("http header timeout".into()))??;
    let text = String::from_utf8_lossy(&head).to_string();
    let mut lines = text.split("\r\n");
    let request_line = lines
        .next()
        .ok_or_else(|| InboundError::Protocol("missing request line".into()))?;
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or_default().to_string();
    let target = parts.next().unwrap_or_default().to_string();
    let version = parts.next().unwrap_or("HTTP/1.1").to_string();

    let headers: Vec<(String, String)> = lines
        .filter(|l| !l.is_empty())
        .filter_map(|l| {
            let (name, value) = l.split_once(':')?;
            Some((name.trim().to_string(), value.trim().to_string()))
        })
        .collect();

    if !ctx.credentials().is_empty() && !check_proxy_auth(&headers, ctx) {
        let response = "HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"anovex\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        stream.write_all(response.as_bytes()).await?;
        return Ok(());
    }

    if method.eq_ignore_ascii_case("CONNECT") {
        let (host, port) = parse_host_port(&target, 443)?;
        let dest = host_to_socks(&host, port);
        let mut remote = match open_tcp(ctx, &dest, peer, "tcp").await {
            Ok(remote) => remote,
            Err(e) => {
                let response =
                    "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                let _ = stream.write_all(response.as_bytes()).await;
                return Err(e);
            }
        };
        stream
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await?;
        // A client may pipeline its TLS ClientHello right after CONNECT; those bytes arrived
        // together with the header and must be replayed to the target.
        if !early_body.is_empty() {
            remote.write_all(&early_body).await?;
        }
        tokio::io::copy_bidirectional(&mut stream, &mut remote).await?;
        return Ok(());
    }

    // Absolute-form request: GET http://host[:port]/path HTTP/1.1
    let (host, port, path) = parse_absolute_uri(&target)?;
    let dest = host_to_socks(&host, port);
    let mut remote = match open_tcp(ctx, &dest, peer, "tcp").await {
        Ok(remote) => remote,
        Err(e) => {
            let response =
                "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            let _ = stream.write_all(response.as_bytes()).await;
            return Err(e);
        }
    };

    let mut forwarded = format!("{method} {path} {version}\r\n");
    let mut has_host = false;
    for (name, value) in &headers {
        if name.eq_ignore_ascii_case("proxy-connection")
            || name.eq_ignore_ascii_case("proxy-authorization")
        {
            continue;
        }
        if name.eq_ignore_ascii_case("host") {
            has_host = true;
        }
        forwarded.push_str(&format!("{name}: {value}\r\n"));
    }
    if !has_host {
        let host_value = if port == 80 {
            host.clone()
        } else {
            format!("{host}:{port}")
        };
        forwarded.push_str(&format!("Host: {host_value}\r\n"));
    }
    forwarded.push_str("\r\n");
    remote.write_all(forwarded.as_bytes()).await?;
    if !early_body.is_empty() {
        remote.write_all(&early_body).await?;
    }
    tokio::io::copy_bidirectional(&mut stream, &mut remote).await?;
    Ok(())
}

fn check_proxy_auth(headers: &[(String, String)], ctx: &InboundContext) -> bool {
    let value = headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("proxy-authorization"))
        .map(|(_, value)| value.clone());
    let Some(value) = value else { return false };
    let decoded = match value
        .strip_prefix("Basic ")
        .or_else(|| value.strip_prefix("basic "))
    {
        Some(b64) => match base64_decode(b64.trim()) {
            Some(bytes) => String::from_utf8_lossy(&bytes).to_string(),
            None => return false,
        },
        None => return false,
    };
    let (user, pass) = match decoded.split_once(':') {
        Some(pair) => pair,
        None => return false,
    };
    ctx.credentials()
        .iter()
        .any(|(u, p)| secure_eq(u, user) && secure_eq(p, pass))
}

fn base64_decode(input: &str) -> Option<Vec<u8>> {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.decode(input).ok()
}

fn parse_host_port(input: &str, default_port: u16) -> Result<(String, u16), InboundError> {
    if let Some(rest) = input.strip_prefix('[') {
        // [IPv6]:port
        let (host, tail) = rest
            .split_once(']')
            .ok_or_else(|| InboundError::Protocol(format!("invalid IPv6 authority `{input}`")))?;
        let port = tail
            .strip_prefix(':')
            .and_then(|p| p.parse().ok())
            .unwrap_or(default_port);
        return Ok((host.to_string(), port));
    }
    match input.rsplit_once(':') {
        Some((host, port)) if !host.is_empty() && port.chars().all(|c| c.is_ascii_digit()) => Ok((
            host.to_string(),
            port.parse()
                .map_err(|_| InboundError::Protocol("bad port".into()))?,
        )),
        _ => Ok((input.to_string(), default_port)),
    }
}

fn parse_absolute_uri(uri: &str) -> Result<(String, u16, String), InboundError> {
    let rest = uri
        .strip_prefix("http://")
        .or_else(|| uri.strip_prefix("https://"))
        .ok_or_else(|| InboundError::Protocol(format!("expected absolute URI, got `{uri}`")))?;
    let default_port = if uri.starts_with("https://") { 443 } else { 80 };
    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    let (host, port) = parse_host_port(authority, default_port)?;
    Ok((host, port, path.to_string()))
}

fn host_to_socks(host: &str, port: u16) -> SocksAddr {
    match host.parse::<std::net::IpAddr>() {
        Ok(ip) => SocksAddr::new_ip(ip, port),
        Err(_) => SocksAddr::new_domain(host, port),
    }
}
