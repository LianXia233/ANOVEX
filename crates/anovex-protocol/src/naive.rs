//! Naive proxy: HTTP/2 CONNECT over TLS, with Basic authentication and no padding.
//! Client and server both multiplex independent CONNECT streams over one connection.

use std::io;
use std::sync::Arc;
use std::time::Duration;

use anovex_common::addr::SocksAddr;
use anovex_common::dial::{Dialer, DirectDialer, DomainResolver};
use anovex_dns::tls_client::TlsClientOptions;
use anovex_route::outbound::{
    Outbound, OutboundError, OutboundKind, OutboundStream, OutboundTarget,
};
use async_trait::async_trait;
use bytes::Bytes;
use h2::client;
use http::{header, Method, Request, StatusCode, Uri};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

async fn send_chunk(
    send: &mut h2::SendStream<Bytes>,
    data: Bytes,
    end: bool,
) -> Result<(), h2::Error> {
    if !end && !data.is_empty() {
        let want = data.len();
        send.reserve_capacity(want);
        while send.capacity() < want {
            match std::future::poll_fn(|cx| send.poll_capacity(cx)).await {
                Some(Ok(_)) => continue,
                Some(Err(e)) => return Err(e),
                None => break,
            }
        }
    }
    send.send_data(data, end)
}

pub struct NaiveOutbound {
    tag: String,
    server: SocksAddr,
    username: String,
    password: String,
    server_name: Option<String>,
    insecure: bool,
    alpn: Vec<String>,
    dialer: Arc<dyn Dialer>,
    timeout: Duration,
}

impl NaiveOutbound {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        tag: impl Into<String>,
        server: SocksAddr,
        username: String,
        password: String,
        server_name: Option<String>,
        insecure: bool,
        alpn: Vec<String>,
        timeout: Duration,
    ) -> Self {
        Self {
            tag: tag.into(),
            server,
            username,
            password,
            server_name,
            insecure,
            alpn,
            dialer: DirectDialer::new("naive-out", timeout),
            timeout,
        }
    }

    /// Scopes this outbound's own server-domain resolution to the proxy-server nameserver.
    pub fn with_resolver(mut self, resolver: Option<Arc<dyn DomainResolver>>) -> Self {
        match resolver {
            Some(resolver) => {
                self.dialer = DirectDialer::new_with_resolver("naive-out", self.timeout, resolver);
            }
            // No profile nameserver: fail closed instead of leaking the node domain to the
            // system resolver (cross-profile leakage / possible proxy loop).
            None => {
                self.dialer = DirectDialer::new_strict("naive-out", self.timeout);
            }
        }
        self
    }
}

fn authority(target: &OutboundTarget) -> String {
    match (&target.domain, target.addr) {
        (Some(domain), _) => format!("{domain}:{}", target.port),
        (None, Some(addr)) if addr.is_ipv6() => format!("[{}]:{}", addr.ip(), target.port),
        (None, Some(addr)) => format!("{}:{}", addr.ip(), target.port),
        (None, None) => format!("0.0.0.0:{}", target.port),
    }
}

fn basic_auth(username: &str, password: &str) -> String {
    use base64::Engine;
    format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(format!("{username}:{password}"))
    )
}

#[async_trait]
impl Outbound for NaiveOutbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn kind(&self) -> OutboundKind {
        OutboundKind::Proxy
    }

    async fn connect(
        &self,
        target: &OutboundTarget,
    ) -> Result<Box<dyn OutboundStream>, OutboundError> {
        let stream = tokio::time::timeout(self.timeout, self.dialer.dial_tcp(&self.server))
            .await
            .map_err(|_| {
                OutboundError::Io(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "naive dial timeout",
                ))
            })?
            .map_err(OutboundError::Io)?;
        let name = self
            .server_name
            .clone()
            .unwrap_or_else(|| self.server.host_string());
        let config = anovex_dns::tls_client::client_config(&TlsClientOptions {
            alpn: if self.alpn.is_empty() {
                vec!["h2".to_string()]
            } else {
                self.alpn.clone()
            },
            insecure: self.insecure,
            ..Default::default()
        })
        .map_err(|e| OutboundError::Invalid(format!("naive TLS setup: {e}")))?;
        let connector = tokio_rustls::TlsConnector::from(config);
        let server_name = anovex_dns::tls_client::server_name(&name)
            .map_err(|e| OutboundError::Invalid(format!("naive SNI: {e}")))?;
        let tls = connector
            .connect(server_name, stream)
            .await
            .map_err(|e| OutboundError::Io(io::Error::other(format!("naive TLS: {e}"))))?;

        let (mut sender, connection) = client::handshake(tls)
            .await
            .map_err(|e| OutboundError::Io(io::Error::other(format!("naive h2: {e}"))))?;
        tokio::spawn(async move {
            let _ = connection.await;
        });

        let auth = authority(target);
        let uri: Uri = format!("https://{auth}/")
            .parse()
            .map_err(|e| OutboundError::Invalid(format!("naive uri: {e}")))?;
        let request = Request::builder()
            .method(Method::CONNECT)
            .uri(uri)
            .header(
                header::AUTHORIZATION,
                basic_auth(&self.username, &self.password),
            )
            .body(())
            .map_err(|e| OutboundError::Invalid(format!("naive request: {e}")))?;
        let (response, send) = sender
            .send_request(request, false)
            .map_err(|e| OutboundError::Io(io::Error::other(format!("naive send: {e}"))))?;
        let response = response
            .await
            .map_err(|e| OutboundError::Io(io::Error::other(format!("naive response: {e}"))))?;
        if response.status() != StatusCode::OK {
            return Err(OutboundError::Invalid(format!(
                "naive server rejected CONNECT: {}",
                response.status()
            )));
        }
        let recv = response.into_body();

        let (local, bridge) = tokio::io::duplex(64 * 1024);
        let (mut local_read, mut local_write) = tokio::io::split(local);
        let (mut bridge_read, mut bridge_write) = tokio::io::split(bridge);

        let mut send = send;
        tokio::spawn(async move {
            let mut buf = vec![0u8; 16 * 1024];
            loop {
                match bridge_read.read(&mut buf).await {
                    Ok(0) => {
                        let _ = send_chunk(&mut send, Bytes::new(), true).await;
                        break;
                    }
                    Ok(n) => {
                        if send_chunk(&mut send, Bytes::copy_from_slice(&buf[..n]), false)
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
        });
        let mut recv = recv;
        tokio::spawn(async move {
            while let Some(chunk) = recv.data().await {
                let Ok(chunk) = chunk else { break };
                let len = chunk.len();
                let _ = recv.flow_control().release_capacity(len);
                if bridge_write.write_all(&chunk).await.is_err() {
                    break;
                }
            }
            let _ = bridge_write.shutdown().await;
        });

        // Keep the local halves alive for the caller; `local_read`/`local_write` are the stream.
        let _ = (&mut local_read, &mut local_write);
        Ok(Box::new(tokio::io::join(local_read, local_write)))
    }
}

/// Server-side CONNECT handling: verifies Basic auth, returns the request body and send stream.
pub async fn accept_connect(
    request: Request<h2::RecvStream>,
    mut respond: h2::server::SendResponse<Bytes>,
    users: &[(String, String)],
) -> Result<(SocksAddr, h2::RecvStream, h2::SendStream<Bytes>), String> {
    if request.method() != Method::CONNECT {
        return Err("naive: only CONNECT is supported".into());
    }
    let authorized = request
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Basic "))
        .and_then(|v| {
            use base64::Engine;
            base64::engine::general_purpose::STANDARD
                .decode(v)
                .ok()
                .and_then(|bytes| String::from_utf8(bytes).ok())
        })
        .is_some_and(|creds| users.iter().any(|(u, p)| creds == format!("{u}:{p}")));
    if !authorized {
        return Err("naive: authentication failed".into());
    }
    let auth = request
        .uri()
        .authority()
        .map(|a| a.to_string())
        .ok_or_else(|| "naive: missing authority".to_string())?;
    let target: SocksAddr = auth
        .parse()
        .map_err(|e| format!("naive: bad authority `{auth}`: {e}"))?;
    let response = http::Response::builder()
        .status(StatusCode::OK)
        .body(())
        .map_err(|e| e.to_string())?;
    let send = respond
        .send_response(response, false)
        .map_err(|e| format!("naive: response: {e}"))?;
    Ok((target, request.into_body(), send))
}

/// Pumps a CONNECT stream to a remote socket.
pub async fn relay<R>(
    mut recv: h2::RecvStream,
    mut send: h2::SendStream<Bytes>,
    remote: R,
) -> io::Result<()>
where
    R: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let (mut remote_read, mut remote_write) = tokio::io::split(remote);

    let upload = tokio::spawn(async move {
        let mut buf = vec![0u8; 16 * 1024];
        loop {
            match remote_read.read(&mut buf).await {
                Ok(0) => break,
                Ok(n) => {
                    if send_chunk(&mut send, Bytes::copy_from_slice(&buf[..n]), false)
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
        let _ = send_chunk(&mut send, Bytes::new(), true).await;
    });

    let download = tokio::spawn(async move {
        while let Some(chunk) = recv.data().await {
            let Ok(chunk) = chunk else { break };
            let len = chunk.len();
            let _ = recv.flow_control().release_capacity(len);
            if remote_write.write_all(&chunk).await.is_err() {
                break;
            }
        }
        let _ = remote_write.shutdown().await;
    });

    let _ = upload.await;
    let _ = download.await;
    Ok(())
}
