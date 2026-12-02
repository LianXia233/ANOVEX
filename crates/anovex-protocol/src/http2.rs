//! HTTP/2 CONNECT transport (`transport/http2`, sing-box compatible).
//!
//! Unlike the gRPC transport, no application framing is applied: the HTTP/2 stream body is the
//! raw proxy byte stream. The client issues `CONNECT /<path> HTTP/2` over an already established
//! HTTP/2 connection (typically TLS with ALPN `h2`); the server validates the CONNECT request
//! and upgrades the stream into a bidirectional byte pipe.
//!
//! The HTTP/2 connection itself is owned by the caller (TLS handshake, ALPN, keepalive); this
//! module only handles a single CONNECT request/response and byte bridging.

use bytes::Bytes;
use h2::client;
use http::{Method, Request, StatusCode, Uri};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use anovex_route::outbound::OutboundStream;

/// HTTP/2 transport configuration. `path` is the CONNECT target path (`/` by default).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Http2Config {
    pub path: String,
    pub host: Option<String>,
}

impl Http2Config {
    pub fn normalized_path(&self) -> &str {
        if self.path.is_empty() {
            "/"
        } else {
            &self.path
        }
    }
}

async fn send_data(
    send: &mut h2::SendStream<Bytes>,
    data: Bytes,
    end: bool,
) -> Result<(), h2::Error> {
    let want = data.len();
    if !end && want > 0 {
        send.reserve_capacity(want);
        while send.capacity() < want {
            match std::future::poll_fn(|cx| send.poll_capacity(cx)).await {
                Some(Ok(_)) => {}
                Some(Err(e)) => return Err(e),
                None => break,
            }
        }
    }
    send.send_data(data, end)
}

/// Opens a client HTTP/2 CONNECT stream over an established H2-capable transport and returns a
/// raw byte stream for the proxy handshake + payload.
pub async fn client_request<S>(
    io: S,
    config: &Http2Config,
) -> Result<Box<dyn OutboundStream>, String>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let (mut sender, connection) = client::handshake(io)
        .await
        .map_err(|e| format!("http2 handshake: {e}"))?;
    tokio::spawn(async move {
        let _ = connection.await;
    });

    // Classic HTTP/2 CONNECT uses authority-form (`:authority`, no `:scheme`/`:path`). An h2
    // client given a path-form URI injects `:scheme`, which the server rejects as malformed.
    let authority = config
        .host
        .clone()
        .unwrap_or_else(|| "localhost:443".to_string());
    let uri = Uri::builder()
        .authority(authority.as_str())
        .build()
        .map_err(|e| format!("http2 bad authority `{authority}`: {e}"))?;
    let request = Request::builder()
        .method(Method::CONNECT)
        .uri(uri)
        .body(())
        .map_err(|e| format!("http2 request: {e}"))?;
    let (response, send) = sender
        .send_request(request, false)
        .map_err(|e| format!("http2 send request: {e}"))?;
    let response = response.await.map_err(|e| format!("http2 response: {e}"))?;
    if response.status() != StatusCode::OK {
        return Err(format!(
            "http2 server rejected CONNECT: {}",
            response.status()
        ));
    }
    Ok(Box::new(bridge_stream(send, response.into_body())))
}

/// Accepts one server-side HTTP/2 CONNECT request and returns a raw byte stream.
pub fn server_request(
    request: Request<h2::RecvStream>,
    mut respond: h2::server::SendResponse<Bytes>,
) -> Result<Box<dyn OutboundStream>, String> {
    if request.method() != Method::CONNECT {
        return Err(format!("http2 expects CONNECT, got {}", request.method()));
    }
    let response = http::Response::builder()
        .status(StatusCode::OK)
        .body(())
        .map_err(|e| format!("http2 response: {e}"))?;
    let send = respond
        .send_response(response, false)
        .map_err(|e| format!("http2 send response: {e}"))?;
    Ok(Box::new(bridge_stream(send, request.into_body())))
}

/// Bridges an HTTP/2 bidirectional stream into a raw byte stream via an in-memory duplex.
fn bridge_stream(
    mut send: h2::SendStream<Bytes>,
    mut recv: h2::RecvStream,
) -> impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static {
    let (local, remote) = tokio::io::duplex(64 * 1024);
    let (local_read, local_write) = tokio::io::split(local);
    let (mut remote_read, mut remote_write) = tokio::io::split(remote);

    tokio::spawn(async move {
        let mut buf = vec![0u8; 16 * 1024];
        loop {
            match remote_read.read(&mut buf).await {
                Ok(0) | Err(_) => {
                    let _ = send_data(&mut send, Bytes::new(), true).await;
                    break;
                }
                Ok(n) => {
                    if send_data(&mut send, Bytes::copy_from_slice(&buf[..n]), false)
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
            }
        }
    });

    tokio::spawn(async move {
        while let Some(chunk) = recv.data().await {
            let Ok(chunk) = chunk else { break };
            let len = chunk.len();
            if remote_write.write_all(&chunk).await.is_err() {
                break;
            }
            let _ = recv.flow_control().release_capacity(len);
        }
        let _ = remote_write.shutdown().await;
    });

    tokio::io::join(local_read, local_write)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_normalized_path() {
        assert_eq!(Http2Config::default().normalized_path(), "/");
        assert_eq!(
            Http2Config {
                path: "/ws".into(),
                host: None
            }
            .normalized_path(),
            "/ws"
        );
    }
}
