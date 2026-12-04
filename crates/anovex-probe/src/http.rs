//! Minimal HTTP/1.1 client used for probing.
//!
//! It is deliberately not a pooled client: connection setup and TTFB must be measurable,
//! and a connection pool would hide the very latencies we are testing.

use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

#[derive(Debug, Clone)]
pub struct HttpOutcome {
    pub status: u16,
    pub ttfb: Duration,
    pub total: Duration,
    pub body_bytes: usize,
    /// Time spent reading the response body only (after headers), used for throughput.
    pub body_read: Duration,
    /// Time spent writing the POST payload (zero for GET), used for upload throughput.
    pub upload_write: Duration,
}

pub async fn get<S>(
    stream: &mut S,
    host: &str,
    port: u16,
    path: &str,
    max_body: usize,
) -> Result<HttpOutcome, crate::ProbeError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let started = Instant::now();
    let host_header = if (port == 80 && path.starts_with("http://")) || port == 443 {
        host.to_string()
    } else {
        format!("{host}:{port}")
    };
    let request = format!(
        "GET {path} HTTP/1.1\r\nHost: {host_header}\r\nUser-Agent: anovex-probe/0.1\r\nAccept: */*\r\nConnection: close\r\n\r\n"
    );
    stream
        .write_all(request.as_bytes())
        .await
        .map_err(|e| crate::ProbeError::Http(format!("write request: {e}")))?;
    stream.flush().await.ok();

    let mut head = Vec::with_capacity(1024);
    let mut buf = [0u8; 512];
    let ttfb = loop {
        let n = stream
            .read(&mut buf)
            .await
            .map_err(|e| crate::ProbeError::Http(format!("read response: {e}")))?;
        if n == 0 {
            return Err(crate::ProbeError::Http(
                "connection closed before headers".into(),
            ));
        }
        head.extend_from_slice(&buf[..n]);
        if let Some(pos) = find_headers_end(&head) {
            head.truncate(pos);
            break started.elapsed();
        }
        if head.len() > 64 * 1024 {
            return Err(crate::ProbeError::Http("response headers too large".into()));
        }
    };

    let status = parse_status(&head)?;
    let body_started = Instant::now();
    let mut body_bytes = 0usize;
    let mut eof = header_body_is_empty(&head, status);
    while !eof && body_bytes < max_body.max(1) {
        let n = match stream.read(&mut buf).await {
            Ok(n) => n,
            // rustls reports a missing TLS close_notify as an I/O error; servers such as
            // generate_204 close the socket right after the response, which used to fail the
            // whole HTTPS probe even though the exchange had completed.
            Err(e) if is_benign_eof(&e) => {
                eof = true;
                break;
            }
            Err(e) => return Err(crate::ProbeError::Http(format!("read body: {e}"))),
        };
        if n == 0 {
            eof = true;
            break;
        }
        body_bytes += n;
    }
    if !eof && body_bytes >= max_body {
        // Enough bytes measured; the caller closes the connection.
    }
    Ok(HttpOutcome {
        status,
        ttfb,
        total: started.elapsed(),
        body_bytes,
        body_read: body_started.elapsed(),
        upload_write: Duration::ZERO,
    })
}

/// POSTs `payload` and reads up to `max_body` response bytes. Returns the same outcome shape as
/// [`get`]; `upload_bytes` on the outcome is the payload size and `body_read` covers the response
/// body transfer. Upload throughput is computed by the caller from the request write time.
pub async fn post<S>(
    stream: &mut S,
    host: &str,
    port: u16,
    path: &str,
    payload: &[u8],
    max_body: usize,
) -> Result<HttpOutcome, crate::ProbeError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let started = Instant::now();
    let host_header = if port == 80 || port == 443 {
        host.to_string()
    } else {
        format!("{host}:{port}")
    };
    let request = format!(
        "POST {path} HTTP/1.1\r\nHost: {host_header}\r\nUser-Agent: anovex-probe/0.1\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nAccept: */*\r\nConnection: close\r\n\r\n",
        payload.len()
    );
    stream
        .write_all(request.as_bytes())
        .await
        .map_err(|e| crate::ProbeError::Http(format!("write request: {e}")))?;
    let upload_started = Instant::now();
    stream
        .write_all(payload)
        .await
        .map_err(|e| crate::ProbeError::Http(format!("write payload: {e}")))?;
    stream.flush().await.ok();
    let upload_elapsed = upload_started.elapsed();

    let mut head = Vec::with_capacity(1024);
    let mut buf = [0u8; 512];
    let ttfb = loop {
        let n = stream
            .read(&mut buf)
            .await
            .map_err(|e| crate::ProbeError::Http(format!("read response: {e}")))?;
        if n == 0 {
            return Err(crate::ProbeError::Http(
                "connection closed before headers".into(),
            ));
        }
        head.extend_from_slice(&buf[..n]);
        if let Some(pos) = find_headers_end(&head) {
            let elapsed = started.elapsed();
            head.truncate(pos);
            break elapsed;
        }
        if head.len() > 64 * 1024 {
            return Err(crate::ProbeError::Http("response headers too large".into()));
        }
    };
    let status = parse_status(&head)?;
    let body_started = Instant::now();
    let mut body_bytes = 0usize;
    let mut eof = header_body_is_empty(&head, status);
    while !eof && body_bytes < max_body.max(1) {
        let n = match stream.read(&mut buf).await {
            Ok(n) => n,
            Err(e) if is_benign_eof(&e) => {
                eof = true;
                break;
            }
            Err(e) => return Err(crate::ProbeError::Http(format!("read body: {e}"))),
        };
        if n == 0 {
            eof = true;
            break;
        }
        body_bytes += n;
    }
    let _ = eof;
    Ok(HttpOutcome {
        status,
        ttfb,
        total: started.elapsed(),
        body_bytes,
        body_read: body_started.elapsed(),
        upload_write: upload_elapsed,
    })
}

fn find_headers_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n").map(|p| p + 4)
}

fn parse_status(head: &[u8]) -> Result<u16, crate::ProbeError> {
    let line_end = head.iter().position(|b| *b == b'\n').unwrap_or(head.len());
    let line = String::from_utf8_lossy(&head[..line_end]);
    let mut parts = line.split_whitespace();
    let version = parts.next().unwrap_or_default();
    if !version.starts_with("HTTP/") {
        return Err(crate::ProbeError::Http(format!(
            "invalid status line `{line}`"
        )));
    }
    parts
        .next()
        .and_then(|code| code.parse::<u16>().ok())
        .ok_or_else(|| crate::ProbeError::Http(format!("invalid status line `{line}`")))
}

/// A response that carries no body: 1xx/204/304, or an explicit `Content-Length: 0`.
fn header_body_is_empty(head: &[u8], status: u16) -> bool {
    if status == 204 || status == 304 || (100..200).contains(&status) {
        return true;
    }
    let text = String::from_utf8_lossy(head);
    for line in text.split("\r\n").skip(1) {
        if let Some((name, value)) = line.split_once(':') {
            if name.eq_ignore_ascii_case("content-length") && value.trim() == "0" {
                return true;
            }
        }
    }
    false
}

/// EOF-ish I/O errors that mean "the peer finished", not "the connection failed".
fn is_benign_eof(error: &std::io::Error) -> bool {
    error.kind() == std::io::ErrorKind::UnexpectedEof || error.to_string().contains("close_notify")
}
