//! Native RFC 6455 WebSocket transport used by proxy protocols (VLESS, ...).
//!
//! The WebSocket stream wraps an underlying byte stream (`AsyncRead + AsyncWrite`) so that a
//! proxy header and its payload are carried inside WebSocket binary frames. This mirrors how
//! xray/v2ray carry proxy traffic over WS: every `poll_write` becomes one masked binary frame
//! (client side), and every inbound binary frame is unmasked and exposed as a byte stream.
//!
//! Framing, masking and the HTTP upgrade handshake are implemented here so the data plane
//! stays fully native — no external WebSocket crate is used.

use std::collections::{BTreeMap, VecDeque};
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use base64::Engine;
use rand::RngCore;
use sha1::{Digest, Sha1};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

const GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
const MAX_FRAME: usize = 64 * 1024;
const MAX_HEAD: usize = 64 * 1024;

/// V2Ray HTTP Upgrade transport configuration. Unlike WebSocket, the upgraded connection is a
/// raw byte stream with no framing after the 101 response.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HttpUpgradeConfig {
    pub path: String,
    pub host: Option<String>,
    pub headers: BTreeMap<String, String>,
}

/// V2Ray HTTP transport configuration (HTTP/1.1 streaming mode). The request body is a raw
/// bidirectional byte stream; `method` defaults to PUT.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HttpConfig {
    pub path: String,
    pub host: Option<String>,
    pub headers: BTreeMap<String, String>,
    pub method: Option<String>,
}

/// WebSocket transport configuration shared by proxy protocols.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WsConfig {
    pub path: String,
    pub host: Option<String>,
    pub headers: BTreeMap<String, String>,
}

/// Returns the value of an HTTP header line, matching the name case-insensitively while
/// preserving the original (case-sensitive) value — critical for base64 key/accept tokens.
fn header_value<'a>(line: &'a str, name: &str) -> Option<&'a str> {
    let (key, value) = line.split_once(':')?;
    if key.trim().eq_ignore_ascii_case(name) {
        Some(value.trim())
    } else {
        None
    }
}

fn accept_token(key: &str) -> String {
    let mut sha = Sha1::new();
    sha.update(key.as_bytes());
    sha.update(GUID.as_bytes());
    base64::engine::general_purpose::STANDARD.encode(sha.finalize())
}

fn random_key() -> String {
    let mut bytes = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut bytes);
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

fn random_mask() -> [u8; 4] {
    let mut key = [0u8; 4];
    rand::thread_rng().fill_bytes(&mut key);
    key
}

async fn read_http_head<S: AsyncRead + Unpin>(io: &mut S) -> io::Result<Vec<u8>> {
    let mut buf = Vec::with_capacity(512);
    let mut one = [0u8; 1];
    loop {
        let n = io.read(&mut one).await?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "connection closed during WS handshake",
            ));
        }
        buf.push(one[0]);
        if buf.len() >= 4 && &buf[buf.len() - 4..] == b"\r\n\r\n" {
            return Ok(buf);
        }
        if buf.len() > MAX_HEAD {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "WS handshake header too large",
            ));
        }
    }
}

fn host_from_server(server: &str) -> String {
    if let Some(rest) = server.strip_prefix('[') {
        if let Some(idx) = rest.find(']') {
            return server[..idx + 2].to_string();
        }
    }
    match server.rsplit_once(':') {
        Some((host, port)) if port.parse::<u16>().is_ok() => host.to_string(),
        _ => server.to_string(),
    }
}

/// Client-side WebSocket upgrade. Returns a stream whose reads/writes are WS framed.
pub async fn client_handshake<S>(
    mut io: S,
    path: &str,
    server: &str,
    headers: &BTreeMap<String, String>,
) -> io::Result<WsStream<S>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let key = random_key();
    let path = if path.is_empty() { "/" } else { path };
    let mut req = format!(
        "GET {path} HTTP/1.1\r\n\
         Host: {}\r\n\
         Upgrade: websocket\r\n\
         Connection: Upgrade\r\n\
         Sec-WebSocket-Key: {key}\r\n\
         Sec-WebSocket-Version: 13\r\n",
        host_from_server(server)
    );
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    io.write_all(req.as_bytes()).await?;
    io.flush().await?;

    let head = read_http_head(&mut io).await?;
    let text = String::from_utf8_lossy(&head);
    let status = text.lines().next().unwrap_or("");
    if !status.contains(" 101") {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("WS upgrade rejected: {status}"),
        ));
    }
    let expected = accept_token(&key);
    let accepted = text
        .lines()
        .filter_map(|line| header_value(line, "sec-websocket-accept"))
        .any(|v| v == expected);
    if !accepted {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "WS upgrade missing/invalid Sec-WebSocket-Accept",
        ));
    }
    Ok(WsStream::new(io, true))
}

/// Server-side WebSocket upgrade. Validates the path and upgrade headers, then answers 101.
pub async fn server_handshake<S>(mut io: S, expected_path: &str) -> io::Result<WsStream<S>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let head = read_http_head(&mut io).await?;
    let text = String::from_utf8_lossy(&head);
    let mut lines = text.lines();
    let request = lines.next().unwrap_or("");
    let mut parts = request.split_whitespace();
    let method = parts.next().unwrap_or("");
    let path = parts.next().unwrap_or("");
    if method != "GET" {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("WS handshake expects GET, got {method}"),
        ));
    }
    let expected = if expected_path.is_empty() {
        "/"
    } else {
        expected_path
    };
    if path != expected {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("WS path mismatch: {path} != {expected}"),
        ));
    }
    let lower = text.to_ascii_lowercase();
    if !lower.contains("upgrade: websocket") || !lower.contains("connection: upgrade") {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "missing WebSocket upgrade headers",
        ));
    }
    let key = text
        .lines()
        .find_map(|line| header_value(line, "sec-websocket-key").map(str::to_string));
    let Some(key) = key else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "missing Sec-WebSocket-Key",
        ));
    };
    let accept = accept_token(&key);
    let response = format!(
        "HTTP/1.1 101 Switching Protocols\r\n\
         Upgrade: websocket\r\n\
         Connection: Upgrade\r\n\
         Sec-WebSocket-Accept: {accept}\r\n\r\n"
    );
    io.write_all(response.as_bytes()).await?;
    io.flush().await?;
    Ok(WsStream::new(io, false))
}

/// Client-side V2Ray HTTP Upgrade handshake. Sends `GET <path>` with
/// `Connection: Upgrade` / `Upgrade: websocket`, validates the 101 response and returns the
/// underlying stream unchanged — post-handshake bytes are raw, with no WebSocket framing.
pub async fn httpupgrade_client_handshake<S>(
    mut io: S,
    path: &str,
    server: &str,
    headers: &BTreeMap<String, String>,
    host: Option<&str>,
) -> io::Result<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let path = if path.is_empty() { "/" } else { path };
    let host_value = host
        .map(str::to_string)
        .unwrap_or_else(|| host_from_server(server));
    let mut req = format!(
        "GET {path} HTTP/1.1\r\n\
         Host: {host_value}\r\n\
         Connection: Upgrade\r\n\
         Upgrade: websocket\r\n"
    );
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    io.write_all(req.as_bytes()).await?;
    io.flush().await?;

    let head = read_http_head(&mut io).await?;
    let text = String::from_utf8_lossy(&head);
    let status = text.lines().next().unwrap_or("");
    if !status.contains(" 101") {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("httpupgrade rejected: {status}"),
        ));
    }
    let lower = text.to_ascii_lowercase();
    if !lower.contains("connection: upgrade") || !lower.contains("upgrade: websocket") {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "httpupgrade 101 missing Connection/Upgrade headers",
        ));
    }
    // read_http_head reads one byte at a time, so it never over-reads past the header block.
    Ok(io)
}

/// Client-side V2Ray HTTP (HTTP/1.1 streaming) handshake. The request method defaults to PUT;
/// the body that follows the header block is a raw byte stream with no Content-Length.
pub async fn http_client_handshake<S>(
    mut io: S,
    path: &str,
    server: &str,
    headers: &BTreeMap<String, String>,
    host: Option<&str>,
    method: Option<&str>,
) -> io::Result<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let path = if path.is_empty() { "/" } else { path };
    let method = method.filter(|m| !m.is_empty()).unwrap_or("PUT");
    let host_value = host
        .map(str::to_string)
        .unwrap_or_else(|| host_from_server(server));
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\n\
         Host: {host_value}\r\n\
         Cache-Control: no-store\r\n"
    );
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    io.write_all(req.as_bytes()).await?;
    io.flush().await?;

    let head = read_http_head(&mut io).await?;
    let text = String::from_utf8_lossy(&head);
    let status = text.lines().next().unwrap_or("");
    if !status.contains(" 200") {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("http transport rejected: {status}"),
        ));
    }
    Ok(io)
}

/// Server-side V2Ray HTTP (HTTP/1.1 streaming) handshake. Validates method/path, then answers
/// 200 with `Cache-Control: no-store` and exposes the raw hijacked stream.
pub async fn http_server_handshake<S>(
    mut io: S,
    expected_path: &str,
    expected_host: Option<&str>,
    expected_method: Option<&str>,
) -> io::Result<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let head = read_http_head(&mut io).await?;
    let text = String::from_utf8_lossy(&head);
    let mut lines = text.lines();
    let request = lines.next().unwrap_or("");
    let mut parts = request.split_whitespace();
    let method = parts.next().unwrap_or("");
    let path = parts.next().unwrap_or("");
    if let Some(want) = expected_method {
        if !want.is_empty() && method != want {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("http transport method mismatch: {method} != {want}"),
            ));
        }
    }
    let expected = if expected_path.is_empty() {
        "/"
    } else {
        expected_path
    };
    // sing-box matches by path prefix; the request URI may carry query parameters.
    let request_path = path.split('?').next().unwrap_or(path);
    if !request_path.starts_with(expected) {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("http transport path mismatch: {request_path} !~ {expected}"),
        ));
    }
    if let Some(want) = expected_host {
        let host = lines.clone().find_map(|line| header_value(line, "host"));
        if host != Some(want) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "http transport host mismatch",
            ));
        }
    }
    let response = "HTTP/1.1 200 OK\r\nCache-Control: no-store\r\n\r\n";
    io.write_all(response.as_bytes()).await?;
    io.flush().await?;
    Ok(io)
}

/// Server-side V2Ray HTTP Upgrade handshake. Validates the upgrade request and answers 101.
/// `expected_host` of `None` accepts any Host header.
pub async fn httpupgrade_server_handshake<S>(
    mut io: S,
    expected_path: &str,
    expected_host: Option<&str>,
) -> io::Result<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let head = read_http_head(&mut io).await?;
    let text = String::from_utf8_lossy(&head);
    let mut lines = text.lines();
    let request = lines.next().unwrap_or("");
    let mut parts = request.split_whitespace();
    let method = parts.next().unwrap_or("");
    let path = parts.next().unwrap_or("");
    if method != "GET" {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("httpupgrade expects GET, got {method}"),
        ));
    }
    let expected = if expected_path.is_empty() {
        "/"
    } else {
        expected_path
    };
    if path != expected {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("httpupgrade path mismatch: {path} != {expected}"),
        ));
    }
    let host = lines.clone().find_map(|line| header_value(line, "host"));
    if let Some(want) = expected_host {
        if host != Some(want) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "httpupgrade host mismatch",
            ));
        }
    }
    let lower = text.to_ascii_lowercase();
    if !lower.contains("connection: upgrade") || !lower.contains("upgrade: websocket") {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "httpupgrade missing upgrade headers",
        ));
    }
    if lower.contains("sec-websocket-key:") {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "httpupgrade received a real WebSocket request",
        ));
    }
    let response = "HTTP/1.1 101 Switching Protocols\r\n\
         Connection: upgrade\r\n\
         Upgrade: websocket\r\n\r\n";
    io.write_all(response.as_bytes()).await?;
    io.flush().await?;
    Ok(io)
}

#[derive(Clone, Copy)]
struct FrameMeta {
    opcode: u8,
}

/// Persistent read state — each variant stores its own partial buffer so `Poll::Pending`
/// never loses bytes already read.
enum ReadState {
    Head {
        buf: [u8; 2],
        got: usize,
    },
    Ext {
        buf: [u8; 8],
        need: usize,
        got: usize,
        meta: FrameMeta,
    },
    Mask {
        buf: [u8; 4],
        got: usize,
        meta: FrameMeta,
        len: usize,
    },
    Payload {
        buf: Vec<u8>,
        got: usize,
        mask: Option<[u8; 4]>,
        meta: FrameMeta,
    },
}

enum FrameEvent {
    Data(Vec<u8>),
    Ping(Vec<u8>),
    Pong,
    Close,
}

/// Fills `buf[got..]` from `inner`, updating `got` in place; returns Ready once full.
fn poll_fill<S: AsyncRead + Unpin>(
    inner: &mut S,
    cx: &mut Context<'_>,
    buf: &mut [u8],
    got: &mut usize,
) -> Poll<io::Result<()>> {
    while *got < buf.len() {
        let mut rb = ReadBuf::new(&mut buf[*got..]);
        match Pin::new(&mut *inner).poll_read(cx, &mut rb) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {
                let n = rb.filled().len();
                if n == 0 {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "WS frame truncated",
                    )));
                }
                *got += n;
            }
        }
    }
    Poll::Ready(Ok(()))
}

fn unmask(buf: &mut [u8], key: &[u8; 4]) {
    for (i, b) in buf.iter_mut().enumerate() {
        *b ^= key[i % 4];
    }
}

fn classify(meta: FrameMeta, payload: Vec<u8>) -> Poll<io::Result<FrameEvent>> {
    match meta.opcode {
        0x0..=0x2 => Poll::Ready(Ok(FrameEvent::Data(payload))),
        0x8 => Poll::Ready(Ok(FrameEvent::Close)),
        0x9 => Poll::Ready(Ok(FrameEvent::Ping(payload))),
        0xA => Poll::Ready(Ok(FrameEvent::Pong)),
        _ => Poll::Ready(Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unknown WS opcode {}", meta.opcode),
        ))),
    }
}

fn poll_frame<S: AsyncRead + Unpin>(
    inner: &mut S,
    cx: &mut Context<'_>,
    state: &mut ReadState,
    peer_masks: bool,
) -> Poll<io::Result<FrameEvent>> {
    loop {
        match state {
            ReadState::Head { buf, got } => {
                match poll_fill(inner, cx, buf, got) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Ready(Ok(())) => {}
                }
                let fin = buf[0] & 0x80 != 0;
                let opcode = buf[0] & 0x0f;
                let masked = buf[1] & 0x80 != 0;
                let len7 = (buf[1] & 0x7f) as u64;
                if masked != peer_masks {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "WS mask bit unexpected",
                    )));
                }
                let _ = fin; // fragmentation is not used by proxy-over-WS; each frame is complete
                let meta = FrameMeta { opcode };
                if len7 == 126 {
                    *state = ReadState::Ext {
                        buf: [0u8; 8],
                        need: 2,
                        got: 0,
                        meta,
                    };
                    continue;
                }
                if len7 == 127 {
                    *state = ReadState::Ext {
                        buf: [0u8; 8],
                        need: 8,
                        got: 0,
                        meta,
                    };
                    continue;
                }
                if len7 > MAX_FRAME as u64 {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "WS frame too large",
                    )));
                }
                if masked {
                    *state = ReadState::Mask {
                        buf: [0u8; 4],
                        got: 0,
                        meta,
                        len: len7 as usize,
                    };
                } else {
                    *state = ReadState::Payload {
                        buf: vec![0u8; len7 as usize],
                        got: 0,
                        mask: None,
                        meta,
                    };
                }
            }
            ReadState::Ext {
                buf,
                need,
                got,
                meta,
            } => {
                let n = *need;
                match poll_fill(inner, cx, &mut buf[..n], got) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Ready(Ok(())) => {}
                }
                let len = if n == 2 {
                    u16::from_be_bytes([buf[0], buf[1]]) as u64
                } else {
                    u64::from_be_bytes([
                        buf[0], buf[1], buf[2], buf[3], buf[4], buf[5], buf[6], buf[7],
                    ])
                };
                if len > MAX_FRAME as u64 {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "WS frame too large",
                    )));
                }
                let meta = *meta;
                if peer_masks {
                    *state = ReadState::Mask {
                        buf: [0u8; 4],
                        got: 0,
                        meta,
                        len: len as usize,
                    };
                } else {
                    *state = ReadState::Payload {
                        buf: vec![0u8; len as usize],
                        got: 0,
                        mask: None,
                        meta,
                    };
                }
            }
            ReadState::Mask {
                buf,
                got,
                meta,
                len,
            } => {
                match poll_fill(inner, cx, buf, got) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Ready(Ok(())) => {}
                }
                let key = *buf;
                let meta = *meta;
                let len = *len;
                *state = ReadState::Payload {
                    buf: vec![0u8; len],
                    got: 0,
                    mask: Some(key),
                    meta,
                };
            }
            ReadState::Payload {
                buf,
                got,
                mask,
                meta,
            } => {
                match poll_fill(inner, cx, buf, got) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Ready(Ok(())) => {}
                }
                if let Some(key) = mask {
                    unmask(buf, key);
                }
                let meta = *meta;
                let payload = std::mem::take(buf);
                *state = ReadState::Head {
                    buf: [0u8; 2],
                    got: 0,
                };
                return classify(meta, payload);
            }
        }
    }
}

fn encode_frame(opcode: u8, payload: &[u8], mask: bool) -> Vec<u8> {
    let mut frame = Vec::with_capacity(payload.len() + 14);
    frame.push(0x80 | opcode); // FIN + opcode
    if mask {
        let key = random_mask();
        if payload.len() < 126 {
            frame.push(0x80 | payload.len() as u8);
        } else if payload.len() <= u16::MAX as usize {
            frame.push(0x80 | 126);
            frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        } else {
            frame.push(0x80 | 127);
            frame.extend_from_slice(&(payload.len() as u64).to_be_bytes());
        }
        frame.extend_from_slice(&key);
        for (i, b) in payload.iter().enumerate() {
            frame.push(b ^ key[i % 4]);
        }
    } else {
        if payload.len() < 126 {
            frame.push(payload.len() as u8);
        } else if payload.len() <= u16::MAX as usize {
            frame.push(126);
            frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        } else {
            frame.push(127);
            frame.extend_from_slice(&(payload.len() as u64).to_be_bytes());
        }
        frame.extend_from_slice(payload);
    }
    frame
}

/// A byte stream carried inside WebSocket frames.
pub struct WsStream<S> {
    inner: S,
    is_client: bool,
    read_state: ReadState,
    ready: Vec<u8>,
    ready_pos: usize,
    eof: bool,
    /// Fully encoded frames waiting to be written (control frames first).
    write_queue: VecDeque<Vec<u8>>,
    write_pos: usize,
    /// True while the frames in `write_queue` carry the payload handed to the current
    /// `poll_write` call. `poll_read` also enqueues Ping replies here, so the queue being
    /// non-empty does not by itself mean "the caller's bytes are already queued".
    write_pending_payload: bool,
}

impl<S> WsStream<S> {
    fn new(inner: S, is_client: bool) -> Self {
        Self {
            inner,
            is_client,
            read_state: ReadState::Head {
                buf: [0u8; 2],
                got: 0,
            },
            ready: Vec::new(),
            ready_pos: 0,
            eof: false,
            write_queue: VecDeque::new(),
            write_pos: 0,
            write_pending_payload: false,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for WsStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            if self.ready_pos < self.ready.len() {
                let n = out.remaining().min(self.ready.len() - self.ready_pos);
                out.put_slice(&self.ready[self.ready_pos..self.ready_pos + n]);
                self.ready_pos += n;
                return Poll::Ready(Ok(()));
            }
            if self.eof {
                return Poll::Ready(Ok(()));
            }
            let this = &mut *self;
            match poll_frame(&mut this.inner, cx, &mut this.read_state, !this.is_client) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(event)) => match event {
                    FrameEvent::Data(payload) => {
                        this.ready = payload;
                        this.ready_pos = 0;
                        let n = out.remaining().min(this.ready.len());
                        out.put_slice(&this.ready[..n]);
                        this.ready_pos = n;
                        return Poll::Ready(Ok(()));
                    }
                    FrameEvent::Ping(payload) => {
                        this.write_queue
                            .push_back(encode_frame(0xA, &payload, this.is_client));
                    }
                    FrameEvent::Pong => {}
                    FrameEvent::Close => {
                        this.eof = true;
                        return Poll::Ready(Ok(()));
                    }
                },
            }
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for WsStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        if this.eof {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "WS stream closed",
            )));
        }
        // The old shape of this function only enqueued `buf` when `write_queue` happened to be
        // empty, but still returned `Ok(buf.len())` after draining whatever *was* in the queue.
        // A Ping reply queued by `poll_read` (or leftovers from an earlier partial write)
        // therefore made the caller's bytes vanish while `write_all` reported success: silent
        // request truncation for every TLS-free transport over WS. Enqueue the payload only
        // once the backlog is gone, and track that we did.
        loop {
            if let Some(frame_len) = this.write_queue.front().map(|f| f.len()) {
                if this.write_pos >= frame_len {
                    let was_payload_frame =
                        this.write_pending_payload && this.write_queue.len() == 1;
                    this.write_queue.pop_front();
                    this.write_pos = 0;
                    if was_payload_frame {
                        this.write_pending_payload = false;
                        return Poll::Ready(Ok(buf.len()));
                    }
                    continue;
                }
            } else {
                if this.write_pending_payload {
                    this.write_pending_payload = false;
                    return Poll::Ready(Ok(buf.len()));
                }
                if buf.is_empty() {
                    return Poll::Ready(Ok(0));
                }
                this.write_queue
                    .push_back(encode_frame(0x2, buf, this.is_client));
                this.write_pending_payload = true;
                continue;
            }
            let slice = &this.write_queue[0][this.write_pos..];
            match Pin::new(&mut this.inner).poll_write(cx, slice) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "WS write returned zero",
                    )))
                }
                Poll::Ready(Ok(n)) => this.write_pos += n,
            }
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        while let Some(frame_len) = this.write_queue.front().map(|f| f.len()) {
            if this.write_pos >= frame_len {
                this.write_queue.pop_front();
                this.write_pos = 0;
                continue;
            }
            let slice = &this.write_queue[0][this.write_pos..];
            match Pin::new(&mut this.inner).poll_write(cx, slice) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "WS write returned zero",
                    )))
                }
                Poll::Ready(Ok(n)) => this.write_pos += n,
            }
        }
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        this.write_queue.clear();
        this.write_pos = 0;
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accept_token_matches_rfc_example() {
        let key = "dGhlIHNhbXBsZSBub25jZQ==";
        assert_eq!(accept_token(key), "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=");
    }

    #[test]
    fn frame_round_trip_masked() {
        let payload = b"hello websocket";
        let frame = encode_frame(0x2, payload, true);
        assert_eq!(frame[0], 0x82);
        assert_ne!(frame[1] & 0x80, 0, "client frames must be masked");
        let key = [frame[2], frame[3], frame[4], frame[5]];
        let mut data = frame[6..].to_vec();
        unmask(&mut data, &key);
        assert_eq!(&data, payload);
    }

    #[test]
    fn frame_round_trip_unmasked_extended() {
        let payload = vec![7u8; 200];
        let frame = encode_frame(0x2, &payload, false);
        assert_eq!(frame[1] & 0x80, 0);
        assert_eq!(frame[1] & 0x7f, 126);
        assert_eq!(&frame[4..], payload.as_slice());
    }

    #[tokio::test]
    async fn httpupgrade_handshake_passes_raw_bytes() {
        let (client, server) = tokio::io::duplex(1024);
        let headers = BTreeMap::new();
        let client = tokio::spawn(async move {
            let mut stream =
                httpupgrade_client_handshake(client, "/upgrade", "host.test:443", &headers, None)
                    .await
                    .unwrap();
            stream.write_all(b"raw-payload").await.unwrap();
            stream.flush().await.unwrap();
        });
        let mut stream = httpupgrade_server_handshake(server, "/upgrade", None)
            .await
            .unwrap();
        let mut buf = [0u8; 11];
        stream.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"raw-payload");
        client.await.unwrap();
    }

    #[tokio::test]
    async fn httpupgrade_rejects_real_websocket_request() {
        let (mut client, server) = tokio::io::duplex(1024);
        let req = b"GET /upgrade HTTP/1.1\r\nHost: host.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: abc\r\n\r\n";
        client.write_all(req).await.unwrap();
        client.flush().await.unwrap();
        let result = httpupgrade_server_handshake(server, "/upgrade", None).await;
        assert!(
            result.is_err(),
            "server must reject a real WebSocket request"
        );
    }

    #[tokio::test]
    async fn httpupgrade_rejects_wrong_path() {
        let (mut client, server) = tokio::io::duplex(1024);
        let req = b"GET /wrong HTTP/1.1\r\nHost: host.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n";
        client.write_all(req).await.unwrap();
        client.flush().await.unwrap();
        let result = httpupgrade_server_handshake(server, "/upgrade", None).await;
        assert!(result.is_err(), "server must reject a path mismatch");
    }
}
