//! Naive proxy: HTTP/2 CONNECT over TLS with Basic authentication and naive padding.
//! Client and server both multiplex independent CONNECT streams over one connection.
//!
//! Padding follows upstream `naive`: every CONNECT request carries a `Padding` header, and the
//! first eight payload writes of each direction are framed as `[len:u16 BE][pad:u8][data][0…]`.
//! Servers reject requests without the header, which is what upstream does.

use std::io;
use std::sync::Arc;
use std::time::Duration;
use subtle::ConstantTimeEq;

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

/// Number of leading writes per direction that carry naive padding framing.
pub const NAIVE_PADDING_COUNT: usize = 8;

const PADDING_CHARSET: &[u8; 16] = b"!#$()+<>?@[]^`{}";

/// Builds the `Padding` header value: a naive client sends a fresh one per CONNECT and a naive
/// server echoes a fresh one back. Length is 30..=61, first 16 chars are punctuation, rest `~`.
pub fn generate_padding_header() -> String {
    use rand::Rng;
    let mut rng = rand::thread_rng();
    let len = rng.gen_range(0..32) + 30;
    let mut bits = rng.gen::<u64>();
    let mut out = String::with_capacity(len);
    for index in 0..len {
        if index < 16 {
            out.push(PADDING_CHARSET[(bits & 0x0f) as usize] as char);
            bits >>= 4;
        } else {
            out.push('~');
        }
    }
    out
}

/// Frames outbound writes with naive padding for the first [`NAIVE_PADDING_COUNT`] writes.
pub struct PaddingWriter {
    writes: usize,
}

impl PaddingWriter {
    pub fn new() -> Self {
        Self { writes: 0 }
    }

    /// Returns the frames to write for one logical chunk. Data larger than 65535 bytes is split so
    /// the length prefix always fits, and each piece consumes one padding budget slot.
    pub fn frame(&mut self, data: &[u8]) -> Vec<Vec<u8>> {
        if data.is_empty() {
            return vec![Vec::new()];
        }
        let mut frames = Vec::new();
        for chunk in data.chunks(u16::MAX as usize) {
            if self.writes >= NAIVE_PADDING_COUNT {
                frames.push(chunk.to_vec());
                continue;
            }
            let pad = rand::random::<u8>() as usize;
            let mut frame = Vec::with_capacity(3 + chunk.len() + pad);
            frame.extend_from_slice(&(chunk.len() as u16).to_be_bytes());
            frame.push(pad as u8);
            frame.extend_from_slice(chunk);
            frame.resize(frame.len() + pad, 0);
            self.writes += 1;
            frames.push(frame);
        }
        frames
    }
}

impl Default for PaddingWriter {
    fn default() -> Self {
        Self::new()
    }
}

/// Strips naive padding from inbound chunks; tolerant of arbitrary chunk boundaries.
pub struct PaddingReader {
    reads: usize,
    need: usize,
    skip: usize,
    pending: Vec<u8>,
}

impl PaddingReader {
    pub fn new() -> Self {
        Self {
            reads: 0,
            need: 0,
            skip: 0,
            pending: Vec::new(),
        }
    }

    pub fn push(&mut self, chunk: &[u8]) {
        self.pending.extend_from_slice(chunk);
    }

    /// Moves every complete frame's payload into `out`, keeping a partial frame buffered.
    pub fn drain_into(&mut self, out: &mut Vec<u8>) {
        loop {
            if self.need > 0 {
                if self.pending.is_empty() {
                    return;
                }
                let take = self.need.min(self.pending.len());
                out.extend_from_slice(&self.pending[..take]);
                self.pending.drain(..take);
                self.need -= take;
                continue;
            }
            if self.skip > 0 {
                if self.pending.is_empty() {
                    return;
                }
                let take = self.skip.min(self.pending.len());
                self.pending.drain(..take);
                self.skip -= take;
                continue;
            }
            if self.reads >= NAIVE_PADDING_COUNT {
                out.extend_from_slice(&self.pending);
                self.pending.clear();
                return;
            }
            if self.pending.len() < 3 {
                return;
            }
            let len = u16::from_be_bytes([self.pending[0], self.pending[1]]) as usize;
            let pad = self.pending[2] as usize;
            self.pending.drain(..3);
            self.reads += 1;
            self.need = len;
            self.skip = pad;
        }
    }
}

impl Default for PaddingReader {
    fn default() -> Self {
        Self::new()
    }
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
            .header("padding", generate_padding_header())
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
            let mut padder = PaddingWriter::new();
            let mut buf = vec![0u8; 16 * 1024];
            loop {
                match bridge_read.read(&mut buf).await {
                    Ok(0) => {
                        let _ = send_chunk(&mut send, Bytes::new(), true).await;
                        break;
                    }
                    Ok(n) => {
                        let mut failed = false;
                        for frame in padder.frame(&buf[..n]) {
                            if send_chunk(&mut send, Bytes::from(frame), false)
                                .await
                                .is_err()
                            {
                                failed = true;
                                break;
                            }
                        }
                        if failed {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
        });
        let mut recv = recv;
        tokio::spawn(async move {
            let mut unpadder = PaddingReader::new();
            let mut out = Vec::new();
            while let Some(chunk) = recv.data().await {
                let Ok(chunk) = chunk else { break };
                let len = chunk.len();
                let _ = recv.flow_control().release_capacity(len);
                unpadder.push(&chunk);
                out.clear();
                unpadder.drain_into(&mut out);
                if out.is_empty() {
                    continue;
                }
                if bridge_write.write_all(&out).await.is_err() {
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
        reject(respond, StatusCode::BAD_REQUEST);
        return Err("naive: only CONNECT is supported".into());
    }
    if request
        .headers()
        .get("padding")
        .and_then(|value| value.to_str().ok())
        .is_none_or(str::is_empty)
    {
        reject(respond, StatusCode::BAD_REQUEST);
        return Err("naive: missing naive padding header".into());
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
        .is_some_and(|creds| {
            // Compare the credential in constant time and without early exit: `creds == …`
            // would leak the length and prefix of a valid `user:password` to an offline
            // prober who can time the 407.
            let got = creds.into_bytes();
            users.iter().any(|(u, p)| {
                let want = format!("{u}:{p}").into_bytes();
                got.len() == want.len() && bool::from(got.ct_eq(&want))
            })
        });
    if !authorized {
        reject(respond, StatusCode::PROXY_AUTHENTICATION_REQUIRED);
        return Err("naive: authentication failed".into());
    }
    let auth = match request.uri().authority() {
        Some(authority) => authority.to_string(),
        None => {
            reject(respond, StatusCode::BAD_REQUEST);
            return Err("naive: missing authority".into());
        }
    };
    let target: SocksAddr = match auth.parse() {
        Ok(target) => target,
        Err(e) => {
            reject(respond, StatusCode::BAD_REQUEST);
            return Err(format!("naive: bad authority `{auth}`: {e}"));
        }
    };
    let response = http::Response::builder()
        .status(StatusCode::OK)
        .header("padding", generate_padding_header())
        .body(())
        .map_err(|e| e.to_string())?;
    let send = respond
        .send_response(response, false)
        .map_err(|e| format!("naive: response: {e}"))?;
    Ok((target, request.into_body(), send))
}

/// Answers a rejected CONNECT the way upstream naive does: a bare status, no body.
fn reject(mut respond: h2::server::SendResponse<Bytes>, status: StatusCode) {
    if let Ok(response) = http::Response::builder().status(status).body(()) {
        let _ = respond.send_response(response, true);
    }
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
        let mut padder = PaddingWriter::new();
        let mut buf = vec![0u8; 16 * 1024];
        loop {
            match remote_read.read(&mut buf).await {
                Ok(0) => break,
                Ok(n) => {
                    let mut failed = false;
                    for frame in padder.frame(&buf[..n]) {
                        if send_chunk(&mut send, Bytes::from(frame), false)
                            .await
                            .is_err()
                        {
                            failed = true;
                            break;
                        }
                    }
                    if failed {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
        let _ = send_chunk(&mut send, Bytes::new(), true).await;
    });

    let download = tokio::spawn(async move {
        let mut unpadder = PaddingReader::new();
        let mut out = Vec::new();
        while let Some(chunk) = recv.data().await {
            let Ok(chunk) = chunk else { break };
            let len = chunk.len();
            let _ = recv.flow_control().release_capacity(len);
            unpadder.push(&chunk);
            out.clear();
            unpadder.drain_into(&mut out);
            if out.is_empty() {
                continue;
            }
            if remote_write.write_all(&out).await.is_err() {
                break;
            }
        }
        let _ = remote_write.shutdown().await;
    });

    let _ = upload.await;
    let _ = download.await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn padding_header_matches_reference_shape() {
        for _ in 0..64 {
            let header = generate_padding_header();
            assert!((30..=61).contains(&header.len()), "len {}", header.len());
            let bytes = header.as_bytes();
            for (index, byte) in bytes.iter().enumerate() {
                if index < 16 {
                    assert!(
                        PADDING_CHARSET.contains(byte),
                        "non-charset byte at {index}: {header}"
                    );
                } else {
                    assert_eq!(*byte, b'~');
                }
            }
        }
    }

    #[test]
    fn padding_roundtrip_handles_arbitrary_chunk_boundaries() {
        let payloads: Vec<Vec<u8>> = (0..12)
            .map(|index| vec![index as u8; 1 + index * 37])
            .collect();
        let mut writer = PaddingWriter::new();
        let mut wire = Vec::new();
        for payload in &payloads {
            for frame in writer.frame(payload) {
                wire.extend_from_slice(&frame);
            }
        }

        let mut reader = PaddingReader::new();
        let mut decoded = Vec::new();
        let mut out = Vec::new();
        for byte in &wire {
            reader.push(std::slice::from_ref(byte));
            out.clear();
            reader.drain_into(&mut out);
            decoded.extend_from_slice(&out);
        }

        let expected: Vec<u8> = payloads.concat();
        assert_eq!(decoded, expected);
    }

    #[test]
    fn only_the_first_eight_writes_are_framed() {
        let mut writer = PaddingWriter::new();
        for index in 0..NAIVE_PADDING_COUNT {
            let frames = writer.frame(&[index as u8; 5]);
            assert_eq!(frames.len(), 1);
            let frame = &frames[0];
            let len = u16::from_be_bytes([frame[0], frame[1]]) as usize;
            let pad = frame[2] as usize;
            assert_eq!(len, 5, "length prefix is the original payload length");
            assert_eq!(frame.len(), 3 + len + pad);
            assert!(frame[3 + len..].iter().all(|byte| *byte == 0));
        }
        // Ninth write and beyond go through untouched.
        let frames = writer.frame(b"plain");
        assert_eq!(frames, vec![b"plain".to_vec()]);
    }

    #[test]
    fn oversized_write_is_split_so_each_frame_fits() {
        let mut writer = PaddingWriter::new();
        let payload = vec![7u8; u16::MAX as usize + 1000];
        let frames = writer.frame(&payload);
        assert_eq!(frames.len(), 2);
        assert_eq!(
            u16::from_be_bytes([frames[0][0], frames[0][1]]) as usize,
            u16::MAX as usize
        );
        assert_eq!(
            u16::from_be_bytes([frames[1][0], frames[1][1]]) as usize,
            1000
        );

        let mut reader = PaddingReader::new();
        let mut out = Vec::new();
        for frame in frames {
            reader.push(&frame);
        }
        reader.drain_into(&mut out);
        assert_eq!(out, payload);
    }
}
