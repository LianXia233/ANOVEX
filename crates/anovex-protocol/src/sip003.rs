//! Native SIP003 plugin implementations (`v2ray-plugin` WebSocket/TLS and `obfs-local` HTTP/TLS).
//! Runs completely in-process over `OutboundStream` without spawning external binaries.

use std::collections::BTreeMap;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use anovex_dns::tls_client::{client_config, server_name, TlsClientOptions};
use anovex_route::outbound::{OutboundError, OutboundStream};
use rand::RngCore;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

#[derive(Debug, Clone)]
pub enum Sip003Plugin {
    V2rayWebsocket {
        host: Option<String>,
        path: String,
        tls: bool,
    },
    ObfsHttp {
        host: String,
    },
    ObfsTls {
        host: String,
    },
}

impl Sip003Plugin {
    pub fn parse(plugin: &str, opts: Option<&str>) -> Result<Self, String> {
        let name = plugin.trim().to_ascii_lowercase();
        let map = parse_opts(opts.unwrap_or(""));
        if name.contains("v2ray") {
            let mode = map.get("mode").map(String::as_str).unwrap_or("websocket");
            if mode != "websocket" {
                return Err(format!(
                    "v2ray-plugin mode `{mode}` is not supported (websocket only)"
                ));
            }
            let host = map.get("host").cloned().filter(|s| !s.is_empty());
            let path = map
                .get("path")
                .cloned()
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "/".to_string());
            let tls = map.contains_key("tls");
            Ok(Self::V2rayWebsocket { host, path, tls })
        } else if name.contains("obfs") {
            let obfs = map.get("obfs").map(String::as_str).unwrap_or("http");
            let host = map
                .get("obfs-host")
                .cloned()
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "cloudfront.net".to_string());
            match obfs {
                "http" => Ok(Self::ObfsHttp { host }),
                "tls" => Ok(Self::ObfsTls { host }),
                other => Err(format!(
                    "obfs-local mode `{other}` is not supported (http/tls only)"
                )),
            }
        } else {
            Err(format!("unsupported SIP003 plugin `{plugin}`"))
        }
    }

    pub async fn wrap(
        &self,
        stream: Box<dyn OutboundStream>,
        server_host: &str,
    ) -> Result<Box<dyn OutboundStream>, OutboundError> {
        match self {
            Self::V2rayWebsocket { host, path, tls } => {
                let sni_host = host.as_deref().unwrap_or(server_host);
                let mut headers = BTreeMap::new();
                if let Some(h) = host {
                    headers.insert("Host".into(), h.clone());
                }
                if *tls {
                    let cfg = client_config(&TlsClientOptions {
                        alpn: vec!["http/1.1".into()],
                        ..Default::default()
                    })
                    .map_err(|e| OutboundError::Invalid(format!("v2ray-plugin tls: {e}")))?;
                    let connector = tokio_rustls::TlsConnector::from(cfg);
                    let sni = server_name(sni_host)
                        .map_err(|e| OutboundError::Invalid(format!("v2ray-plugin sni: {e}")))?;
                    let tls_stream = connector
                        .connect(sni, stream)
                        .await
                        .map_err(|e| OutboundError::Io(io::Error::other(e)))?;
                    let ws =
                        crate::transport::client_handshake(tls_stream, path, sni_host, &headers)
                            .await
                            .map_err(OutboundError::Io)?;
                    Ok(Box::new(ws))
                } else {
                    let ws = crate::transport::client_handshake(stream, path, sni_host, &headers)
                        .await
                        .map_err(OutboundError::Io)?;
                    Ok(Box::new(ws))
                }
            }
            Self::ObfsHttp { host } => Ok(Box::new(ObfsHttpStream::new(stream, host.clone()))),
            Self::ObfsTls { host } => Ok(Box::new(ObfsTlsStream::new(stream, host.clone()))),
        }
    }
}

fn parse_opts(raw: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for part in raw.split(';') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        if let Some((k, v)) = part.split_once('=') {
            map.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        } else {
            map.insert(part.to_ascii_lowercase(), String::new());
        }
    }
    map
}

// ---------------------------------------------------------------------------
// simple-obfs HTTP
// ---------------------------------------------------------------------------

struct ObfsHttpStream {
    inner: Box<dyn OutboundStream>,
    host: String,
    wrote_header: bool,
    read_header: bool,
    header_buf: Vec<u8>,
    pending: Vec<u8>,
    pos: usize,
    out: Vec<u8>,
    write_pending: Option<usize>,
}

impl ObfsHttpStream {
    fn new(inner: Box<dyn OutboundStream>, host: String) -> Self {
        Self {
            inner,
            host,
            wrote_header: false,
            read_header: false,
            header_buf: Vec::new(),
            pending: Vec::new(),
            pos: 0,
            out: Vec::new(),
            write_pending: None,
        }
    }
}

impl AsyncRead for ObfsHttpStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        if this.pos < this.pending.len() {
            let take = (this.pending.len() - this.pos).min(buf.remaining());
            buf.put_slice(&this.pending[this.pos..this.pos + take]);
            this.pos += take;
            return Poll::Ready(Ok(()));
        }
        if this.read_header {
            return Pin::new(&mut this.inner).poll_read(cx, buf);
        }
        loop {
            let mut tmp = [0u8; 1024];
            let mut rb = ReadBuf::new(&mut tmp);
            match Pin::new(&mut this.inner).poll_read(cx, &mut rb)? {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(()) => {}
            }
            let n = rb.filled().len();
            if n == 0 {
                return Poll::Ready(Ok(()));
            }
            this.header_buf.extend_from_slice(&tmp[..n]);
            if let Some(pos) = this.header_buf.windows(4).position(|w| w == b"\r\n\r\n") {
                this.read_header = true;
                let rest = this.header_buf[pos + 4..].to_vec();
                this.header_buf.clear();
                if !rest.is_empty() {
                    let take = rest.len().min(buf.remaining());
                    buf.put_slice(&rest[..take]);
                    if take < rest.len() {
                        this.pending = rest;
                        this.pos = take;
                    }
                    return Poll::Ready(Ok(()));
                }
                return Pin::new(&mut this.inner).poll_read(cx, buf);
            }
            if this.header_buf.len() > 16 * 1024 {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "obfs-http response header too large",
                )));
            }
        }
    }
}

impl AsyncWrite for ObfsHttpStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.as_mut().get_mut();
        // Drain anything left from a previous Pending write before accepting new bytes.
        if !this.out.is_empty() {
            loop {
                match Pin::new(&mut this.inner).poll_write(cx, &this.out) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Ready(Ok(0)) => {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::WriteZero,
                            "sip003 obfs-http closed",
                        )))
                    }
                    Poll::Ready(Ok(n)) => {
                        this.out.drain(..n);
                        if this.out.is_empty() {
                            return Poll::Ready(Ok(this.write_pending.take().unwrap_or(0)));
                        }
                    }
                }
            }
        }
        let chunk = buf.len().min(16_384);
        if !this.wrote_header {
            let mut key = [0u8; 16];
            rand::thread_rng().fill_bytes(&mut key);
            let b64 = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, key);
            let header = format!(
                "GET / HTTP/1.1\r\nHost: {}\r\nUser-Agent: curl/8.0\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {b64}\r\n\r\n",
                this.host
            );
            this.out.extend_from_slice(header.as_bytes());
            this.wrote_header = true;
        }
        this.out.extend_from_slice(&buf[..chunk]);
        this.write_pending = Some(chunk);
        loop {
            match Pin::new(&mut this.inner).poll_write(cx, &this.out) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "sip003 obfs-http closed",
                    )))
                }
                Poll::Ready(Ok(n)) => {
                    this.out.drain(..n);
                    if this.out.is_empty() {
                        this.write_pending = None;
                        return Poll::Ready(Ok(chunk));
                    }
                }
            }
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

// ---------------------------------------------------------------------------
// simple-obfs TLS (AppData record framing)
// ---------------------------------------------------------------------------

struct ObfsTlsStream {
    inner: Box<dyn OutboundStream>,
    host: String,
    wrote_hello: bool,
    read_hello: bool,
    in_buf: Vec<u8>,
    plain: Vec<u8>,
    pos: usize,
    out: Vec<u8>,
    write_pending: Option<usize>,
}

impl ObfsTlsStream {
    fn new(inner: Box<dyn OutboundStream>, host: String) -> Self {
        Self {
            inner,
            host,
            wrote_hello: false,
            read_hello: false,
            in_buf: Vec::new(),
            plain: Vec::new(),
            pos: 0,
            out: Vec::new(),
            write_pending: None,
        }
    }
}

impl AsyncRead for ObfsTlsStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        loop {
            if this.pos < this.plain.len() {
                let take = (this.plain.len() - this.pos).min(buf.remaining());
                buf.put_slice(&this.plain[this.pos..this.pos + take]);
                this.pos += take;
                if this.pos == this.plain.len() {
                    this.plain.clear();
                    this.pos = 0;
                }
                return Poll::Ready(Ok(()));
            }
            while this.in_buf.len() >= 5 {
                let rec_type = this.in_buf[0];
                let rec_len = u16::from_be_bytes([this.in_buf[3], this.in_buf[4]]) as usize;
                if this.in_buf.len() < 5 + rec_len {
                    break;
                }
                let payload = this.in_buf[5..5 + rec_len].to_vec();
                this.in_buf.drain(..5 + rec_len);
                if !this.read_hello && rec_type == 0x16 {
                    this.read_hello = true;
                    continue;
                }
                if rec_type == 0x17 {
                    this.plain = payload;
                    this.pos = 0;
                    break;
                }
            }
            if this.pos < this.plain.len() {
                continue;
            }
            let mut tmp = [0u8; 4096];
            let mut rb = ReadBuf::new(&mut tmp);
            match Pin::new(&mut this.inner).poll_read(cx, &mut rb)? {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(()) => {}
            }
            let n = rb.filled().len();
            if n == 0 {
                return Poll::Ready(Ok(()));
            }
            this.in_buf.extend_from_slice(&tmp[..n]);
        }
    }
}

impl AsyncWrite for ObfsTlsStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.as_mut().get_mut();
        if !this.out.is_empty() {
            loop {
                match Pin::new(&mut this.inner).poll_write(cx, &this.out) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Ready(Ok(0)) => {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::WriteZero,
                            "sip003 obfs-tls closed",
                        )))
                    }
                    Poll::Ready(Ok(n)) => {
                        this.out.drain(..n);
                        if this.out.is_empty() {
                            return Poll::Ready(Ok(this.write_pending.take().unwrap_or(0)));
                        }
                    }
                }
            }
        }
        let chunk = buf.len().min(16_384);
        if !this.wrote_hello {
            let sni = this.host.as_bytes();
            this.out.extend_from_slice(&[0x16, 0x03, 0x01]);
            this.out
                .extend_from_slice(&((sni.len() + 2) as u16).to_be_bytes());
            this.out
                .extend_from_slice(&(sni.len() as u16).to_be_bytes());
            this.out.extend_from_slice(sni);
            this.wrote_hello = true;
        }
        this.out.extend_from_slice(&[0x17, 0x03, 0x03]);
        this.out.extend_from_slice(&(chunk as u16).to_be_bytes());
        this.out.extend_from_slice(&buf[..chunk]);
        this.write_pending = Some(chunk);
        loop {
            match Pin::new(&mut this.inner).poll_write(cx, &this.out) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "sip003 obfs-tls closed",
                    )))
                }
                Poll::Ready(Ok(n)) => {
                    this.out.drain(..n);
                    if this.out.is_empty() {
                        this.write_pending = None;
                        return Poll::Ready(Ok(chunk));
                    }
                }
            }
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_v2ray_and_obfs_plugins() {
        let p = Sip003Plugin::parse(
            "v2ray-plugin",
            Some("mode=websocket;host=cdn.example;path=/ws;tls"),
        )
        .unwrap();
        assert!(matches!(p, Sip003Plugin::V2rayWebsocket { tls: true, .. }));

        let o = Sip003Plugin::parse("obfs-local", Some("obfs=http;obfs-host=bing.com")).unwrap();
        assert!(matches!(o, Sip003Plugin::ObfsHttp { .. }));
    }
}
