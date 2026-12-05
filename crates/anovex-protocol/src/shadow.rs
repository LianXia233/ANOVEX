//! Shadowsocks (classic AEAD) client and server stream, implemented natively.
//!
//! Key derivation follows the de-facto Shadowsocks specification: the password is expanded with
//! EVP_BytesToKey (MD5) into the master key, and each connection derives a per-connection subkey
//! with HKDF-SHA1 over the random salt sent in clear at the head of the stream. Every frame is
//! `AEAD(len)` followed by `AEAD(payload)` with a 12-byte little-endian counter nonce shared by
//! both directions' respective counters.

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes128Gcm, Aes256Gcm};
use anovex_common::addr::SocksAddr;
use anovex_common::dial::{Dialer, DirectDialer, DomainResolver};
use anovex_route::outbound::{
    Outbound, OutboundError, OutboundKind, OutboundStream, OutboundTarget, OutboundUdp,
};
use async_trait::async_trait;
use chacha20poly1305::ChaCha20Poly1305;
use hmac::{Hmac, Mac};
use md5::{Digest as _, Md5};
use rand::RngCore;
use sha1::Sha1;
use std::net::SocketAddr;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::TcpStream;

const MAX_PAYLOAD: usize = 0xFFFF;
const TAG_LEN: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SsMethod {
    Aes128Gcm,
    Aes256Gcm,
    ChaCha20IetfPoly1305,
}

impl SsMethod {
    pub fn parse(name: &str) -> Option<Self> {
        match name {
            "aes-128-gcm" => Some(Self::Aes128Gcm),
            "aes-256-gcm" => Some(Self::Aes256Gcm),
            "chacha20-ietf-poly1305" => Some(Self::ChaCha20IetfPoly1305),
            _ => None,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Aes128Gcm => "aes-128-gcm",
            Self::Aes256Gcm => "aes-256-gcm",
            Self::ChaCha20IetfPoly1305 => "chacha20-ietf-poly1305",
        }
    }

    fn key_len(self) -> usize {
        match self {
            Self::Aes128Gcm => 16,
            Self::Aes256Gcm | Self::ChaCha20IetfPoly1305 => 32,
        }
    }
}

#[derive(Clone)]
pub struct SsKey {
    method: SsMethod,
    master: Vec<u8>,
}

impl std::fmt::Debug for SsKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SsKey")
            .field("method", &self.method)
            .finish_non_exhaustive()
    }
}

impl SsKey {
    pub fn new(password: &str, method: SsMethod) -> Self {
        let master = evp_bytes_to_key(password.as_bytes(), method.key_len());
        Self { method, master }
    }

    fn method(&self) -> SsMethod {
        self.method
    }

    fn subkey(&self, salt: &[u8]) -> Vec<u8> {
        hkdf_sha1(&self.master, salt, b"ss-subkey", self.method.key_len())
    }
}

fn evp_bytes_to_key(password: &[u8], len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len + 16);
    let mut prev: Vec<u8> = Vec::new();
    while out.len() < len {
        let mut hasher = Md5::new();
        hasher.update(&prev);
        hasher.update(password);
        prev = hasher.finalize().to_vec();
        out.extend_from_slice(&prev);
    }
    out.truncate(len);
    out
}

fn hkdf_sha1(ikm: &[u8], salt: &[u8], info: &[u8], len: usize) -> Vec<u8> {
    type H = Hmac<Sha1>;
    // Extract.
    let mut mac = <H as Mac>::new_from_slice(salt).expect("hmac accepts any key length");
    mac.update(ikm);
    let prk = mac.finalize().into_bytes();

    // Expand (single or two blocks; max key length here is 32 bytes, SHA-1 output is 20).
    let mut out = Vec::with_capacity(len);
    let mut block: Vec<u8> = Vec::new();
    let mut counter = 1u8;
    while out.len() < len {
        let mut mac = <H as Mac>::new_from_slice(&prk).expect("hmac accepts any key length");
        mac.update(&block);
        mac.update(info);
        mac.update(&[counter]);
        block = mac.finalize().into_bytes().to_vec();
        out.extend_from_slice(&block);
        counter = counter.wrapping_add(1);
    }
    out.truncate(len);
    out
}

fn seal(method: SsMethod, key: &[u8], nonce: &[u8; 12], plain: &[u8]) -> io::Result<Vec<u8>> {
    macro_rules! run {
        ($ty:ty) => {{
            let cipher = <$ty>::new_from_slice(key)
                .map_err(|_| io::Error::other("invalid shadowsocks key length"))?;
            cipher
                .encrypt(nonce.into(), plain)
                .map_err(|_| io::Error::other("shadowsocks encryption failed"))
        }};
    }
    match method {
        SsMethod::Aes128Gcm => run!(Aes128Gcm),
        SsMethod::Aes256Gcm => run!(Aes256Gcm),
        SsMethod::ChaCha20IetfPoly1305 => run!(ChaCha20Poly1305),
    }
}

fn open(method: SsMethod, key: &[u8], nonce: &[u8; 12], cipher_text: &[u8]) -> io::Result<Vec<u8>> {
    macro_rules! run {
        ($ty:ty) => {{
            let cipher = <$ty>::new_from_slice(key)
                .map_err(|_| io::Error::other("invalid shadowsocks key length"))?;
            cipher
                .decrypt(nonce.into(), cipher_text)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "shadowsocks auth failed"))
        }};
    }
    match method {
        SsMethod::Aes128Gcm => run!(Aes128Gcm),
        SsMethod::Aes256Gcm => run!(Aes256Gcm),
        SsMethod::ChaCha20IetfPoly1305 => run!(ChaCha20Poly1305),
    }
}

fn bump_nonce(nonce: &mut [u8; 12]) {
    for byte in nonce.iter_mut() {
        *byte = byte.wrapping_add(1);
        if *byte != 0 {
            break;
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stage {
    Salt,
    Length,
    Payload,
}

/// Decodes the Shadowsocks frame stream from a TCP half.
pub struct FrameReader<R = OwnedReadHalf> {
    inner: R,
    key: SsKey,
    subkey: Option<Vec<u8>>,
    nonce: [u8; 12],
    stage: Stage,
    need: usize,
    accum: Vec<u8>,
    plain: Vec<u8>,
    pos: usize,
    eof: bool,
}

impl<R> FrameReader<R> {
    fn new(inner: R, key: SsKey) -> Self {
        let need = key.method().key_len();
        Self {
            inner,
            key,
            subkey: None,
            nonce: [0u8; 12],
            stage: Stage::Salt,
            need,
            accum: Vec::new(),
            plain: Vec::new(),
            pos: 0,
            eof: false,
        }
    }

    fn decode_block(&mut self) -> io::Result<()> {
        match self.stage {
            Stage::Salt => {
                self.subkey = Some(self.key.subkey(&self.accum));
                self.accum.clear();
                self.stage = Stage::Length;
                self.need = 2 + TAG_LEN;
            }
            Stage::Length => {
                let subkey = self.subkey.clone().expect("salt precedes frames");
                let plain = open(self.key.method(), &subkey, &self.nonce, &self.accum)?;
                bump_nonce(&mut self.nonce);
                if plain.len() != 2 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "bad ss length frame",
                    ));
                }
                let len = u16::from_be_bytes([plain[0], plain[1]]) as usize;
                if len > MAX_PAYLOAD {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "ss frame too large",
                    ));
                }
                self.accum.clear();
                self.stage = Stage::Payload;
                self.need = len + TAG_LEN;
            }
            Stage::Payload => {
                let subkey = self.subkey.clone().expect("salt precedes frames");
                let plain = open(self.key.method(), &subkey, &self.nonce, &self.accum)?;
                bump_nonce(&mut self.nonce);
                self.accum.clear();
                self.stage = Stage::Length;
                self.need = 2 + TAG_LEN;
                self.plain = plain;
                self.pos = 0;
            }
        }
        Ok(())
    }
}

impl<R: AsyncRead + Unpin> AsyncRead for FrameReader<R> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            if self.pos < self.plain.len() {
                let take = (self.plain.len() - self.pos).min(buf.remaining());
                buf.put_slice(&self.plain[self.pos..self.pos + take]);
                self.pos += take;
                return Poll::Ready(Ok(()));
            }
            if self.eof {
                return Poll::Ready(Ok(()));
            }
            if self.accum.len() < self.need {
                let want = self.need - self.accum.len();
                let mut scratch = vec![0u8; want];
                let mut rb = ReadBuf::new(&mut scratch);
                match Pin::new(&mut self.inner).poll_read(cx, &mut rb)? {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(()) => {}
                }
                let filled = rb.filled().len();
                if filled == 0 {
                    if self.stage == Stage::Length && self.accum.is_empty() {
                        self.eof = true;
                        return Poll::Ready(Ok(()));
                    }
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "shadowsocks stream ended mid-frame",
                    )));
                }
                self.accum.extend_from_slice(&scratch[..filled]);
                continue;
            }
            self.decode_block()?;
        }
    }
}

/// Encodes the Shadowsocks frame stream onto a TCP half.
pub struct FrameWriter<W = OwnedWriteHalf> {
    inner: W,
    key: SsKey,
    subkey: Option<Vec<u8>>,
    nonce: [u8; 12],
    out: Vec<u8>,
    /// Bytes accepted into `out` by a poll_write that returned Pending. The next call must only
    /// drain and report them, never seal the same plaintext again.
    pending: Option<usize>,
}

impl<W: AsyncWrite + Unpin> FrameWriter<W> {
    fn new(inner: W, key: SsKey) -> Self {
        Self {
            inner,
            key,
            subkey: None,
            nonce: [0u8; 12],
            out: Vec::new(),
            pending: None,
        }
    }

    /// Flushes queued ciphertext; returns Pending when the socket cannot take more.
    fn poll_drain(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        loop {
            if this.out.is_empty() {
                return Poll::Ready(Ok(()));
            }
            match Pin::new(&mut this.inner).poll_write(cx, &this.out) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "shadowsocks socket closed",
                    )))
                }
                Poll::Ready(Ok(n)) => {
                    this.out.drain(..n);
                }
            }
        }
    }

    fn encode(&mut self, data: &[u8]) -> io::Result<()> {
        if self.subkey.is_none() {
            let salt: Vec<u8> = (0..self.key.method().key_len())
                .map(|_| rand::random::<u8>())
                .collect();
            self.out.extend_from_slice(&salt);
            self.subkey = Some(self.key.subkey(&salt));
        }
        let subkey = self.subkey.clone().expect("initialised above");
        let len = (data.len() as u16).to_be_bytes();
        let sealed_len = seal(self.key.method(), &subkey, &self.nonce, &len)?;
        bump_nonce(&mut self.nonce);
        let sealed_body = seal(self.key.method(), &subkey, &self.nonce, data)?;
        bump_nonce(&mut self.nonce);
        self.out.extend_from_slice(&sealed_len);
        self.out.extend_from_slice(&sealed_body);
        Ok(())
    }
}

impl<W: AsyncWrite + Unpin> AsyncWrite for FrameWriter<W> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if !self.as_ref().get_ref().out.is_empty() {
            match self.as_mut().poll_drain(cx)? {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(()) => {
                    // The previous call already sealed these bytes; report them instead of
                    // falling through and sealing `buf` a second time.
                    if let Some(accepted) = self.pending.take() {
                        return Poll::Ready(Ok(accepted));
                    }
                }
            }
        }
        let take = buf.len().min(MAX_PAYLOAD);
        self.encode(&buf[..take])?;
        self.pending = Some(take);
        match self.as_mut().poll_drain(cx)? {
            Poll::Pending => Poll::Pending,
            Poll::Ready(()) => {
                self.pending = None;
                Poll::Ready(Ok(take))
            }
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.as_mut().poll_drain(cx)? {
            Poll::Pending => Poll::Pending,
            Poll::Ready(()) => Pin::new(&mut self.inner).poll_flush(cx),
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.as_mut().poll_drain(cx)? {
            Poll::Pending => Poll::Pending,
            Poll::Ready(()) => Pin::new(&mut self.inner).poll_shutdown(cx),
        }
    }
}

/// A Shadowsocks-wrapped duplex TCP stream (client or server side).
pub struct SsStream<R = OwnedReadHalf, W = OwnedWriteHalf> {
    reader: FrameReader<R>,
    writer: FrameWriter<W>,
}

impl SsStream {
    fn from_stream(stream: TcpStream, key: SsKey) -> Self {
        let (read_half, write_half) = stream.into_split();
        Self {
            reader: FrameReader::new(read_half, key.clone()),
            writer: FrameWriter::new(write_half, key),
        }
    }

    /// Client handshake: send salt + the target address as the first frame and flush it.
    pub async fn connect(stream: TcpStream, key: SsKey, target: &SocksAddr) -> io::Result<Self> {
        let mut this = Self::from_stream(stream, key);
        AsyncWriteExt::write_all(&mut this, &encode_target(target)).await?;
        AsyncWriteExt::flush(&mut this).await?;
        Ok(this)
    }

    /// Server handshake: read the exact target address bytes from the first frame, leaving any
    /// piggybacked 0-RTT payload in the reader's buffer for subsequent `read()` calls.
    pub async fn accept(stream: TcpStream, key: SsKey) -> io::Result<(Self, SocksAddr)> {
        let mut this = Self::from_stream(stream, key);
        let target = read_target_stream(&mut this).await?;
        Ok((this, target))
    }

    pub fn split(self) -> (FrameReader, FrameWriter) {
        (self.reader, self.writer)
    }
}

impl<R: AsyncRead + Unpin, W: AsyncWrite + Unpin> SsStream<R, W> {
    pub async fn connect_split(
        read_half: R,
        write_half: W,
        key: SsKey,
        target: &SocksAddr,
    ) -> io::Result<Self> {
        let mut this = Self {
            reader: FrameReader::new(read_half, key.clone()),
            writer: FrameWriter::new(write_half, key),
        };
        AsyncWriteExt::write_all(&mut this, &encode_target(target)).await?;
        AsyncWriteExt::flush(&mut this).await?;
        Ok(this)
    }
}

impl<R: AsyncRead + Unpin, W: AsyncWrite + Unpin> AsyncRead for SsStream<R, W> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.reader).poll_read(cx, buf)
    }
}

impl<R: AsyncRead + Unpin, W: AsyncWrite + Unpin> AsyncWrite for SsStream<R, W> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.writer).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.writer).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.writer).poll_shutdown(cx)
    }
}

/// SOCKS-style ATYP address bytes, the on-wire form Shadowsocks uses for its first frame.
pub fn encode_target(target: &SocksAddr) -> Vec<u8> {
    let mut buf = Vec::with_capacity(19);
    match target {
        SocksAddr::Ip(std::net::IpAddr::V4(ip), port) => {
            buf.push(1);
            buf.extend_from_slice(&ip.octets());
            buf.extend_from_slice(&port.to_be_bytes());
        }
        SocksAddr::Ip(std::net::IpAddr::V6(ip), port) => {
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

/// Reads the exact wire length of a SOCKS-style ATYP target from an `AsyncRead` without
/// over-reading into any piggybacked payload that follows in the same AEAD chunk.
async fn read_target_stream<R: AsyncRead + Unpin>(r: &mut R) -> io::Result<SocksAddr> {
    use tokio::io::AsyncReadExt;
    let mut atyp = [0u8; 1];
    r.read_exact(&mut atyp).await?;
    match atyp[0] {
        1 => {
            let mut rest = [0u8; 6];
            r.read_exact(&mut rest).await?;
            let ip = std::net::Ipv4Addr::new(rest[0], rest[1], rest[2], rest[3]);
            let port = u16::from_be_bytes([rest[4], rest[5]]);
            Ok(SocksAddr::Ip(ip.into(), port))
        }
        4 => {
            let mut rest = [0u8; 18];
            r.read_exact(&mut rest).await?;
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&rest[..16]);
            let port = u16::from_be_bytes([rest[16], rest[17]]);
            Ok(SocksAddr::Ip(std::net::Ipv6Addr::from(octets).into(), port))
        }
        3 => {
            let mut len_buf = [0u8; 1];
            r.read_exact(&mut len_buf).await?;
            let len = len_buf[0] as usize;
            let mut rest = vec![0u8; len + 2];
            r.read_exact(&mut rest).await?;
            let domain = String::from_utf8_lossy(&rest[..len]).into_owned();
            let port = u16::from_be_bytes([rest[len], rest[len + 1]]);
            Ok(SocksAddr::Domain(domain, port))
        }
        other => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unsupported ss address type {other}"),
        )),
    }
}

pub fn decode_target(buf: &[u8]) -> io::Result<SocksAddr> {
    let (atyp, rest) = buf
        .split_first()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "empty ss address"))?;
    match atyp {
        1 => {
            if rest.len() < 6 {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "short ss ipv4"));
            }
            let ip = std::net::Ipv4Addr::new(rest[0], rest[1], rest[2], rest[3]);
            let port = u16::from_be_bytes([rest[4], rest[5]]);
            Ok(SocksAddr::Ip(ip.into(), port))
        }
        4 => {
            if rest.len() < 18 {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "short ss ipv6"));
            }
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&rest[..16]);
            let port = u16::from_be_bytes([rest[16], rest[17]]);
            Ok(SocksAddr::Ip(std::net::Ipv6Addr::from(octets).into(), port))
        }
        3 => {
            let len = *rest
                .first()
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "short ss domain"))?
                as usize;
            if rest.len() < 1 + len + 2 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "short ss domain body",
                ));
            }
            let domain = String::from_utf8_lossy(&rest[1..1 + len]).into_owned();
            let port = u16::from_be_bytes([rest[1 + len], rest[2 + len]]);
            Ok(SocksAddr::Domain(domain, port))
        }
        other => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unsupported ss address type {other}"),
        )),
    }
}

/// Encodes a Shadowsocks UDP datagram: `salt || AEAD(subkey, nonce=0, target || payload)`.
pub fn encode_udp_datagram(key: &SsKey, target: &SocksAddr, payload: &[u8]) -> io::Result<Vec<u8>> {
    let salt_len = key.method().key_len();
    let mut salt = vec![0u8; salt_len];
    rand::thread_rng().fill_bytes(&mut salt);
    let subkey = key.subkey(&salt);
    let mut plain = encode_target(target);
    plain.extend_from_slice(payload);
    let nonce = [0u8; 12];
    let cipher = seal(key.method(), &subkey, &nonce, &plain)?;
    let mut out = Vec::with_capacity(salt.len() + cipher.len());
    out.extend_from_slice(&salt);
    out.extend_from_slice(&cipher);
    Ok(out)
}

/// Decodes a Shadowsocks UDP datagram, returning its target and payload.
pub fn decode_udp_datagram(key: &SsKey, datagram: &[u8]) -> io::Result<(SocksAddr, Vec<u8>)> {
    let salt_len = key.method().key_len();
    if datagram.len() < salt_len + TAG_LEN {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "short shadowsocks udp datagram",
        ));
    }
    let (salt, cipher) = datagram.split_at(salt_len);
    let subkey = key.subkey(salt);
    let nonce = [0u8; 12];
    let plain = open(key.method(), &subkey, &nonce, cipher)?;
    let target = decode_target(&plain)?;
    // decode_target consumed only the address; recover the payload offset by re-encoding.
    let addr_len = encode_target(&target).len();
    if plain.len() < addr_len {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "shadowsocks udp missing payload",
        ));
    }
    Ok((target, plain[addr_len..].to_vec()))
}

/// Shadowsocks UDP session backed by an unconnected socket to the server. Each datagram is
/// independently salted and AEAD-sealed with the shared key.
pub struct SsUdpSession {
    socket: tokio::net::UdpSocket,
    server: SocketAddr,
    key: Arc<SsKey>,
}

impl SsUdpSession {
    pub async fn connect(server: SocketAddr, key: Arc<SsKey>) -> io::Result<Self> {
        let bind = match server {
            SocketAddr::V4(_) => SocketAddr::from(([0, 0, 0, 0], 0)),
            SocketAddr::V6(_) => SocketAddr::from(([0, 0, 0, 0, 0, 0, 0, 0], 0)),
        };
        let socket = tokio::net::UdpSocket::bind(bind).await?;
        Ok(Self {
            socket,
            server,
            key,
        })
    }
}

#[async_trait]
impl OutboundUdp for SsUdpSession {
    async fn send_to(&self, data: &[u8], target: &SocksAddr) -> Result<(), OutboundError> {
        let datagram = encode_udp_datagram(&self.key, target, data).map_err(OutboundError::Io)?;
        self.socket.send_to(&datagram, self.server).await?;
        Ok(())
    }

    async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, SocksAddr), OutboundError> {
        let mut wire = vec![0u8; 64 * 1024];
        let (n, _from) = self.socket.recv_from(&mut wire).await?;
        let (target, payload) =
            decode_udp_datagram(&self.key, &wire[..n]).map_err(OutboundError::Io)?;
        let take = buf.len().min(payload.len());
        buf[..take].copy_from_slice(&payload[..take]);
        Ok((take, target))
    }
}

pub struct ShadowsocksOutbound {
    tag: String,
    server: SocksAddr,
    key: Arc<SsKey>,
    dialer: Arc<dyn Dialer>,
    timeout: Duration,
    plugin: Option<crate::sip003::Sip003Plugin>,
    resolver: Option<Arc<dyn DomainResolver>>,
}

impl ShadowsocksOutbound {
    pub fn new(
        tag: impl Into<String>,
        server: SocksAddr,
        password: &str,
        method: SsMethod,
    ) -> Self {
        Self {
            tag: tag.into(),
            server,
            key: Arc::new(SsKey::new(password, method)),
            dialer: DirectDialer::new("ss-out", Duration::from_secs(10)),
            timeout: Duration::from_secs(10),
            plugin: None,
            resolver: None,
        }
    }

    /// Scopes this outbound's own server-domain resolution to the proxy-server nameserver.
    pub fn with_resolver(mut self, resolver: Option<Arc<dyn DomainResolver>>) -> Self {
        self.resolver = resolver.clone();
        match resolver {
            Some(resolver) => {
                self.dialer = DirectDialer::new_with_resolver("ss-out", self.timeout, resolver);
            }
            // No profile nameserver: fail closed instead of leaking the node domain to the
            // system resolver (cross-profile leakage / possible proxy loop).
            None => {
                self.dialer = DirectDialer::new_strict("ss-out", self.timeout);
            }
        }
        self
    }

    pub fn with_plugin(mut self, plugin: Option<crate::sip003::Sip003Plugin>) -> Self {
        self.plugin = plugin;
        self
    }
}

#[async_trait]
impl Outbound for ShadowsocksOutbound {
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
                OutboundError::Io(io::Error::new(io::ErrorKind::TimedOut, "ss dial timeout"))
            })?
            .map_err(OutboundError::Io)?;
        let socks_target = match (&target.addr, &target.domain) {
            (_, Some(domain)) => SocksAddr::Domain(domain.clone(), target.port),
            (Some(addr), None) => SocksAddr::Ip(addr.ip(), target.port),
            (None, None) => {
                return Err(OutboundError::Invalid(
                    "ss outbound needs a destination".into(),
                ))
            }
        };
        if let Some(plugin) = &self.plugin {
            let wrapped = plugin
                .wrap(Box::new(stream), &self.server.host_string())
                .await?;
            let (read_half, write_half) = tokio::io::split(wrapped);
            let ss =
                SsStream::connect_split(read_half, write_half, (*self.key).clone(), &socks_target)
                    .await
                    .map_err(OutboundError::Io)?;
            return Ok(Box::new(ss));
        }
        let stream = SsStream::connect(stream, (*self.key).clone(), &socks_target)
            .await
            .map_err(OutboundError::Io)?;
        Ok(Box::new(stream))
    }

    async fn connect_udp_session(&self) -> Result<Box<dyn OutboundUdp>, OutboundError> {
        let server =
            crate::outbound::resolve_server_scoped(&self.server, self.resolver.as_ref()).await?;
        let session = SsUdpSession::connect(server, self.key.clone())
            .await
            .map_err(OutboundError::Io)?;
        Ok(Box::new(session))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn accept_preserves_piggybacked_payload_in_first_chunk() {
        let key = SsKey::new("secret", SsMethod::Aes128Gcm);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let client_key = key.clone();
        let client_task = tokio::spawn(async move {
            let stream = TcpStream::connect(addr).await.unwrap();
            let mut ss = SsStream::from_stream(stream, client_key);
            let target = SocksAddr::Domain("example.com".into(), 80);
            let mut combined = encode_target(&target);
            combined.extend_from_slice(b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n");
            ss.write_all(&combined).await.unwrap();
            ss.shutdown().await.unwrap();
        });

        let (server_stream, _) = listener.accept().await.unwrap();
        let (mut ss, target) = SsStream::accept(server_stream, key).await.unwrap();
        assert_eq!(target, SocksAddr::Domain("example.com".into(), 80));
        let mut payload = Vec::new();
        ss.read_to_end(&mut payload).await.unwrap();
        assert_eq!(payload, b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n");
        client_task.await.unwrap();
    }
}
