//! Shadowsocks-2022 (SIP022) native implementation:
//! `2022-blake3-aes-128-gcm`, `2022-blake3-aes-256-gcm`, `2022-blake3-chacha20-poly1305`.
//!
//! TCP stream layout (SIP022):
//! - Client -> Server: `[salt][AEAD(fixed_hdr, n=0)][AEAD(var_hdr, n=1)][len(n=2)][payload(n=3)]...`
//! - Server -> Client: `[salt][AEAD(fixed_resp, n=0)][AEAD(first_payload, n=1)][len(n=2)]...`
//! - Subkey: `blake3::derive_key("shadowsocks 2022 session subkey", &[psk, salt].concat())[..key_len]`
//!
//! UDP datagram layout (SIP022):
//! - AES-128/256-GCM: `[AES-ECB(psk, session_id(8)||packet_id(8))][AEAD(subkey, nonce=header[4..16], body)]`
//! - ChaCha20-Poly1305: `[nonce(24)][XChaCha20-Poly1305(psk, nonce, [session_id(8)||packet_id(8)||body])]`

use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aes::cipher::{BlockDecrypt, BlockEncrypt, KeyInit as AesInit};
use aes::{Aes128, Aes256};
use aes_gcm::aead::Aead;
use aes_gcm::{Aes128Gcm, Aes256Gcm};
use anovex_common::addr::SocksAddr;
use anovex_common::dial::{Dialer, DirectDialer, DomainResolver};
use anovex_route::outbound::{
    Outbound, OutboundError, OutboundKind, OutboundStream, OutboundTarget, OutboundUdp,
};
use async_trait::async_trait;
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use chacha20poly1305::{ChaCha20Poly1305, XChaCha20Poly1305};
use rand::RngCore;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf, ReadHalf, WriteHalf};
use tokio::net::UdpSocket;

use crate::shadow::{decode_target, encode_target};

const TAG_LEN: usize = 16;
const MAX_PAYLOAD: usize = 0xFFFF;
const MAX_TIME_SKEW_SECS: u64 = 30;
const TYPE_CLIENT_STREAM: u8 = 0;
const TYPE_SERVER_STREAM: u8 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ss2022Method {
    Aes128Gcm,
    Aes256Gcm,
    ChaCha20Poly1305,
}

impl Ss2022Method {
    pub fn parse(name: &str) -> Option<Self> {
        match name {
            "2022-blake3-aes-128-gcm" => Some(Self::Aes128Gcm),
            "2022-blake3-aes-256-gcm" => Some(Self::Aes256Gcm),
            "2022-blake3-chacha20-poly1305" => Some(Self::ChaCha20Poly1305),
            _ => None,
        }
    }

    pub fn key_len(self) -> usize {
        match self {
            Self::Aes128Gcm => 16,
            Self::Aes256Gcm | Self::ChaCha20Poly1305 => 32,
        }
    }
}

#[derive(Clone)]
pub struct Ss2022Key {
    method: Ss2022Method,
    psk: Vec<u8>,
}

impl std::fmt::Debug for Ss2022Key {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Ss2022Key")
            .field("method", &self.method)
            .finish_non_exhaustive()
    }
}

impl Ss2022Key {
    pub fn parse(password: &str, method: Ss2022Method) -> io::Result<Self> {
        // Multi-user keys use `iPSK:uPSK`; use the last segment as the client/effective PSK.
        let part = password.rsplit(':').next().unwrap_or(password).trim();
        let psk = B64
            .decode(part)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("ss2022 psk: {e}")))?;
        if psk.len() != method.key_len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "ss2022 psk length {} != expected {}",
                    psk.len(),
                    method.key_len()
                ),
            ));
        }
        Ok(Self { method, psk })
    }

    fn subkey(&self, salt: &[u8]) -> Vec<u8> {
        let mut input = Vec::with_capacity(self.psk.len() + salt.len());
        input.extend_from_slice(&self.psk);
        input.extend_from_slice(salt);
        let derived = blake3::derive_key("shadowsocks 2022 session subkey", &input);
        derived[..self.method.key_len()].to_vec()
    }
}

fn unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn check_timestamp(ts: u64) -> io::Result<()> {
    let now = unix_secs();
    if now.abs_diff(ts) > MAX_TIME_SKEW_SECS {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "ss2022 timestamp skew too large",
        ));
    }
    Ok(())
}

fn counter_nonce(counter: u64) -> [u8; 12] {
    let mut nonce = [0u8; 12];
    nonce[..8].copy_from_slice(&counter.to_le_bytes());
    nonce
}

fn seal_aead(
    method: Ss2022Method,
    key: &[u8],
    nonce: &[u8; 12],
    plain: &[u8],
) -> io::Result<Vec<u8>> {
    match method {
        Ss2022Method::Aes128Gcm => Aes128Gcm::new_from_slice(key)
            .map_err(|_| io::Error::other("ss2022 key"))?
            .encrypt(nonce.into(), plain)
            .map_err(|_| io::Error::other("ss2022 seal")),
        Ss2022Method::Aes256Gcm => Aes256Gcm::new_from_slice(key)
            .map_err(|_| io::Error::other("ss2022 key"))?
            .encrypt(nonce.into(), plain)
            .map_err(|_| io::Error::other("ss2022 seal")),
        Ss2022Method::ChaCha20Poly1305 => ChaCha20Poly1305::new_from_slice(key)
            .map_err(|_| io::Error::other("ss2022 key"))?
            .encrypt(nonce.into(), plain)
            .map_err(|_| io::Error::other("ss2022 seal")),
    }
}

fn open_aead(
    method: Ss2022Method,
    key: &[u8],
    nonce: &[u8; 12],
    cipher: &[u8],
) -> io::Result<Vec<u8>> {
    match method {
        Ss2022Method::Aes128Gcm => Aes128Gcm::new_from_slice(key)
            .map_err(|_| io::Error::other("ss2022 key"))?
            .decrypt(nonce.into(), cipher)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "ss2022 auth failed")),
        Ss2022Method::Aes256Gcm => Aes256Gcm::new_from_slice(key)
            .map_err(|_| io::Error::other("ss2022 key"))?
            .decrypt(nonce.into(), cipher)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "ss2022 auth failed")),
        Ss2022Method::ChaCha20Poly1305 => ChaCha20Poly1305::new_from_slice(key)
            .map_err(|_| io::Error::other("ss2022 key"))?
            .decrypt(nonce.into(), cipher)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "ss2022 auth failed")),
    }
}

fn ecb_encrypt(method: Ss2022Method, psk: &[u8], block: &mut [u8; 16]) -> io::Result<()> {
    let mut b = aes::Block::from(*block);
    match method {
        Ss2022Method::Aes128Gcm => {
            Aes128::new_from_slice(psk)
                .map_err(|_| io::Error::other("ss2022 ecb key"))?
                .encrypt_block(&mut b);
        }
        Ss2022Method::Aes256Gcm => {
            Aes256::new_from_slice(psk)
                .map_err(|_| io::Error::other("ss2022 ecb key"))?
                .encrypt_block(&mut b);
        }
        Ss2022Method::ChaCha20Poly1305 => unreachable!(),
    }
    block.copy_from_slice(&b);
    Ok(())
}

fn ecb_decrypt(method: Ss2022Method, psk: &[u8], block: &mut [u8; 16]) -> io::Result<()> {
    let mut b = aes::Block::from(*block);
    match method {
        Ss2022Method::Aes128Gcm => {
            Aes128::new_from_slice(psk)
                .map_err(|_| io::Error::other("ss2022 ecb key"))?
                .decrypt_block(&mut b);
        }
        Ss2022Method::Aes256Gcm => {
            Aes256::new_from_slice(psk)
                .map_err(|_| io::Error::other("ss2022 ecb key"))?
                .decrypt_block(&mut b);
        }
        Ss2022Method::ChaCha20Poly1305 => unreachable!(),
    }
    block.copy_from_slice(&b);
    Ok(())
}

fn target_wire_len(buf: &[u8]) -> io::Result<usize> {
    let atyp = *buf
        .first()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "empty ss2022 addr"))?;
    match atyp {
        1 => Ok(1 + 4 + 2),
        4 => Ok(1 + 16 + 2),
        3 => {
            let len = *buf
                .get(1)
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "short ss2022 domain"))?
                as usize;
            Ok(1 + 1 + len + 2)
        }
        other => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unsupported ss2022 atyp {other}"),
        )),
    }
}

// ---------------------------------------------------------------------------
// TCP stream (generic over AsyncRead + AsyncWrite)
// ---------------------------------------------------------------------------

enum ReadPhase {
    NeedServerHeader {
        expected_client_salt: Vec<u8>,
        buf: Vec<u8>,
        need: usize,
        stage: u8,
        subkey: Vec<u8>,
    },
    NeedLen {
        buf: [u8; 2 + TAG_LEN],
        filled: usize,
    },
    NeedPayload {
        buf: Vec<u8>,
        filled: usize,
    },
    Eof,
}

pub struct Ss2022Reader<S> {
    inner: ReadHalf<S>,
    key: Ss2022Key,
    subkey: Vec<u8>,
    counter: u64,
    phase: ReadPhase,
    pending: Vec<u8>,
    pos: usize,
}

impl<S: AsyncRead + Unpin> Ss2022Reader<S> {
    fn for_client(inner: ReadHalf<S>, key: Ss2022Key, client_salt: Vec<u8>) -> Self {
        let salt_len = key.method.key_len();
        Self {
            inner,
            key,
            subkey: Vec::new(),
            counter: 0,
            phase: ReadPhase::NeedServerHeader {
                expected_client_salt: client_salt,
                buf: vec![0u8; salt_len],
                need: salt_len,
                stage: 0,
                subkey: Vec::new(),
            },
            pending: Vec::new(),
            pos: 0,
        }
    }

    fn for_server(
        inner: ReadHalf<S>,
        key: Ss2022Key,
        req_subkey: Vec<u8>,
        initial: Vec<u8>,
    ) -> Self {
        Self {
            inner,
            key,
            subkey: req_subkey,
            counter: 2,
            phase: ReadPhase::NeedLen {
                buf: [0u8; 2 + TAG_LEN],
                filled: 0,
            },
            pending: initial,
            pos: 0,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Ss2022Reader<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        loop {
            if this.pos < this.pending.len() {
                let take = (this.pending.len() - this.pos).min(out.remaining());
                out.put_slice(&this.pending[this.pos..this.pos + take]);
                this.pos += take;
                if this.pos == this.pending.len() {
                    this.pending.clear();
                    this.pos = 0;
                }
                return Poll::Ready(Ok(()));
            }
            match &mut this.phase {
                ReadPhase::Eof => return Poll::Ready(Ok(())),
                ReadPhase::NeedServerHeader {
                    expected_client_salt,
                    buf,
                    need,
                    stage,
                    subkey,
                } => {
                    let total = buf.len();
                    while *need > 0 {
                        let start = total - *need;
                        let mut rb = ReadBuf::new(&mut buf[start..]);
                        match Pin::new(&mut this.inner).poll_read(cx, &mut rb)? {
                            Poll::Pending => return Poll::Pending,
                            Poll::Ready(()) => {}
                        }
                        let n = rb.filled().len();
                        if n == 0 {
                            this.phase = ReadPhase::Eof;
                            return Poll::Ready(Ok(()));
                        }
                        *need -= n;
                    }
                    match *stage {
                        0 => {
                            *subkey = this.key.subkey(buf);
                            let salt_len = this.key.method.key_len();
                            let fixed_len = 1 + 8 + salt_len + 2 + TAG_LEN;
                            *buf = vec![0u8; fixed_len];
                            *need = fixed_len;
                            *stage = 1;
                        }
                        1 => {
                            let plain = open_aead(this.key.method, subkey, &counter_nonce(0), buf)?;
                            let salt_len = this.key.method.key_len();
                            if plain.len() != 1 + 8 + salt_len + 2 || plain[0] != TYPE_SERVER_STREAM
                            {
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    "ss2022 bad server fixed header",
                                )));
                            }
                            let ts = u64::from_be_bytes(plain[1..9].try_into().unwrap());
                            check_timestamp(ts)?;
                            if &plain[9..9 + salt_len] != expected_client_salt.as_slice() {
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    "ss2022 server salt mismatch",
                                )));
                            }
                            let plen = u16::from_be_bytes(
                                plain[9 + salt_len..11 + salt_len].try_into().unwrap(),
                            ) as usize;
                            if plen == 0 {
                                this.subkey = std::mem::take(subkey);
                                this.counter = 1;
                                this.phase = ReadPhase::NeedLen {
                                    buf: [0u8; 2 + TAG_LEN],
                                    filled: 0,
                                };
                            } else {
                                *buf = vec![0u8; plen + TAG_LEN];
                                *need = plen + TAG_LEN;
                                *stage = 2;
                            }
                        }
                        _ => {
                            let plain = open_aead(this.key.method, subkey, &counter_nonce(1), buf)?;
                            this.pending = plain;
                            this.pos = 0;
                            this.subkey = std::mem::take(subkey);
                            this.counter = 2;
                            this.phase = ReadPhase::NeedLen {
                                buf: [0u8; 2 + TAG_LEN],
                                filled: 0,
                            };
                        }
                    }
                }
                ReadPhase::NeedLen { buf, filled } => {
                    while *filled < buf.len() {
                        let mut rb = ReadBuf::new(&mut buf[*filled..]);
                        match Pin::new(&mut this.inner).poll_read(cx, &mut rb)? {
                            Poll::Pending => return Poll::Pending,
                            Poll::Ready(()) => {}
                        }
                        let n = rb.filled().len();
                        if n == 0 {
                            if *filled == 0 {
                                this.phase = ReadPhase::Eof;
                                return Poll::Ready(Ok(()));
                            }
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "ss2022 truncated len",
                            )));
                        }
                        *filled += n;
                    }
                    let len_plain = open_aead(
                        this.key.method,
                        &this.subkey,
                        &counter_nonce(this.counter),
                        buf,
                    )?;
                    this.counter = this.counter.wrapping_add(1);
                    let len = u16::from_be_bytes([len_plain[0], len_plain[1]]) as usize;
                    if len == 0 {
                        this.phase = ReadPhase::Eof;
                        return Poll::Ready(Ok(()));
                    }
                    this.phase = ReadPhase::NeedPayload {
                        buf: vec![0u8; len + TAG_LEN],
                        filled: 0,
                    };
                }
                ReadPhase::NeedPayload { buf, filled } => {
                    while *filled < buf.len() {
                        let mut rb = ReadBuf::new(&mut buf[*filled..]);
                        match Pin::new(&mut this.inner).poll_read(cx, &mut rb)? {
                            Poll::Pending => return Poll::Pending,
                            Poll::Ready(()) => {}
                        }
                        let n = rb.filled().len();
                        if n == 0 {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "ss2022 truncated payload",
                            )));
                        }
                        *filled += n;
                    }
                    let plain = open_aead(
                        this.key.method,
                        &this.subkey,
                        &counter_nonce(this.counter),
                        buf,
                    )?;
                    this.counter = this.counter.wrapping_add(1);
                    this.pending = plain;
                    this.pos = 0;
                    this.phase = ReadPhase::NeedLen {
                        buf: [0u8; 2 + TAG_LEN],
                        filled: 0,
                    };
                }
            }
        }
    }
}

pub struct Ss2022Writer<S> {
    inner: WriteHalf<S>,
    key: Ss2022Key,
    subkey: Vec<u8>,
    counter: u64,
    pending_server_client_salt: Option<Vec<u8>>,
    out: Vec<u8>,
    /// Bytes accepted by a poll_write that returned Pending; the retry must only drain them.
    pending: Option<usize>,
}

impl<S: AsyncWrite + Unpin> Ss2022Writer<S> {
    fn for_client(inner: WriteHalf<S>, key: Ss2022Key, req_subkey: Vec<u8>) -> Self {
        Self {
            inner,
            key,
            subkey: req_subkey,
            counter: 2,
            pending_server_client_salt: None,
            out: Vec::new(),
            pending: None,
        }
    }

    fn for_server(inner: WriteHalf<S>, key: Ss2022Key, client_salt: Vec<u8>) -> Self {
        Self {
            inner,
            key,
            subkey: Vec::new(),
            counter: 0,
            pending_server_client_salt: Some(client_salt),
            out: Vec::new(),
            pending: None,
        }
    }

    fn ensure_server_header(&mut self, first_payload: &[u8]) -> io::Result<bool> {
        let Some(client_salt) = self.pending_server_client_salt.take() else {
            return Ok(false);
        };
        let salt_len = self.key.method.key_len();
        let mut server_salt = vec![0u8; salt_len];
        rand::thread_rng().fill_bytes(&mut server_salt);
        let subkey = self.key.subkey(&server_salt);

        let mut fixed = Vec::with_capacity(1 + 8 + salt_len + 2);
        fixed.push(TYPE_SERVER_STREAM);
        fixed.extend_from_slice(&unix_secs().to_be_bytes());
        fixed.extend_from_slice(&client_salt);
        fixed.extend_from_slice(&(first_payload.len() as u16).to_be_bytes());
        let sealed_fixed = seal_aead(self.key.method, &subkey, &counter_nonce(0), &fixed)?;

        self.out.extend_from_slice(&server_salt);
        self.out.extend_from_slice(&sealed_fixed);
        if first_payload.is_empty() {
            self.counter = 1;
        } else {
            let sealed_first =
                seal_aead(self.key.method, &subkey, &counter_nonce(1), first_payload)?;
            self.out.extend_from_slice(&sealed_first);
            self.counter = 2;
        }
        self.subkey = subkey;
        Ok(true)
    }

    fn poll_drain(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        while !this.out.is_empty() {
            match Pin::new(&mut this.inner).poll_write(cx, &this.out) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "ss2022 closed",
                    )))
                }
                Poll::Ready(Ok(n)) => {
                    this.out.drain(..n);
                }
            }
        }
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Ss2022Writer<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if !self.out.is_empty() {
            match self.as_mut().poll_drain(cx)? {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(()) => {
                    if let Some(accepted) = self.pending.take() {
                        return Poll::Ready(Ok(accepted));
                    }
                }
            }
        }
        let take = buf.len().min(MAX_PAYLOAD);
        let this = self.as_mut().get_mut();
        if !this.ensure_server_header(&buf[..take])? {
            let sealed_len = seal_aead(
                this.key.method,
                &this.subkey,
                &counter_nonce(this.counter),
                &(take as u16).to_be_bytes(),
            )?;
            this.counter = this.counter.wrapping_add(1);
            let sealed_body = seal_aead(
                this.key.method,
                &this.subkey,
                &counter_nonce(this.counter),
                &buf[..take],
            )?;
            this.counter = this.counter.wrapping_add(1);
            this.out.extend_from_slice(&sealed_len);
            this.out.extend_from_slice(&sealed_body);
        }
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
            Poll::Pending => return Poll::Pending,
            Poll::Ready(()) => {}
        }
        let _ = self.as_mut().get_mut().ensure_server_header(&[]);
        match self.as_mut().poll_drain(cx)? {
            Poll::Pending => Poll::Pending,
            Poll::Ready(()) => Pin::new(&mut self.inner).poll_flush(cx),
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let _ = self.as_mut().get_mut().ensure_server_header(&[]);
        match self.as_mut().poll_drain(cx)? {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(()) => {}
        }
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

pub struct Ss2022Stream<S> {
    reader: Ss2022Reader<S>,
    writer: Ss2022Writer<S>,
}

impl<S: AsyncRead + AsyncWrite + Unpin + Send> Ss2022Stream<S> {
    pub async fn connect(mut stream: S, key: Ss2022Key, target: &SocksAddr) -> io::Result<Self> {
        let salt_len = key.method.key_len();
        let mut client_salt = vec![0u8; salt_len];
        rand::thread_rng().fill_bytes(&mut client_salt);
        let subkey = key.subkey(&client_salt);

        // SIP022: the request's variable-length header MUST carry either initial payload or
        // non-zero padding. This stream sends application data later, so add 1..=900 random
        // padding bytes; otherwise compliant servers (shadowsocks-rust, sing-box) reject it
        // with "no payload in first data chunk, and padding is 0".
        let mut var_hdr = encode_target(target);
        let pad_len: u16 = {
            use rand::Rng;
            rand::thread_rng().gen_range(1..=900)
        };
        var_hdr.extend_from_slice(&pad_len.to_be_bytes());
        let mut padding = vec![0u8; pad_len as usize];
        rand::thread_rng().fill_bytes(&mut padding);
        var_hdr.extend_from_slice(&padding);

        let mut fixed = Vec::with_capacity(11);
        fixed.push(TYPE_CLIENT_STREAM);
        fixed.extend_from_slice(&unix_secs().to_be_bytes());
        fixed.extend_from_slice(&(var_hdr.len() as u16).to_be_bytes());

        let sealed_fixed = seal_aead(key.method, &subkey, &counter_nonce(0), &fixed)?;
        let sealed_var = seal_aead(key.method, &subkey, &counter_nonce(1), &var_hdr)?;

        // SIP022 §3.1: salt + fixed header + variable header are written in a single call so
        // the first flight length stays indistinguishable from random padding.
        let mut first =
            Vec::with_capacity(client_salt.len() + sealed_fixed.len() + sealed_var.len());
        first.extend_from_slice(&client_salt);
        first.extend_from_slice(&sealed_fixed);
        first.extend_from_slice(&sealed_var);
        stream.write_all(&first).await?;
        stream.flush().await?;

        let (read_half, write_half) = tokio::io::split(stream);
        Ok(Self {
            reader: Ss2022Reader::for_client(read_half, key.clone(), client_salt),
            writer: Ss2022Writer::for_client(write_half, key, subkey),
        })
    }

    pub async fn accept(mut stream: S, key: Ss2022Key) -> io::Result<(Self, SocksAddr)> {
        let salt_len = key.method.key_len();
        let mut client_salt = vec![0u8; salt_len];
        stream.read_exact(&mut client_salt).await?;
        let subkey = key.subkey(&client_salt);

        let mut sealed_fixed = vec![0u8; 11 + TAG_LEN];
        stream.read_exact(&mut sealed_fixed).await?;
        let fixed = open_aead(key.method, &subkey, &counter_nonce(0), &sealed_fixed)?;
        if fixed.len() != 11 || fixed[0] != TYPE_CLIENT_STREAM {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "ss2022 bad client fixed header",
            ));
        }
        let ts = u64::from_be_bytes(fixed[1..9].try_into().unwrap());
        check_timestamp(ts)?;
        let var_len = u16::from_be_bytes(fixed[9..11].try_into().unwrap()) as usize;

        let mut sealed_var = vec![0u8; var_len + TAG_LEN];
        stream.read_exact(&mut sealed_var).await?;
        let var_hdr = open_aead(key.method, &subkey, &counter_nonce(1), &sealed_var)?;
        let addr_len = target_wire_len(&var_hdr)?;
        // `addr_len` is derived from the peer's own atyp/domain-length bytes, so it can exceed
        // the plaintext that was actually opened. The `+ 2` padding-length check below is one
        // statement too late to protect this slice.
        if var_hdr.len() < addr_len {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "ss2022 variable header shorter than its declared address",
            ));
        }
        let target = decode_target(&var_hdr[..addr_len])?;
        if var_hdr.len() < addr_len + 2 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "ss2022 missing padding len",
            ));
        }
        let pad_len = u16::from_be_bytes([var_hdr[addr_len], var_hdr[addr_len + 1]]) as usize;
        let payload_start = addr_len + 2 + pad_len;
        if var_hdr.len() < payload_start {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "ss2022 truncated padding",
            ));
        }
        let initial = var_hdr[payload_start..].to_vec();
        let (read_half, write_half) = tokio::io::split(stream);
        Ok((
            Self {
                reader: Ss2022Reader::for_server(read_half, key.clone(), subkey, initial),
                writer: Ss2022Writer::for_server(write_half, key, client_salt),
            },
            target,
        ))
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Ss2022Stream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.reader).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Ss2022Stream<S> {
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

// ---------------------------------------------------------------------------
// UDP datagrams (SIP022)
// ---------------------------------------------------------------------------

pub fn encode_udp_2022(
    key: &Ss2022Key,
    session_id: u64,
    packet_id: u64,
    target: &SocksAddr,
    payload: &[u8],
) -> io::Result<Vec<u8>> {
    let mut body = Vec::with_capacity(32 + payload.len());
    body.push(TYPE_CLIENT_STREAM);
    body.extend_from_slice(&unix_secs().to_be_bytes());
    body.extend_from_slice(&0u16.to_be_bytes()); // pad_len
    body.extend_from_slice(&encode_target(target));
    body.extend_from_slice(payload);

    if key.method == Ss2022Method::ChaCha20Poly1305 {
        let mut nonce = [0u8; 24];
        rand::thread_rng().fill_bytes(&mut nonce);
        let mut plain = Vec::with_capacity(16 + body.len());
        plain.extend_from_slice(&session_id.to_be_bytes());
        plain.extend_from_slice(&packet_id.to_be_bytes());
        plain.extend_from_slice(&body);
        let cipher = XChaCha20Poly1305::new_from_slice(&key.psk)
            .map_err(|_| io::Error::other("ss2022 xchacha key"))?;
        let sealed = cipher
            .encrypt(&nonce.into(), plain.as_slice())
            .map_err(|_| io::Error::other("ss2022 udp seal"))?;
        let mut out = Vec::with_capacity(24 + sealed.len());
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&sealed);
        return Ok(out);
    }

    let mut header = [0u8; 16];
    header[..8].copy_from_slice(&session_id.to_be_bytes());
    header[8..16].copy_from_slice(&packet_id.to_be_bytes());
    let nonce: [u8; 12] = header[4..16].try_into().unwrap();
    let subkey = key.subkey(&header[..8]);
    let sealed = seal_aead(key.method, &subkey, &nonce, &body)?;
    ecb_encrypt(key.method, &key.psk, &mut header)?;
    let mut out = Vec::with_capacity(16 + sealed.len());
    out.extend_from_slice(&header);
    out.extend_from_slice(&sealed);
    Ok(out)
}

pub fn decode_udp_2022(
    key: &Ss2022Key,
    packet: &[u8],
) -> io::Result<(u64, u64, SocksAddr, Vec<u8>)> {
    let (session_id, packet_id, body) = if key.method == Ss2022Method::ChaCha20Poly1305 {
        if packet.len() < 24 + 16 + TAG_LEN {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "short ss2022 udp",
            ));
        }
        let nonce: [u8; 24] = packet[..24].try_into().unwrap();
        let cipher = XChaCha20Poly1305::new_from_slice(&key.psk)
            .map_err(|_| io::Error::other("ss2022 xchacha key"))?;
        let plain = cipher
            .decrypt(&nonce.into(), &packet[24..])
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "ss2022 udp auth"))?;
        let sid = u64::from_be_bytes(plain[..8].try_into().unwrap());
        let pid = u64::from_be_bytes(plain[8..16].try_into().unwrap());
        (sid, pid, plain[16..].to_vec())
    } else {
        if packet.len() < 16 + TAG_LEN {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "short ss2022 udp",
            ));
        }
        let mut header: [u8; 16] = packet[..16].try_into().unwrap();
        ecb_decrypt(key.method, &key.psk, &mut header)?;
        let sid = u64::from_be_bytes(header[..8].try_into().unwrap());
        let pid = u64::from_be_bytes(header[8..16].try_into().unwrap());
        let nonce: [u8; 12] = header[4..16].try_into().unwrap();
        let subkey = key.subkey(&header[..8]);
        let body = open_aead(key.method, &subkey, &nonce, &packet[16..])?;
        (sid, pid, body)
    };

    let (target, payload) = decode_udp_body(&body, false)?;
    Ok((session_id, packet_id, target, payload))
}

/// Decodes a server→client datagram. Its body layout differs from the client→server one:
/// `type(1) | timestamp(8) | client_session_id(8) | padding_len(2) | padding | addr | payload`.
pub fn decode_udp_2022_response(
    key: &Ss2022Key,
    packet: &[u8],
) -> io::Result<(u64, u64, SocksAddr, Vec<u8>)> {
    let (session_id, packet_id, body) = decrypt_udp_envelope(key, packet)?;
    let (target, payload) = decode_udp_body(&body, true)?;
    Ok((session_id, packet_id, target, payload))
}

fn decode_udp_body(body: &[u8], from_server: bool) -> io::Result<(SocksAddr, Vec<u8>)> {
    let (pad_index, addr_start_base) = if from_server {
        // type(1) ts(8) client_session_id(8) pad_len(2)
        (17usize, 19usize)
    } else {
        // type(1) ts(8) pad_len(2)
        (9usize, 11usize)
    };
    if body.len() < addr_start_base {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "short ss2022 udp body",
        ));
    }
    let ts = u64::from_be_bytes(body[1..9].try_into().unwrap());
    check_timestamp(ts)?;
    let pad_len = u16::from_be_bytes([body[pad_index], body[pad_index + 1]]) as usize;
    let addr_start = addr_start_base + pad_len;
    if body.len() <= addr_start {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "short ss2022 udp addr",
        ));
    }
    let addr_len = target_wire_len(&body[addr_start..])?;
    if addr_start + addr_len > body.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "truncated ss2022 udp addr",
        ));
    }
    let target = decode_target(&body[addr_start..addr_start + addr_len])?;
    let payload = body[addr_start + addr_len..].to_vec();
    Ok((target, payload))
}

fn decrypt_udp_envelope(key: &Ss2022Key, packet: &[u8]) -> io::Result<(u64, u64, Vec<u8>)> {
    if key.method == Ss2022Method::ChaCha20Poly1305 {
        if packet.len() < 24 + 16 + TAG_LEN {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "short ss2022 udp",
            ));
        }
        let nonce: [u8; 24] = packet[..24].try_into().unwrap();
        let cipher = XChaCha20Poly1305::new_from_slice(&key.psk)
            .map_err(|_| io::Error::other("ss2022 xchacha key"))?;
        let plain = cipher
            .decrypt(&nonce.into(), &packet[24..])
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "ss2022 udp auth"))?;
        let sid = u64::from_be_bytes(plain[..8].try_into().unwrap());
        let pid = u64::from_be_bytes(plain[8..16].try_into().unwrap());
        Ok((sid, pid, plain[16..].to_vec()))
    } else {
        if packet.len() < 16 + TAG_LEN {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "short ss2022 udp",
            ));
        }
        let mut header: [u8; 16] = packet[..16].try_into().unwrap();
        ecb_decrypt(key.method, &key.psk, &mut header)?;
        let sid = u64::from_be_bytes(header[..8].try_into().unwrap());
        let pid = u64::from_be_bytes(header[8..16].try_into().unwrap());
        let nonce: [u8; 12] = header[4..16].try_into().unwrap();
        let subkey = key.subkey(&header[..8]);
        let body = open_aead(key.method, &subkey, &nonce, &packet[16..])?;
        Ok((sid, pid, body))
    }
}

// ---------------------------------------------------------------------------
// Outbound + UDP session
// ---------------------------------------------------------------------------

pub struct Ss2022Outbound {
    tag: String,
    server: SocksAddr,
    key: Arc<Ss2022Key>,
    dialer: Arc<dyn Dialer>,
    timeout: Duration,
    plugin: Option<crate::sip003::Sip003Plugin>,
    resolver: Option<Arc<dyn DomainResolver>>,
}

impl Ss2022Outbound {
    pub fn new(
        tag: impl Into<String>,
        server: SocksAddr,
        key: Ss2022Key,
        timeout: Duration,
    ) -> Self {
        Self {
            tag: tag.into(),
            server,
            key: Arc::new(key),
            dialer: DirectDialer::new("ss2022-out", timeout),
            timeout,
            plugin: None,
            resolver: None,
        }
    }

    pub fn with_resolver(mut self, resolver: Option<Arc<dyn DomainResolver>>) -> Self {
        self.resolver = resolver.clone();
        match resolver {
            Some(resolver) => {
                self.dialer = DirectDialer::new_with_resolver("ss2022-out", self.timeout, resolver);
            }
            // No profile nameserver: fail closed instead of leaking the node domain to the
            // system resolver (cross-profile leakage / possible proxy loop).
            None => {
                self.dialer = DirectDialer::new_strict("ss2022-out", self.timeout);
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
impl Outbound for Ss2022Outbound {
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
        let tcp = tokio::time::timeout(self.timeout, self.dialer.dial_tcp(&self.server))
            .await
            .map_err(|_| {
                OutboundError::Io(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "ss2022 dial timeout",
                ))
            })?
            .map_err(OutboundError::Io)?;
        let base: Box<dyn OutboundStream> = if let Some(plugin) = &self.plugin {
            plugin
                .wrap(Box::new(tcp), &self.server.host_string())
                .await?
        } else {
            Box::new(tcp)
        };
        let socks_target = match (&target.addr, &target.domain) {
            (_, Some(domain)) => SocksAddr::Domain(domain.clone(), target.port),
            (Some(addr), None) => SocksAddr::Ip(addr.ip(), target.port),
            (None, None) => {
                return Err(OutboundError::Invalid("ss2022 needs a destination".into()))
            }
        };
        let stream = Ss2022Stream::connect(base, (*self.key).clone(), &socks_target)
            .await
            .map_err(OutboundError::Io)?;
        Ok(Box::new(stream))
    }

    async fn connect_udp_session(&self) -> Result<Box<dyn OutboundUdp>, OutboundError> {
        let server =
            crate::outbound::resolve_server_scoped(&self.server, self.resolver.as_ref()).await?;
        let bind_addr = match server {
            SocketAddr::V4(_) => "0.0.0.0:0",
            SocketAddr::V6(_) => "[::]:0",
        };
        let socket = UdpSocket::bind(bind_addr)
            .await
            .map_err(OutboundError::Io)?;
        socket.connect(server).await.map_err(OutboundError::Io)?;
        Ok(Box::new(Ss2022UdpSession {
            socket,
            key: Arc::clone(&self.key),
            session_id: rand::random(),
            packet_id: AtomicU64::new(0),
        }))
    }
}

struct Ss2022UdpSession {
    socket: UdpSocket,
    key: Arc<Ss2022Key>,
    session_id: u64,
    packet_id: AtomicU64,
}

#[async_trait]
impl OutboundUdp for Ss2022UdpSession {
    async fn send_to(&self, data: &[u8], target: &SocksAddr) -> Result<(), OutboundError> {
        let pid = self.packet_id.fetch_add(1, Ordering::Relaxed);
        let wire = encode_udp_2022(&self.key, self.session_id, pid, target, data)
            .map_err(OutboundError::Io)?;
        self.socket.send(&wire).await.map_err(OutboundError::Io)?;
        Ok(())
    }

    async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, SocksAddr), OutboundError> {
        let mut wire = vec![0u8; 64 * 1024];
        let n = self
            .socket
            .recv(&mut wire)
            .await
            .map_err(OutboundError::Io)?;
        let (_, _, target, payload) =
            decode_udp_2022_response(&self.key, &wire[..n]).map_err(OutboundError::Io)?;
        let copy = payload.len().min(buf.len());
        buf[..copy].copy_from_slice(&payload[..copy]);
        Ok((copy, target))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn tcp_2022_aes128_roundtrip() {
        let key = Ss2022Key::parse(&B64.encode([7u8; 16]), Ss2022Method::Aes128Gcm).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let ckey = key.clone();
        let client = tokio::spawn(async move {
            let s = tokio::net::TcpStream::connect(addr).await.unwrap();
            let mut ss =
                Ss2022Stream::connect(s, ckey, &SocksAddr::Domain("example.com".into(), 443))
                    .await
                    .unwrap();
            ss.write_all(b"ping-2022").await.unwrap();
            ss.flush().await.unwrap();
            let mut buf = [0u8; 32];
            let n = ss.read(&mut buf).await.unwrap();
            assert_eq!(&buf[..n], b"pong-2022");
        });

        let (s, _) = listener.accept().await.unwrap();
        let (mut ss, target) = Ss2022Stream::accept(s, key).await.unwrap();
        assert_eq!(target, SocksAddr::Domain("example.com".into(), 443));
        let mut buf = [0u8; 32];
        let n = ss.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"ping-2022");
        ss.write_all(b"pong-2022").await.unwrap();
        ss.flush().await.unwrap();
        client.await.unwrap();
    }

    #[test]
    fn udp_2022_aes_and_chacha_roundtrip() {
        for (method, raw_key) in [
            (Ss2022Method::Aes128Gcm, vec![1u8; 16]),
            (Ss2022Method::Aes256Gcm, vec![2u8; 32]),
            (Ss2022Method::ChaCha20Poly1305, vec![3u8; 32]),
        ] {
            let key = Ss2022Key::parse(&B64.encode(&raw_key), method).unwrap();
            let target = SocksAddr::Domain("dns.google".into(), 53);
            let wire = encode_udp_2022(&key, 42, 7, &target, b"hello-udp").unwrap();
            let (sid, pid, got_target, got_payload) = decode_udp_2022(&key, &wire).unwrap();
            assert_eq!(sid, 42);
            assert_eq!(pid, 7);
            assert_eq!(got_target, target);
            assert_eq!(got_payload, b"hello-udp");
        }
    }
    #[test]
    fn udp_2022_server_body_layout_is_direction_aware() {
        let target = SocksAddr::Domain("example.org".into(), 5353);
        let mut body = vec![TYPE_CLIENT_STREAM];
        body.extend_from_slice(&unix_secs().to_be_bytes());
        body.extend_from_slice(&0x1122_3344_5566_7788u64.to_be_bytes()); // client_session_id
        body.extend_from_slice(&2u16.to_be_bytes()); // padding length
        body.extend_from_slice(b"xy");
        body.extend_from_slice(&encode_target(&target));
        body.extend_from_slice(b"payload");
        let (got_target, payload) = decode_udp_body(&body, true).unwrap();
        assert_eq!(got_target, target);
        assert_eq!(payload, b"payload");

        // A truncated IPv4 address must be rejected, not sliced out of bounds.
        let mut truncated = vec![TYPE_CLIENT_STREAM];
        truncated.extend_from_slice(&unix_secs().to_be_bytes());
        truncated.extend_from_slice(&[0u8; 8]);
        truncated.extend_from_slice(&0u16.to_be_bytes());
        truncated.push(1); // ATYP IPv4 without the 6 following bytes
        assert!(decode_udp_body(&truncated, true).is_err());
    }
}
