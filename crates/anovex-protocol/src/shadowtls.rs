//! ShadowTLS v3 client: a TLS-in-TLS traffic authenticator that hides a proxy flow inside a
//! genuine-looking TLS handshake to a decoy server.
//!
//! Wire protocol (v3, per `sing-shadowtls` / ihciah/shadow-tls SPEC):
//! - Client builds a real TLS 1.3 ClientHello whose 32-byte session_id is
//!   `random[28] || HMAC-SHA1(password, ClientHello_with_sessionid_hmac_zeroed)[..4]`.
//! - Server relays the ClientHello to a decoy TLS server and forwards its ServerHello back.
//! - Both sides extract the 32-byte server_random from ServerHello and derive the KDF and the
//!   two directional HMAC chains (`"C"` for client writes, `"S"` for client reads).
//! - Application data travels in TLS records: `[0x17,0x03,0x03,len_hi,len_lo][4-byte HMAC][payload]`,
//!   where payload is XORed with `kdf` (cycling) and the 4-byte HMAC is the running chain value.
//!
//! The HMAC instances are stateful chains: after emitting a 4-byte tag, the full 20-byte digest
//! is fed back into the hasher. This makes the stream authenticated and replay-resistant.

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;
use subtle::ConstantTimeEq;

use anovex_common::addr::SocksAddr;
use anovex_common::dial::{Dialer, DirectDialer, DomainResolver};
use anovex_route::outbound::{
    Outbound, OutboundError, OutboundKind, OutboundStream, OutboundTarget,
};
use async_trait::async_trait;
use hmac::{Hmac, Mac};
use rand::RngCore;
use sha1::Sha1;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

type HmacSha1 = Hmac<Sha1>;

const TLS_HEADER: usize = 5;
const TLS_HMAC_HEADER: usize = TLS_HEADER + 4;
const TLS_MAX_PLAINTEXT: usize = 16_384;
const RECORD_HANDSHAKE: u8 = 22;
const RECORD_APP_DATA: u8 = 23;
const HANDSHAKE_CLIENT_HELLO: u8 = 1;
const HANDSHAKE_SERVER_HELLO: u8 = 2;
const TLS_RANDOM_SIZE: usize = 32;
const SESSION_ID_SIZE: usize = 32;
const HMAC_SIZE: usize = 4;
// Handshake body offsets relative to the TLS record start (5-byte header included).
const SESSION_ID_START: usize = TLS_HEADER + 1 + 3 + 2 + TLS_RANDOM_SIZE + 1;
const SESSION_ID_LEN_INDEX: usize = TLS_HEADER + 1 + 3 + 2 + TLS_RANDOM_SIZE;

/// Errors from the ShadowTLS layer.
#[derive(Debug, thiserror::Error)]
pub enum ShadowTlsError {
    #[error("io error: {0}")]
    Io(#[from] io::Error),
    #[error("invalid TLS record: {0}")]
    InvalidRecord(String),
    #[error("server hello missing or malformed")]
    BadServerHello,
    #[error("traffic hijacked or HMAC mismatch")]
    HmacMismatch,
    #[error("TLS 1.3 required but server negotiated TLS 1.2")]
    NotTls13,
    #[error("unsupported ShadowTLS version {0} (only v3 is implemented)")]
    UnsupportedVersion(u8),
    #[error("invalid password or configuration: {0}")]
    Config(String),
}

fn hmac_sha1(key: &[u8]) -> HmacSha1 {
    <HmacSha1 as Mac>::new_from_slice(key).expect("HMAC accepts any key length")
}

fn kdf(password: &str, server_random: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(password.as_bytes());
    hasher.update(server_random);
    let mut out = [0u8; 32];
    out.copy_from_slice(&hasher.finalize());
    out
}

fn xor_slice(data: &mut [u8], key: &[u8]) {
    for (i, byte) in data.iter_mut().enumerate() {
        *byte ^= key[i % key.len()];
    }
}

/// Reads exactly one TLS record (5-byte header + payload) from an AsyncRead.
async fn read_frame<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Vec<u8>, ShadowTlsError> {
    let mut header = [0u8; TLS_HEADER];
    tokio::io::AsyncReadExt::read_exact(reader, &mut header).await?;
    let len = u16::from_be_bytes([header[3], header[4]]) as usize;
    if len > TLS_MAX_PLAINTEXT + 4 + 256 {
        return Err(ShadowTlsError::InvalidRecord(format!(
            "record too large: {len}"
        )));
    }
    let mut frame = vec![0u8; TLS_HEADER + len];
    frame[..TLS_HEADER].copy_from_slice(&header);
    tokio::io::AsyncReadExt::read_exact(reader, &mut frame[TLS_HEADER..]).await?;
    Ok(frame)
}

/// Extracts the 32-byte server_random and whether TLS 1.3 was negotiated from a ServerHello frame.
fn parse_server_hello(frame: &[u8]) -> Result<(Vec<u8>, bool), ShadowTlsError> {
    if frame.len() < TLS_HEADER + 4 {
        return Err(ShadowTlsError::BadServerHello);
    }
    if frame[0] != RECORD_HANDSHAKE || frame[TLS_HEADER] != HANDSHAKE_SERVER_HELLO {
        return Err(ShadowTlsError::BadServerHello);
    }
    // Handshake body: type(1) + len(3) + legacy_version(2) + random(32) + session_id(1+len) ...
    let body_start = TLS_HEADER + 4;
    if frame.len() < body_start + 2 + TLS_RANDOM_SIZE {
        return Err(ShadowTlsError::BadServerHello);
    }
    let random_start = body_start + 2;
    let server_random = frame[random_start..random_start + TLS_RANDOM_SIZE].to_vec();
    let mut cursor = random_start + TLS_RANDOM_SIZE;
    if cursor >= frame.len() {
        return Err(ShadowTlsError::BadServerHello);
    }
    // session_id (u8 length-prefixed)
    let sid_len = frame[cursor] as usize;
    cursor += 1 + sid_len;
    if cursor + 3 > frame.len() {
        return Err(ShadowTlsError::BadServerHello);
    }
    cursor += 3; // cipher_suite(2) + compression(1)
    if cursor + 2 > frame.len() {
        return Ok((server_random, false));
    }
    let ext_total = u16::from_be_bytes([frame[cursor], frame[cursor + 1]]) as usize;
    cursor += 2;
    let ext_end = (cursor + ext_total).min(frame.len());
    let mut is_tls13 = false;
    while cursor + 4 <= ext_end {
        let ext_type = u16::from_be_bytes([frame[cursor], frame[cursor + 1]]);
        let ext_len = u16::from_be_bytes([frame[cursor + 2], frame[cursor + 3]]) as usize;
        cursor += 4;
        if cursor + ext_len > ext_end {
            break;
        }
        if ext_type == 43 && ext_len >= 2 {
            let version = u16::from_be_bytes([frame[cursor], frame[cursor + 1]]);
            is_tls13 = version == 0x0304;
        }
        cursor += ext_len;
    }
    Ok((server_random, is_tls13))
}

/// Builds a minimal TLS 1.3 ClientHello with a ShadowTLS-authenticated session_id.
fn build_client_hello(password: &str, server_name: &str) -> Result<Vec<u8>, ShadowTlsError> {
    let mut random = [0u8; TLS_RANDOM_SIZE];
    rand::rngs::OsRng.fill_bytes(&mut random);

    // Extensions: SNI, supported_versions, supported_groups, signature_algorithms, key_share.
    let mut extensions = Vec::new();
    // server_name (0x0000)
    let mut sni = Vec::new();
    sni.push(0u8); // list length high
    let name_bytes = server_name.as_bytes();
    let mut name_entry = Vec::new();
    name_entry.push(0u8); // host_name type
    name_entry.extend_from_slice(&(name_bytes.len() as u16).to_be_bytes());
    name_entry.extend_from_slice(name_bytes);
    sni.push(name_entry.len() as u8);
    sni.extend_from_slice(&name_entry);
    push_extension(&mut extensions, 0x0000, &sni);
    // supported_versions (0x002b): list [0x0304, 0x0303]
    push_extension(
        &mut extensions,
        0x002b,
        &[0x00, 0x04, 0x03, 0x04, 0x03, 0x03],
    );
    // supported_groups (0x000a): x25519
    push_extension(&mut extensions, 0x000a, &[0x00, 0x02, 0x00, 0x1d]);
    // signature_algorithms (0x000d): a few common ones
    push_extension(
        &mut extensions,
        0x000d,
        &[0x00, 0x08, 0x04, 0x03, 0x05, 0x03, 0x06, 0x03, 0x02, 0x03],
    );
    // key_share (0x0033): x25519 with 32 random bytes (shape only; decoy discusses real TLS)
    let mut key_share = Vec::new();
    key_share.extend_from_slice(&[0x00, 0x24]); // client_shares length: group(2)+len(2)+key(32)
    key_share.extend_from_slice(&[0x00, 0x1d]); // x25519
    key_share.extend_from_slice(&[0x00, 0x20]); // key length 32
    let mut pubkey = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut pubkey);
    key_share.extend_from_slice(&pubkey);
    push_extension(&mut extensions, 0x0033, &key_share);
    // ALPN http/1.1 to look like normal browser traffic
    let mut alpn = Vec::new();
    alpn.extend_from_slice(&[0x00, 0x09]); // protocol_name_list length: 1-byte len + "http/1.1"
    alpn.push(8);
    alpn.extend_from_slice(b"http/1.1");
    push_extension(&mut extensions, 0x0010, &alpn);

    // Cipher suites (a realistic set).
    let cipher_suites: [u8; 12] = [
        0x13, 0x01, 0x13, 0x02, 0x13, 0x03, 0x13, 0x04, 0x00, 0x2f, 0x00, 0x35,
    ];

    // ClientHello body (without session_id HMAC placeholder handling):
    // legacy_version(2) + random(32) + session_id_len(1) + session_id(32) +
    // cipher_suites_len(2) + cipher_suites + compression_len(1) + compression(1) +
    // extensions_len(2) + extensions
    let session_id_hmac_index = SESSION_ID_START + SESSION_ID_SIZE - HMAC_SIZE; // relative to record start
    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]);
    body.extend_from_slice(&random);
    body.push(SESSION_ID_SIZE as u8);
    let mut session_id = [0u8; SESSION_ID_SIZE];
    rand::rngs::OsRng.fill_bytes(&mut session_id[..SESSION_ID_SIZE - HMAC_SIZE]);
    // Placeholder HMAC bytes (will be overwritten after computing over the whole message).
    body.extend_from_slice(&session_id);
    body.extend_from_slice(&(cipher_suites.len() as u16).to_be_bytes());
    body.extend_from_slice(&cipher_suites);
    body.push(1); // compression methods length
    body.push(0); // null compression
    body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
    body.extend_from_slice(&extensions);

    // HMAC-SHA1 is computed over the full ClientHello bytes from record offset TLS_HEADER
    // (handshake type + 3-byte length + body), with the 4 HMAC bytes in session_id zeroed.
    let mut hmac_input = Vec::with_capacity(4 + body.len());
    hmac_input.push(HANDSHAKE_CLIENT_HELLO);
    let handshake_len = body.len() as u32;
    hmac_input.extend_from_slice(&[
        (handshake_len >> 16) as u8,
        (handshake_len >> 8) as u8,
        handshake_len as u8,
    ]);
    hmac_input.extend_from_slice(&body);
    // Zero the 4 HMAC bytes in session_id within the hmac_input.
    let hmac_offset_in_input = session_id_hmac_index - TLS_HEADER;
    hmac_input[hmac_offset_in_input..hmac_offset_in_input + HMAC_SIZE].fill(0);

    let mut mac = hmac_sha1(password.as_bytes());
    mac.update(&hmac_input);
    let tag = mac.finalize().into_bytes();
    // hmac_input has a 4-byte handshake header before `body`; the session_id HMAC lives
    // at body offset (hmac_offset_in_input - 4).
    let body_hmac_offset = hmac_offset_in_input - 4;
    body[body_hmac_offset..body_hmac_offset + HMAC_SIZE].copy_from_slice(&tag[..HMAC_SIZE]);

    let mut hello = Vec::with_capacity(TLS_HEADER + 4 + body.len());
    hello.push(RECORD_HANDSHAKE);
    hello.extend_from_slice(&[0x03, 0x01]);
    let record_len = (4 + body.len()) as u16;
    hello.extend_from_slice(&record_len.to_be_bytes());
    hello.push(HANDSHAKE_CLIENT_HELLO);
    let handshake_len = body.len() as u32;
    hello.extend_from_slice(&[
        (handshake_len >> 16) as u8,
        (handshake_len >> 8) as u8,
        handshake_len as u8,
    ]);
    hello.extend_from_slice(&body);
    Ok(hello)
}

fn push_extension(out: &mut Vec<u8>, ext_type: u16, data: &[u8]) {
    out.extend_from_slice(&ext_type.to_be_bytes());
    out.extend_from_slice(&(data.len() as u16).to_be_bytes());
    out.extend_from_slice(data);
}

// ---------------------------------------------------------------------------
// Stateful HMAC chain for application data records
// ---------------------------------------------------------------------------

struct HmacChain {
    inner: HmacSha1,
}

impl HmacChain {
    /// Creates a chain keyed with HMAC-SHA1(password), seeded with server_random and an
    /// optional suffix byte (b'C' / b'S'; empty suffix via `None` for the decoy ignore chain).
    fn new(password: &str, server_random: &[u8], suffix: Option<u8>) -> Self {
        let mut inner = hmac_sha1(password.as_bytes());
        inner.update(server_random);
        if let Some(s) = suffix {
            inner.update(&[s]);
        }
        Self { inner }
    }

    /// Computes the next 4-byte tag over `payload` and feeds the 4-byte tag back into the chain.
    /// This mirrors `sing-shadowtls`' `putHeaderLocked` (HMAC-SHA1 chain).
    fn tag(&mut self, payload: &[u8]) -> [u8; HMAC_SIZE] {
        self.inner.update(payload);
        let full = self.inner.clone().finalize().into_bytes();
        let mut tag = [0u8; HMAC_SIZE];
        tag.copy_from_slice(&full[..HMAC_SIZE]);
        // Chain continues with the 4-byte tag fed back (Go: hmac.Write(hmacHash)).
        self.inner.update(&tag);
        tag
    }

    /// Verifies a tag over `payload` and (on success) advances the chain identically.
    fn verify(&mut self, payload: &[u8], expected: &[u8]) -> bool {
        self.inner.update(payload);
        let full = self.inner.clone().finalize().into_bytes();
        // Constant time: this is the per-record authentication tag on the inbound path, and a
        // short-circuiting `==` turns an on-path writer into an incremental oracle for the
        // chain digest.
        let ok = bool::from(expected.ct_eq(&full[..HMAC_SIZE]));
        self.inner.update(&full[..HMAC_SIZE]);
        ok
    }

    /// Verifies a tag without advancing the chain. Used for the "is this the decoy's traffic?"
    /// probe, where a mismatch must leave the chain usable for the real tunnel records.
    fn verify_no_update(&mut self, payload: &[u8], expected: &[u8]) -> bool {
        let mut probe = self.inner.clone();
        probe.update(payload);
        let full = probe.finalize().into_bytes();
        bool::from(expected.ct_eq(&full[..HMAC_SIZE]))
    }
}

/// Configuration for a ShadowTLS v3 client.
#[derive(Debug, Clone)]
pub struct ShadowTlsConfig {
    pub password: String,
    /// SNI placed in the forged ClientHello (usually the decoy server's hostname).
    pub server_name: String,
    /// Require TLS 1.3 from the decoy server; reject TLS 1.2 handshakes.
    pub strict_mode: bool,
    /// Handshake timeout; the whole ClientHello + ServerHello exchange must finish in time.
    pub handshake_timeout: std::time::Duration,
}

impl Default for ShadowTlsConfig {
    fn default() -> Self {
        Self {
            password: String::new(),
            server_name: String::new(),
            strict_mode: false,
            handshake_timeout: std::time::Duration::from_secs(10),
        }
    }
}

/// An established ShadowTLS v3 tunnel over an arbitrary byte stream.
///
/// The handshake consumes the ClientHello/ServerHello exchange; afterwards this wrapper
/// authenticates, frames and XOR-obscures application data to look like TLS records.
pub struct ShadowTlsStream<S> {
    inner: S,
    read_chain: HmacChain,   // "S": verifies server->client tunnel data
    ignore_chain: HmacChain, // no suffix: decoy app-data, authenticated but not tunnel payload
    ignore_armed: bool,
    write_chain: HmacChain, // "C": tags client->server tunnel data
    kdf: [u8; 32],
    // Read state machine (TLS record framing + decryption).
    read_header: [u8; TLS_HEADER],
    read_header_len: usize,
    read_payload: Vec<u8>,
    read_payload_len: usize,
    read_plain: Vec<u8>, // decrypted payload awaiting delivery
    read_plain_off: usize,
    // Write state machine (queued records).
    write_queue: std::collections::VecDeque<Vec<u8>>,
}

impl<S> ShadowTlsStream<S> {
    /// Completes the ShadowTLS v3 handshake on `stream` and returns the authenticated tunnel.
    pub async fn connect(mut stream: S, config: &ShadowTlsConfig) -> Result<Self, ShadowTlsError>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        if config.password.is_empty() {
            return Err(ShadowTlsError::Config("password must not be empty".into()));
        }
        let host = if config.server_name.is_empty() {
            "www.microsoft.com"
        } else {
            &config.server_name
        };
        let hello = build_client_hello(&config.password, host)?;

        let handshake = async {
            tokio::io::AsyncWriteExt::write_all(&mut stream, &hello).await?;
            tokio::io::AsyncWriteExt::flush(&mut stream).await?;
            // Read records until a ServerHello appears; earlier handshake records are skipped.
            loop {
                let frame = read_frame(&mut stream).await?;
                if frame.len() >= TLS_HEADER + 4
                    && frame[0] == RECORD_HANDSHAKE
                    && frame[TLS_HEADER] == HANDSHAKE_SERVER_HELLO
                {
                    let (server_random, is_tls13) = parse_server_hello(&frame)?;
                    if config.strict_mode && !is_tls13 {
                        return Err(ShadowTlsError::NotTls13);
                    }
                    return Ok(server_random);
                }
            }
        };

        let server_random = match tokio::time::timeout(config.handshake_timeout, handshake).await {
            Ok(result) => result?,
            Err(_) => {
                return Err(ShadowTlsError::Io(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "shadow-tls handshake timed out",
                )))
            }
        };

        Ok(Self {
            inner: stream,
            read_chain: HmacChain::new(&config.password, &server_random, Some(b'S')),
            ignore_chain: HmacChain::new(&config.password, &server_random, None),
            ignore_armed: true,
            write_chain: HmacChain::new(&config.password, &server_random, Some(b'C')),
            kdf: kdf(&config.password, &server_random),
            read_header: [0u8; TLS_HEADER],
            read_header_len: 0,
            read_payload: Vec::new(),
            read_payload_len: 0,
            read_plain: Vec::new(),
            read_plain_off: 0,
            write_queue: std::collections::VecDeque::new(),
        })
    }

    pub fn inner(&self) -> &S {
        &self.inner
    }

    /// Verifies and unwraps a complete TLS application-data record into plaintext.
    /// Returns `None` if the frame was a decoy handshake record that should be dropped.
    fn unwrap_record(&mut self, frame: &[u8]) -> Result<Option<Vec<u8>>, ShadowTlsError> {
        if frame.len() < TLS_HMAC_HEADER || frame[0] != RECORD_APP_DATA {
            // Non-app-data record (alert/handshake from decoy) — drop it.
            return Ok(None);
        }
        let tag = &frame[TLS_HEADER..TLS_HEADER + HMAC_SIZE];
        let payload = &frame[TLS_HMAC_HEADER..];
        // First try the decoy-ignore chain: authenticated but not tunnel data.
        // We must clone because a failed verify still advances the chain state in the Go impl;
        // however Go resets hmacIgnore to nil on mismatch, and our ignore chain is only used for
        // decoy frames, so a mismatch simply means "this is tunnel data".
        if self.ignore_chain_matches(tag, payload) {
            return Ok(None);
        }
        if !self.read_chain.verify(payload, tag) {
            return Err(ShadowTlsError::HmacMismatch);
        }
        let mut plain = payload.to_vec();
        xor_slice(&mut plain, &self.kdf);
        Ok(Some(plain))
    }

    /// Detects app-data that belongs to the decoy TLS session rather than to the tunnel.
    ///
    /// The server re-tags decoy app-data with `HMAC-SHA1(password || server_random)` (no suffix)
    /// and XORs it; when the decoy answers the client's forged ClientHello with its own encrypted
    /// handshake records, those frames arrive before the first tunnel record. They are authentic
    /// but must never be delivered as tunnel payload. The first record that does not match
    /// disarms the chain, so a later tunnel record can never be swallowed.
    fn ignore_chain_matches(&mut self, tag: &[u8], payload: &[u8]) -> bool {
        if !self.ignore_armed {
            return false;
        }
        if self.ignore_chain.verify_no_update(payload, tag) {
            return true;
        }
        self.ignore_armed = false;
        false
    }

    /// Frames `payload` into one or more TLS application-data records queued for writing.
    fn queue_records(&mut self, payload: &[u8]) {
        for chunk in payload.chunks(TLS_MAX_PLAINTEXT) {
            let mut frame = Vec::with_capacity(TLS_HMAC_HEADER + chunk.len());
            frame.extend_from_slice(&[RECORD_APP_DATA, 0x03, 0x03]);
            frame.extend_from_slice(&((HMAC_SIZE + chunk.len()) as u16).to_be_bytes());
            let mut obscured = chunk.to_vec();
            xor_slice(&mut obscured, &self.kdf);
            let tag = self.write_chain.tag(&obscured);
            frame.extend_from_slice(&tag);
            frame.extend_from_slice(&obscured);
            self.write_queue.push_back(frame);
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for ShadowTlsStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        // Deliver already-decrypted bytes first.
        if this.read_plain_off < this.read_plain.len() {
            let remaining = &this.read_plain[this.read_plain_off..];
            let n = remaining.len().min(buf.remaining());
            buf.put_slice(&remaining[..n]);
            this.read_plain_off += n;
            return Poll::Ready(Ok(()));
        }
        this.read_plain.clear();
        this.read_plain_off = 0;

        loop {
            // Phase 1: fill the 5-byte TLS header.
            while this.read_header_len < TLS_HEADER {
                let mut tmp = [0u8; TLS_HEADER];
                let want = TLS_HEADER - this.read_header_len;
                {
                    let mut rb = ReadBuf::new(&mut tmp[..want]);
                    match Pin::new(&mut this.inner).poll_read(cx, &mut rb) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Ready(Ok(())) => {
                            let n = rb.filled().len();
                            if n == 0 {
                                return Poll::Ready(Ok(())); // EOF
                            }
                            this.read_header[this.read_header_len..this.read_header_len + n]
                                .copy_from_slice(&rb.filled()[..n]);
                            this.read_header_len += n;
                        }
                    }
                }
            }
            let len = u16::from_be_bytes([this.read_header[3], this.read_header[4]]) as usize;
            if len > TLS_MAX_PLAINTEXT + HMAC_SIZE + 64 {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "shadow-tls record too large",
                )));
            }
            if this.read_payload.len() != len {
                this.read_payload.clear();
                this.read_payload.resize(len, 0);
                this.read_payload_len = 0;
            }

            // Phase 2: fill the record payload.
            while this.read_payload_len < len {
                let mut rb = ReadBuf::new(&mut this.read_payload[this.read_payload_len..]);
                match Pin::new(&mut this.inner).poll_read(cx, &mut rb) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Ready(Ok(())) => {
                        let n = rb.filled().len();
                        if n == 0 {
                            return Poll::Ready(Ok(())); // EOF mid-record
                        }
                        this.read_payload_len += n;
                    }
                }
            }

            // Phase 3: verify + unwrap.
            let mut frame = Vec::with_capacity(TLS_HEADER + len);
            frame.extend_from_slice(&this.read_header);
            frame.extend_from_slice(&this.read_payload);
            this.read_header_len = 0;
            this.read_payload_len = 0;
            match this.unwrap_record(&frame) {
                Ok(Some(plain)) => {
                    if plain.is_empty() {
                        continue; // skip empty records
                    }
                    this.read_plain = plain;
                    this.read_plain_off = 0;
                    let n = this.read_plain.len().min(buf.remaining());
                    buf.put_slice(&this.read_plain[..n]);
                    this.read_plain_off += n;
                    return Poll::Ready(Ok(()));
                }
                Ok(None) => continue, // decoy/handshake frame dropped
                Err(e) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        e.to_string(),
                    )))
                }
            }
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for ShadowTlsStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        self.get_mut().queue_records(buf);
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        while let Some(record) = this.write_queue.pop_front() {
            // A short `Ok(n)` is not "come back later": the inner writer accepted n bytes
            // and is ready for more without any new readiness event. Returning Pending
            // there parks the task on a waker nobody will call, hanging the tunnel half a
            // record deep. Pump the remainder; only yield on a genuine Pending.
            let mut pos = 0usize;
            loop {
                if pos >= record.len() {
                    break;
                }
                match Pin::new(&mut this.inner).poll_write(cx, &record[pos..]) {
                    Poll::Pending => {
                        this.write_queue.push_front(record[pos..].to_vec());
                        return Poll::Pending;
                    }
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Ready(Ok(0)) => {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::WriteZero,
                            "ShadowTLS record write returned zero",
                        )));
                    }
                    Poll::Ready(Ok(n)) => pos += n,
                }
            }
        }
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        while let Some(record) = this.write_queue.pop_front() {
            // A short `Ok(n)` is not "come back later": the inner writer accepted n bytes
            // and is ready for more without any new readiness event. Returning Pending
            // there parks the task on a waker nobody will call, hanging the tunnel half a
            // record deep. Pump the remainder; only yield on a genuine Pending.
            let mut pos = 0usize;
            loop {
                if pos >= record.len() {
                    break;
                }
                match Pin::new(&mut this.inner).poll_write(cx, &record[pos..]) {
                    Poll::Pending => {
                        this.write_queue.push_front(record[pos..].to_vec());
                        return Poll::Pending;
                    }
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Ready(Ok(0)) => {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::WriteZero,
                            "ShadowTLS record write returned zero",
                        )));
                    }
                    Poll::Ready(Ok(n)) => pos += n,
                }
            }
        }
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

// ---------------------------------------------------------------------------
// Server side (v3 inbound).
//
// Reference flow (`sagernet/sing-shadowtls` `service.go`, v3 branch):
//   1. read the client's ClientHello; verify the session_id HMAC against every configured user
//   2. no match  -> dial the decoy server, replay the ClientHello and relay bytes verbatim.
//                   This is the camouflage path: a prober without the password sees a real TLS
//                   session with a real site.
//   3. match     -> dial the decoy, replay the ClientHello, forward its ServerHello back and
//                   derive the KDF plus the three HMAC chains from `server_random`:
//                     - no suffix: decoy app-data relayed to the client (the client's ignore
//                       chain, which un-XORs it before handing bytes to its TLS stack)
//                     - "S": server -> client tunnel payload
//                     - "C": client -> server tunnel payload
//   4. relay decoy records to the client until the client's first record verifies against the
//      "C" chain; that record starts the authenticated tunnel.
// ---------------------------------------------------------------------------

/// Decoy SNI policy for v3. `Off` always uses `handshake.server`; `Authed`/`All` dial the SNI
/// hostname on port 443 when no `handshake_for_server_name` entry matches (`All` also applies to
/// unauthenticated clients).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WildcardSni {
    Off,
    Authed,
    All,
}

/// Server-side configuration for the ShadowTLS v3 inbound.
#[derive(Debug, Clone)]
pub struct ShadowTlsServerConfig {
    /// Accepted `(name, password)` pairs; v3 authenticates per user through the session_id HMAC.
    pub users: Vec<(String, String)>,
    /// Default decoy server replayed to every client that passes (or fails) authentication.
    pub handshake_server: SocksAddr,
    /// Per-SNI decoy overrides, matched against the ClientHello server_name extension.
    pub handshake_for_server_name: Vec<(String, SocksAddr)>,
    /// Treat a decoy that negotiates TLS 1.2 as unauthenticated and relay it verbatim.
    pub strict_mode: bool,
    pub wildcard_sni: WildcardSni,
    pub handshake_timeout: Duration,
}

impl ShadowTlsServerConfig {
    fn handshake_target(&self, sni: Option<&str>, authenticated: bool) -> SocksAddr {
        if let Some(sni) = sni {
            if let Some((_, server)) = self
                .handshake_for_server_name
                .iter()
                .find(|(name, _)| name.eq_ignore_ascii_case(sni))
            {
                return server.clone();
            }
            let wildcard_applies = match self.wildcard_sni {
                WildcardSni::Off => false,
                WildcardSni::Authed => authenticated,
                WildcardSni::All => true,
            };
            if wildcard_applies {
                return SocksAddr::new_domain(sni, 443);
            }
        }
        self.handshake_server.clone()
    }
}

/// Extracts the SNI host_name from a ClientHello record without a TLS stack.
fn extract_server_name(frame: &[u8]) -> Option<String> {
    if frame.len() < TLS_HEADER + 4 || frame[0] != RECORD_HANDSHAKE {
        return None;
    }
    if frame[TLS_HEADER] != HANDSHAKE_CLIENT_HELLO {
        return None;
    }
    let mut cursor = TLS_HEADER + 4;
    cursor += 2 + TLS_RANDOM_SIZE; // legacy_version + random
    if cursor >= frame.len() {
        return None;
    }
    let sid_len = frame[cursor] as usize;
    cursor += 1 + sid_len;
    if cursor + 2 > frame.len() {
        return None;
    }
    let cipher_len = u16::from_be_bytes([frame[cursor], frame[cursor + 1]]) as usize;
    cursor += 2 + cipher_len;
    if cursor >= frame.len() {
        return None;
    }
    let comp_len = frame[cursor] as usize;
    cursor += 1 + comp_len;
    if cursor + 2 > frame.len() {
        return None;
    }
    let ext_total = u16::from_be_bytes([frame[cursor], frame[cursor + 1]]) as usize;
    cursor += 2;
    let ext_end = (cursor + ext_total).min(frame.len());
    while cursor + 4 <= ext_end {
        let ext_type = u16::from_be_bytes([frame[cursor], frame[cursor + 1]]);
        let ext_len = u16::from_be_bytes([frame[cursor + 2], frame[cursor + 3]]) as usize;
        cursor += 4;
        if cursor + ext_len > ext_end {
            return None;
        }
        if ext_type == 0x0000 && ext_len >= 5 {
            let list_len = u16::from_be_bytes([frame[cursor], frame[cursor + 1]]) as usize;
            if list_len + 2 > ext_len {
                return None;
            }
            let mut name_cursor = cursor + 2;
            let list_end = cursor + 2 + list_len;
            while name_cursor + 3 <= list_end {
                let name_type = frame[name_cursor];
                let name_len =
                    u16::from_be_bytes([frame[name_cursor + 1], frame[name_cursor + 2]]) as usize;
                name_cursor += 3;
                if name_cursor + name_len > list_end {
                    return None;
                }
                if name_type == 0 {
                    return std::str::from_utf8(&frame[name_cursor..name_cursor + name_len])
                        .ok()
                        .map(str::to_string);
                }
                name_cursor += name_len;
            }
            return None;
        }
        cursor += ext_len;
    }
    None
}

/// Verifies the ClientHello session_id HMAC against every user and returns the matching index.
fn verify_client_hello(frame: &[u8], users: &[(String, String)]) -> Option<usize> {
    const MIN_LEN: usize = TLS_HEADER + 1 + 3 + 2 + TLS_RANDOM_SIZE + 1 + SESSION_ID_SIZE;
    if frame.len() < MIN_LEN {
        return None;
    }
    if frame[0] != RECORD_HANDSHAKE || frame[TLS_HEADER] != HANDSHAKE_CLIENT_HELLO {
        return None;
    }
    if frame[SESSION_ID_LEN_INDEX] as usize != SESSION_ID_SIZE {
        return None;
    }
    let hmac_index = SESSION_ID_START + SESSION_ID_SIZE - HMAC_SIZE;
    if frame.len() < hmac_index + HMAC_SIZE {
        return None;
    }
    let tag = &frame[hmac_index..hmac_index + HMAC_SIZE];
    for (index, (_, password)) in users.iter().enumerate() {
        let mut mac = hmac_sha1(password.as_bytes());
        // The HMAC covers the handshake body with the four tag bytes zeroed out.
        mac.update(&frame[TLS_HEADER..hmac_index]);
        mac.update(&[0u8; HMAC_SIZE]);
        mac.update(&frame[hmac_index + HMAC_SIZE..]);
        // `Mac::verify_slice` demands a full-length tag, so compare the truncated prefix
        // explicitly in constant time (the wire format is 4 bytes by design).
        let full = mac.finalize().into_bytes();
        if bool::from(subtle::ConstantTimeEq::ct_eq(&full[..HMAC_SIZE], tag)) {
            return Some(index);
        }
    }
    None
}

/// Incremental TLS-record decoder that survives `select!` cancellation: bytes always land in the
/// owned buffer, so a cancelled `next_frame()` loses nothing and a partial record is preserved.
struct FrameDecoder<R> {
    reader: R,
    buf: Vec<u8>,
}

impl<R> FrameDecoder<R> {
    fn new(reader: R) -> Self {
        Self {
            reader,
            buf: Vec::new(),
        }
    }

    fn into_parts(self) -> (R, Vec<u8>) {
        (self.reader, self.buf)
    }

    fn take_frame(&mut self) -> Option<Vec<u8>> {
        if self.buf.len() < TLS_HEADER {
            return None;
        }
        let len = u16::from_be_bytes([self.buf[3], self.buf[4]]) as usize;
        if self.buf.len() < TLS_HEADER + len {
            return None;
        }
        let frame = self.buf[..TLS_HEADER + len].to_vec();
        self.buf.drain(..TLS_HEADER + len);
        Some(frame)
    }
}

impl<R: AsyncRead + Unpin> FrameDecoder<R> {
    async fn next_frame(&mut self) -> Result<Option<Vec<u8>>, ShadowTlsError> {
        loop {
            if let Some(frame) = self.take_frame() {
                return Ok(Some(frame));
            }
            if self.buf.len() > TLS_HEADER + TLS_MAX_PLAINTEXT + 4096 {
                return Err(ShadowTlsError::InvalidRecord(
                    "shadow-tls record exceeds the maximum TLS record size".into(),
                ));
            }
            let mut tmp = [0u8; 4096];
            let n = tokio::io::AsyncReadExt::read(&mut self.reader, &mut tmp).await?;
            if n == 0 {
                return Ok(None);
            }
            self.buf.extend_from_slice(&tmp[..n]);
        }
    }
}

/// Outcome of accepting one inbound ShadowTLS connection.
pub enum ShadowTlsAccepted<R, W> {
    /// An authenticated v3 tunnel. The inner proxy protocol runs over this stream. Boxed so the
    /// enum stays small next to the data-less `Relayed` variant.
    Tunnel(Box<ShadowTlsServerStream<R, W>>),
    /// The client did not authenticate (or the decoy produced no usable ServerHello): the
    /// connection was relayed transparently to the decoy and is already finished.
    Relayed,
}

/// Server-side authenticated tunnel. Reads verify the client's "C" HMAC chain and drop decoy
/// app-data recognised by the ignore chain; writes are XOR-obfuscated and tagged with the "S"
/// chain, framed as TLS application-data records.
pub struct ShadowTlsServerStream<R, W> {
    reader: R,
    writer: W,
    carry: Vec<u8>,
    carry_off: usize,
    inbuf: Vec<u8>,
    kdf: [u8; 32],
    read_chain: HmacChain,
    ignore_chain: HmacChain,
    ignore_armed: bool,
    write_chain: HmacChain,
    write_queue: std::collections::VecDeque<Vec<u8>>,
}

impl<R, W> ShadowTlsServerStream<R, W> {
    fn queue_records(&mut self, payload: &[u8]) {
        for chunk in payload.chunks(TLS_MAX_PLAINTEXT) {
            let mut obscured = chunk.to_vec();
            xor_slice(&mut obscured, &self.kdf);
            let tag = self.write_chain.tag(&obscured);
            let mut frame = Vec::with_capacity(TLS_HMAC_HEADER + obscured.len());
            frame.extend_from_slice(&[RECORD_APP_DATA, 0x03, 0x03]);
            frame.extend_from_slice(&((HMAC_SIZE + obscured.len()) as u16).to_be_bytes());
            frame.extend_from_slice(&tag);
            frame.extend_from_slice(&obscured);
            self.write_queue.push_back(frame);
        }
    }
}

impl<R: AsyncRead + Unpin, W: Unpin> AsyncRead for ShadowTlsServerStream<R, W> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.carry_off < this.carry.len() {
            let remaining = &this.carry[this.carry_off..];
            let n = remaining.len().min(buf.remaining());
            buf.put_slice(&remaining[..n]);
            this.carry_off += n;
            return Poll::Ready(Ok(()));
        }
        this.carry.clear();
        this.carry_off = 0;

        loop {
            if this.inbuf.len() >= TLS_HMAC_HEADER {
                let len = u16::from_be_bytes([this.inbuf[3], this.inbuf[4]]) as usize;
                if len > TLS_MAX_PLAINTEXT + HMAC_SIZE + 64 {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "shadow-tls record too large",
                    )));
                }
                if this.inbuf.len() >= TLS_HEADER + len {
                    let frame: Vec<u8> = this.inbuf.drain(..TLS_HEADER + len).collect();
                    if frame[0] != RECORD_APP_DATA {
                        continue; // decoy handshake / alert records carry no tunnel data
                    }
                    let tag = &frame[TLS_HEADER..TLS_HEADER + HMAC_SIZE];
                    let payload = &frame[TLS_HMAC_HEADER..];
                    if this.ignore_armed {
                        if this.ignore_chain.verify_no_update(payload, tag) {
                            // Authenticated decoy app-data that was already relayed to the client
                            // during the handshake: drop it instead of feeding it to the tunnel.
                            continue;
                        }
                        this.ignore_armed = false;
                    }
                    if !this.read_chain.verify(payload, tag) {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "shadow-tls application data verification failed",
                        )));
                    }
                    let mut plain = payload.to_vec();
                    xor_slice(&mut plain, &this.kdf);
                    if plain.is_empty() {
                        continue;
                    }
                    this.carry = plain;
                    this.carry_off = 0;
                    let n = this.carry.len().min(buf.remaining());
                    buf.put_slice(&this.carry[..n]);
                    this.carry_off = n;
                    return Poll::Ready(Ok(()));
                }
            }
            let mut tmp = [0u8; 8192];
            let mut rb = ReadBuf::new(&mut tmp);
            match Pin::new(&mut this.reader).poll_read(cx, &mut rb) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {
                    let filled = rb.filled().len();
                    if filled == 0 {
                        return Poll::Ready(Ok(())); // EOF
                    }
                    this.inbuf.extend_from_slice(rb.filled());
                }
            }
        }
    }
}

impl<R: Unpin, W: AsyncWrite + Unpin> AsyncWrite for ShadowTlsServerStream<R, W> {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        self.get_mut().queue_records(buf);
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        while let Some(record) = this.write_queue.pop_front() {
            // A short `Ok(n)` is not "come back later": the inner writer accepted n bytes
            // and is ready for more without any new readiness event. Returning Pending
            // there parks the task on a waker nobody will call, hanging the tunnel half a
            // record deep. Pump the remainder; only yield on a genuine Pending.
            let mut pos = 0usize;
            loop {
                if pos >= record.len() {
                    break;
                }
                match Pin::new(&mut this.writer).poll_write(cx, &record[pos..]) {
                    Poll::Pending => {
                        this.write_queue.push_front(record[pos..].to_vec());
                        return Poll::Pending;
                    }
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Ready(Ok(0)) => {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::WriteZero,
                            "ShadowTLS record write returned zero",
                        )));
                    }
                    Poll::Ready(Ok(n)) => pos += n,
                }
            }
        }
        Pin::new(&mut this.writer).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        while let Some(record) = this.write_queue.pop_front() {
            // A short `Ok(n)` is not "come back later": the inner writer accepted n bytes
            // and is ready for more without any new readiness event. Returning Pending
            // there parks the task on a waker nobody will call, hanging the tunnel half a
            // record deep. Pump the remainder; only yield on a genuine Pending.
            let mut pos = 0usize;
            loop {
                if pos >= record.len() {
                    break;
                }
                match Pin::new(&mut this.writer).poll_write(cx, &record[pos..]) {
                    Poll::Pending => {
                        this.write_queue.push_front(record[pos..].to_vec());
                        return Poll::Pending;
                    }
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Ready(Ok(0)) => {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::WriteZero,
                            "ShadowTLS record write returned zero",
                        )));
                    }
                    Poll::Ready(Ok(n)) => pos += n,
                }
            }
        }
        Pin::new(&mut this.writer).poll_shutdown(cx)
    }
}

/// Accepts one inbound connection: authenticates v3 clients, hijacks the tunnel, and relays
/// everyone else transparently to the decoy server.
///
/// The returned stream type is the client half of one connection, so callers only handle the
/// authenticated case; unauthenticated connections are fully serviced before returning `Relayed`.
pub async fn accept_v3<S>(
    mut stream: S,
    config: &ShadowTlsServerConfig,
    dialer: &dyn Dialer,
) -> Result<ShadowTlsAccepted<tokio::io::ReadHalf<S>, tokio::io::WriteHalf<S>>, ShadowTlsError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    let hello = match tokio::time::timeout(config.handshake_timeout, read_frame(&mut stream)).await
    {
        Ok(Ok(frame)) => frame,
        Ok(Err(err)) => return Err(err),
        Err(_) => {
            return Err(ShadowTlsError::Io(io::Error::new(
                io::ErrorKind::TimedOut,
                "shadow-tls: timed out waiting for the ClientHello",
            )))
        }
    };
    let sni = extract_server_name(&hello);
    let authenticated_user = verify_client_hello(&hello, &config.users);

    let Some(user_index) = authenticated_user else {
        tracing::debug!(
            sni = sni.as_deref().unwrap_or("-"),
            "shadow-tls: client hello not authenticated, relaying to the decoy"
        );
        let target = config.handshake_target(sni.as_deref(), false);
        let mut decoy = dialer.dial_tcp(&target).await.map_err(ShadowTlsError::Io)?;
        tokio::io::AsyncWriteExt::write_all(&mut decoy, &hello).await?;
        tokio::io::copy_bidirectional(&mut stream, &mut decoy).await?;
        return Ok(ShadowTlsAccepted::Relayed);
    };

    let password = config.users[user_index].1.clone();
    let target = config.handshake_target(sni.as_deref(), true);
    let mut decoy = dialer.dial_tcp(&target).await.map_err(ShadowTlsError::Io)?;
    tokio::io::AsyncWriteExt::write_all(&mut decoy, &hello).await?;

    let server_hello =
        match tokio::time::timeout(config.handshake_timeout, read_frame(&mut decoy)).await {
            Ok(Ok(frame)) => frame,
            Ok(Err(err)) => {
                tracing::warn!(error = %err, "shadow-tls: decoy closed before the ServerHello");
                return Err(err);
            }
            Err(_) => {
                return Err(ShadowTlsError::Io(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "shadow-tls: decoy ServerHello timed out",
                )))
            }
        };
    let (server_random, is_tls13) = parse_server_hello(&server_hello)?;
    tokio::io::AsyncWriteExt::write_all(&mut stream, &server_hello).await?;

    if config.strict_mode && !is_tls13 {
        tracing::warn!("shadow-tls: decoy negotiated TLS 1.2 in strict mode, relaying verbatim");
        tokio::io::copy_bidirectional(&mut stream, &mut decoy).await?;
        return Ok(ShadowTlsAccepted::Relayed);
    }

    let key = kdf(&password, &server_random);
    // Decoy app-data re-tagging chain: no suffix, mirrors the client's ignore chain.
    let mut decoy_chain = HmacChain::new(&password, &server_random, None);
    // Tunnel chains. `verify_chain` must be carried into the tunnel so the chain state after the
    // first authenticated record matches what the peer expects for the second one.
    let mut verify_chain = HmacChain::new(&password, &server_random, Some(b'C'));
    let mut write_chain = HmacChain::new(&password, &server_random, Some(b'S'));
    let _ = &mut write_chain;

    let (client_reader, mut client_writer) = tokio::io::split(stream);
    let (decoy_reader, mut decoy_writer) = tokio::io::split(decoy);
    let mut client_frames = FrameDecoder::new(client_reader);
    let mut decoy_frames = FrameDecoder::new(decoy_reader);
    let mut decoy_open = true;

    let (first_payload, client_reader, inbuf) = loop {
        tokio::select! {
            frame = client_frames.next_frame() => {
                let Some(frame) = frame? else {
                    return Err(ShadowTlsError::Io(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "shadow-tls: client closed before the tunnel was established",
                    )));
                };
                if frame.len() >= TLS_HMAC_HEADER && frame[0] == RECORD_APP_DATA {
                    let tag = &frame[TLS_HEADER..TLS_HEADER + HMAC_SIZE];
                    let payload = &frame[TLS_HMAC_HEADER..];
                    if verify_chain.verify_no_update(payload, tag) {
                        // Advance the chain exactly as the peer does, then hand off.
                        verify_chain.verify(payload, tag);
                        let mut plain = payload.to_vec();
                        xor_slice(&mut plain, &key);
                        let (reader, inbuf) = client_frames.into_parts();
                        break (plain, reader, inbuf);
                    }
                }
                // Pre-tunnel traffic (a stock TLS client's Finished): pass it to the decoy.
                tokio::io::AsyncWriteExt::write_all(&mut decoy_writer, &frame).await?;
            }
            frame = decoy_frames.next_frame(), if decoy_open => {
                match frame? {
                    Some(frame) => {
                        if frame.len() >= TLS_HMAC_HEADER && frame[0] == RECORD_APP_DATA {
                            // Re-tag decoy app-data with the ignore chain and XOR it, so the
                            // client can strip the obfuscation before feeding its TLS stack.
                            let mut obscured = frame[TLS_HMAC_HEADER..].to_vec();
                            xor_slice(&mut obscured, &key);
                            let tag = decoy_chain.tag(&obscured);
                            let mut out = Vec::with_capacity(TLS_HMAC_HEADER + obscured.len());
                            out.extend_from_slice(&[RECORD_APP_DATA, 0x03, 0x03]);
                            out.extend_from_slice(
                                &((HMAC_SIZE + obscured.len()) as u16).to_be_bytes(),
                            );
                            out.extend_from_slice(&tag);
                            out.extend_from_slice(&obscured);
                            tokio::io::AsyncWriteExt::write_all(&mut client_writer, &out).await?;
                        } else {
                            tokio::io::AsyncWriteExt::write_all(&mut client_writer, &frame).await?;
                        }
                    }
                    None => {
                        // The decoy closed (bogus key_share, idle timeout, ...). The tunnel does
                        // not depend on it any more, so keep waiting for the client's first
                        // authenticated record instead of failing the connection.
                        decoy_open = false;
                    }
                }
            }
        }
    };
    drop(decoy_writer);

    tracing::debug!("shadow-tls: client authenticated, tunnel established");
    Ok(ShadowTlsAccepted::Tunnel(Box::new(ShadowTlsServerStream {
        reader: client_reader,
        writer: client_writer,
        carry: first_payload,
        carry_off: 0,
        inbuf,
        kdf: key,
        read_chain: verify_chain,
        ignore_chain: HmacChain::new(&password, &server_random, None),
        ignore_armed: true,
        write_chain,
        write_queue: std::collections::VecDeque::new(),
    })))
}

// ---------------------------------------------------------------------------
// Outbound: dials the decoy server and exposes the authenticated tunnel as a
// transport stream. The inner proxy protocol (Shadowsocks, SOCKS, ...) that
// actually relays application traffic is layered on top via `detour`.
// ---------------------------------------------------------------------------

/// ShadowTLS v3 outbound. It establishes a TLS-handshake-looking tunnel to the
/// configured decoy server; the returned [`OutboundStream`] is the authenticated,
/// XOR-obscured byte channel. It intentionally ignores the requested target: the
/// destination is decided by the inner outbound carried inside this tunnel.
pub struct ShadowTlsOutbound {
    tag: String,
    server: SocksAddr,
    config: ShadowTlsConfig,
    dialer: Arc<dyn Dialer>,
    timeout: Duration,
}

impl ShadowTlsOutbound {
    pub fn new(
        tag: impl Into<String>,
        server: SocksAddr,
        password: impl Into<String>,
        server_name: impl Into<String>,
        strict_mode: bool,
        timeout: Duration,
    ) -> Self {
        Self {
            tag: tag.into(),
            server,
            config: ShadowTlsConfig {
                password: password.into(),
                server_name: server_name.into(),
                strict_mode,
                handshake_timeout: timeout,
            },
            dialer: DirectDialer::new("shadowtls-out", timeout),
            timeout,
        }
    }

    pub fn with_dialer(mut self, dialer: Arc<dyn Dialer>) -> Self {
        self.dialer = dialer;
        self
    }

    /// Scopes this outbound's own server-domain resolution to the proxy-server nameserver.
    pub fn with_resolver(mut self, resolver: Option<Arc<dyn DomainResolver>>) -> Self {
        match resolver {
            Some(resolver) => {
                self.dialer =
                    DirectDialer::new_with_resolver("shadowtls-out", self.timeout, resolver);
            }
            // No profile nameserver: fail closed instead of leaking the node domain to the
            // system resolver (cross-profile leakage / possible proxy loop).
            None => {
                self.dialer = DirectDialer::new_strict("shadowtls-out", self.timeout);
            }
        }
        self
    }
}

#[async_trait]
impl Outbound for ShadowTlsOutbound {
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
        tracing::debug!(
            decoy = %format!("{:?}", self.server),
            requested_target = %target.display(),
            "shadowtls: dialing decoy server"
        );
        let stream = tokio::time::timeout(self.timeout, self.dialer.dial_tcp(&self.server))
            .await
            .map_err(|_| {
                OutboundError::Io(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "shadowtls dial timeout",
                ))
            })?
            .map_err(OutboundError::Io)?;
        let tunnel = ShadowTlsStream::connect(stream, &self.config)
            .await
            .map_err(|e| OutboundError::Io(io::Error::other(e.to_string())))?;
        Ok(Box::new(tunnel))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn client_hello_has_authenticated_session_id_shape() {
        let hello = build_client_hello("password", "example.com").unwrap();
        assert_eq!(hello[0], RECORD_HANDSHAKE);
        assert_eq!(hello[TLS_HEADER], HANDSHAKE_CLIENT_HELLO);
        assert_eq!(hello[SESSION_ID_LEN_INDEX], SESSION_ID_SIZE as u8);
        let record_len = u16::from_be_bytes([hello[3], hello[4]]) as usize;
        assert_eq!(hello.len(), TLS_HEADER + record_len);
    }

    #[test]
    fn client_hello_extension_lengths_are_self_consistent() {
        // A real decoy TLS stack parses these length fields strictly (Go crypto/tls rejects a
        // mismatched list length outright), so assert the inner bodies are well-formed.
        let hello = build_client_hello("password", "example.com").unwrap();
        let mut cursor = TLS_HEADER + 4; // record header + handshake header
        cursor += 2 + 32; // legacy_version + random
        let sid_len = hello[cursor] as usize;
        cursor += 1 + sid_len;
        let cipher_len = u16::from_be_bytes([hello[cursor], hello[cursor + 1]]) as usize;
        cursor += 2 + cipher_len;
        let comp_len = hello[cursor] as usize;
        cursor += 1 + comp_len;
        let ext_total = u16::from_be_bytes([hello[cursor], hello[cursor + 1]]) as usize;
        cursor += 2;
        assert_eq!(cursor + ext_total, hello.len());

        let mut saw_key_share = false;
        let mut saw_alpn = false;
        while cursor < hello.len() {
            let ext_type = u16::from_be_bytes([hello[cursor], hello[cursor + 1]]);
            let ext_len = u16::from_be_bytes([hello[cursor + 2], hello[cursor + 3]]) as usize;
            let body = &hello[cursor + 4..cursor + 4 + ext_len];
            match ext_type {
                0x0033 => {
                    let list_len = u16::from_be_bytes([body[0], body[1]]) as usize;
                    assert_eq!(list_len, body.len() - 2, "key_share list length");
                    let key_len = u16::from_be_bytes([body[4], body[5]]) as usize;
                    assert_eq!(key_len, 32);
                    saw_key_share = true;
                }
                0x0010 => {
                    let list_len = u16::from_be_bytes([body[0], body[1]]) as usize;
                    assert_eq!(list_len, body.len() - 2, "ALPN protocol list length");
                    assert_eq!(body[2] as usize, body.len() - 3);
                    saw_alpn = true;
                }
                _ => {}
            }
            cursor += 4 + ext_len;
        }
        assert!(saw_key_share && saw_alpn);
    }

    #[test]
    fn server_verifies_client_hello_auth() {
        let hello = build_client_hello("pw", "example.com").unwrap();
        let users = vec![("u".to_string(), "pw".to_string())];
        assert_eq!(verify_client_hello(&hello, &users), Some(0));
        let wrong = vec![("u".to_string(), "nope".to_string())];
        assert_eq!(verify_client_hello(&hello, &wrong), None);
        assert_eq!(extract_server_name(&hello).as_deref(), Some("example.com"));
    }

    #[test]
    fn session_id_hmac_matches_verification() {
        // Mirror the server-side verification: zero the 4 HMAC bytes, recompute, compare.
        let password = "secret";
        let hello = build_client_hello(password, "cloudflare.com").unwrap();
        let hmac_index = SESSION_ID_START + SESSION_ID_SIZE - HMAC_SIZE;
        let tag_from_client = &hello[hmac_index..hmac_index + HMAC_SIZE];
        let mut verify_input = hello[TLS_HEADER..].to_vec();
        verify_input[hmac_index - TLS_HEADER..hmac_index - TLS_HEADER + HMAC_SIZE].fill(0);
        let mut mac = hmac_sha1(password.as_bytes());
        mac.update(&verify_input);
        let expected = mac.finalize().into_bytes();
        assert_eq!(tag_from_client, &expected[..HMAC_SIZE]);
    }

    #[test]
    fn kdf_and_xor_roundtrip() {
        let key = kdf("pw", &[7u8; 32]);
        let mut data = b"hello shadowtls".to_vec();
        let original = data.clone();
        xor_slice(&mut data, &key);
        assert_ne!(data, original);
        xor_slice(&mut data, &key);
        assert_eq!(data, original);
    }

    #[test]
    fn hmac_chain_is_deterministic_and_ordered() {
        // Sender chain: tag for frame1 then frame2.
        let mut sender = HmacChain::new("pw", &[1u8; 32], Some(b'C'));
        let t1 = sender.tag(b"frame1");
        let t2 = sender.tag(b"frame2");
        assert_ne!(t1, t2, "chain must advance between frames");

        // Receiver chain: verify each frame's tag in order from the same initial state.
        let mut receiver = HmacChain::new("pw", &[1u8; 32], Some(b'C'));
        assert!(receiver.verify(b"frame1", &t1));
        assert!(receiver.verify(b"frame2", &t2));
        assert!(!HmacChain::new("pw", &[1u8; 32], Some(b'C')).verify(b"frame2", &t1));
    }

    /// Builds a minimal TLS 1.3 ServerHello frame carrying a chosen server_random.
    fn build_server_hello(server_random: &[u8; 32]) -> Vec<u8> {
        // Handshake body: type(1)+len(3)+legacy_version(2)+random(32)+sid_len(1)+
        // cipher(2)+compression(1)+extensions_len(2)+supported_versions ext(6)
        let mut body = Vec::new();
        body.push(HANDSHAKE_SERVER_HELLO);
        let inner_len: usize = 2 + 32 + 1 + 2 + 1 + 2 + 6;
        body.extend_from_slice(&[
            (inner_len >> 16) as u8,
            (inner_len >> 8) as u8,
            inner_len as u8,
        ]);
        body.extend_from_slice(&[0x03, 0x03]); // legacy version
        body.extend_from_slice(server_random);
        body.push(0); // empty session id
        body.extend_from_slice(&[0x13, 0x01]); // cipher TLS_AES_128_GCM
        body.push(0); // null compression
        let mut ext = Vec::new();
        push_extension(&mut ext, 43, &[0x03, 0x04]); // supported_versions = TLS1.3
        body.extend_from_slice(&(ext.len() as u16).to_be_bytes());
        body.extend_from_slice(&ext);
        let mut frame = Vec::new();
        frame.push(RECORD_HANDSHAKE);
        frame.extend_from_slice(&[0x03, 0x03]);
        frame.extend_from_slice(&(body.len() as u16).to_be_bytes());
        frame.extend_from_slice(&body);
        frame
    }

    /// Server half of ShadowTLS v3 used to validate the client end-to-end. It authenticates
    /// the ClientHello, sends a ServerHello, then verifies/echoes application-data frames.
    async fn shadowtls_server(mut stream: tokio::io::DuplexStream, password: &str, echo: bool) {
        use tokio::io::AsyncWriteExt;
        // 1. Read ClientHello and verify its session-id HMAC.
        let hello = read_frame(&mut stream).await.unwrap();
        let hmac_index = SESSION_ID_START + SESSION_ID_SIZE - HMAC_SIZE;
        let tag = &hello[hmac_index..hmac_index + HMAC_SIZE];
        let mut verify_input = hello[TLS_HEADER..].to_vec();
        verify_input[hmac_index - TLS_HEADER..hmac_index - TLS_HEADER + HMAC_SIZE].fill(0);
        let mut mac = hmac_sha1(password.as_bytes());
        mac.update(&verify_input);
        let expected = mac.finalize().into_bytes();
        assert_eq!(
            tag,
            &expected[..HMAC_SIZE],
            "server rejected client hello HMAC"
        );

        // 2. Send ServerHello with a fixed server_random.
        let server_random = [0x42u8; 32];
        stream
            .write_all(&build_server_hello(&server_random))
            .await
            .unwrap();

        // 3. Establish chains and echo application data.
        let key = kdf(password, &server_random);
        let mut write_chain = HmacChain::new(password, &server_random, Some(b'S'));
        let mut read_chain = HmacChain::new(password, &server_random, Some(b'C'));
        loop {
            let frame = match read_frame(&mut stream).await {
                Ok(f) => f,
                Err(_) => break,
            };
            if frame.len() < TLS_HMAC_HEADER || frame[0] != RECORD_APP_DATA {
                break;
            }
            let tag = &frame[TLS_HEADER..TLS_HEADER + HMAC_SIZE];
            let payload = &frame[TLS_HMAC_HEADER..];
            assert!(
                read_chain.verify(payload, tag),
                "server: client frame HMAC mismatch"
            );
            let mut plain = payload.to_vec();
            xor_slice(&mut plain, &key);
            if !echo {
                break;
            }
            // Echo it back using the server->client chain.
            let mut obscured = plain.clone();
            xor_slice(&mut obscured, &key);
            let s_tag = write_chain.tag(&obscured);
            let mut out = vec![RECORD_APP_DATA, 0x03, 0x03];
            out.extend_from_slice(&((HMAC_SIZE + obscured.len()) as u16).to_be_bytes());
            out.extend_from_slice(&s_tag);
            out.extend_from_slice(&obscured);
            stream.write_all(&out).await.unwrap();
        }
    }

    #[tokio::test]
    async fn shadowtls_v3_full_duplex_roundtrip() {
        let password = "v3secret";
        let (client, server) = tokio::io::duplex(8192);
        let cfg = ShadowTlsConfig {
            password: password.into(),
            server_name: "example.com".into(),
            strict_mode: false,
            handshake_timeout: std::time::Duration::from_secs(3),
        };
        let server_task = tokio::spawn(shadowtls_server(server, password, true));
        let mut tunnel = ShadowTlsStream::connect(client, &cfg)
            .await
            .expect("handshake succeeds");

        tokio::io::AsyncWriteExt::write_all(&mut tunnel, b"hello-shadowtls")
            .await
            .unwrap();
        tokio::io::AsyncWriteExt::flush(&mut tunnel).await.unwrap();
        let mut reply = [0u8; 64];
        let n = tokio::io::AsyncReadExt::read(&mut tunnel, &mut reply)
            .await
            .unwrap();
        assert_eq!(&reply[..n], b"hello-shadowtls", "echoed plaintext mismatch");

        drop(tunnel);
        server_task.abort();
    }
}
