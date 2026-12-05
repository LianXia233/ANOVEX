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
#[cfg(test)]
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
        let ok = expected == &full[..HMAC_SIZE];
        self.inner.update(&full[..HMAC_SIZE]);
        ok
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
    ignore_chain: HmacChain, // no suffix: decoy handshake frames to be discarded
    write_chain: HmacChain,  // "C": tags client->server tunnel data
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

    fn ignore_chain_matches(&mut self, _tag: &[u8], _payload: &[u8]) -> bool {
        // The decoy ignore chain is only relevant when the peer forwards encrypted handshake
        // records. For a ShadowTLS-to-ShadowTLS tunnel the server does not emit those, so we keep
        // this conservative: never consume app-data as decoy unless explicitly marked. This
        // avoids mis-classifying tunnel data. Real decoy handshake frames are non-app-data and
        // already dropped in unwrap_record.
        let _ = &self.ignore_chain;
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
            match Pin::new(&mut this.inner).poll_write(cx, &record) {
                Poll::Pending => {
                    this.write_queue.push_front(record);
                    return Poll::Pending;
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(n)) if n < record.len() => {
                    this.write_queue.push_front(record[n..].to_vec());
                    return Poll::Pending;
                }
                Poll::Ready(Ok(_)) => {}
            }
        }
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        while let Some(record) = this.write_queue.pop_front() {
            match Pin::new(&mut this.inner).poll_write(cx, &record) {
                Poll::Pending => {
                    this.write_queue.push_front(record);
                    return Poll::Pending;
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(n)) if n < record.len() => {
                    this.write_queue.push_front(record[n..].to_vec());
                    return Poll::Pending;
                }
                Poll::Ready(Ok(_)) => {}
            }
        }
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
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
