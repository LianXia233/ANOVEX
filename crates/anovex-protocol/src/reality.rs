//! REALITY outbound (Xray REALITY client side).
//!
//! REALITY hides a proxy handshake inside an ordinary TLS 1.3 handshake: the client sends a real
//! browser-shaped ClientHello whose `key_share` contains a genuine X25519 ephemeral key. The
//! shared secret between that key and the configured REALITY public key is the *auth key*. The
//! client embeds a timestamp, the short id and an HMAC tag keyed by the auth key into the 32-byte
//! TLS session id. A REALITY server can validate the tag; a passive observer only sees a normal
//! TLS handshake to the cover domain.
//!
//! After the ServerHello is authenticated this module completes the TLS 1.3 key schedule using the
//! very same ephemeral key (the server's `key_share` is used for the ECDHE), so application traffic
//! is carried in real encrypted TLS 1.3 records.

use std::collections::VecDeque;
use std::io;
use std::ops::Range;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aes_gcm::aead::generic_array::GenericArray;
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes128Gcm, Aes256Gcm};
use anovex_common::addr::parse_listen_addr;
use anovex_common::dial::{Dialer, DirectDialer, DomainResolver};
use anovex_route::outbound::{
    Outbound, OutboundError, OutboundKind, OutboundStream, OutboundTarget,
};
use async_trait::async_trait;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use chacha20poly1305::ChaCha20Poly1305;
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256, Sha512};
use subtle::ConstantTimeEq;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use x25519_dalek::x25519;

use crate::utls::{ClientHelloBuilder, Fingerprint};

const TLS_HEADER: usize = 5;
const RECORD_HANDSHAKE: u8 = 22;
const RECORD_APP_DATA: u8 = 23;
const HANDSHAKE_CERTIFICATE: u8 = 11;
const HANDSHAKE_SERVER_HELLO: u8 = 2;
const HANDSHAKE_FINISHED: u8 = 20;
const TLS_RANDOM_SIZE: usize = 32;
const SESSION_ID_SIZE: usize = 32;
const AUTH_TAG_SIZE: usize = 16;
const MAX_RECORD: usize = 16_384 + 256;

/// Private extension used to carry the REALITY authentication tag inside a ServerHello.
pub const REALITY_AUTH_EXTENSION: u16 = 0xaced;

const EXT_KEY_SHARE: u16 = 0x0033;
const GROUP_X25519: u16 = 0x001d;
const CIPHER_AES_128_GCM_SHA256: u16 = 0x1301;
const CIPHER_CHACHA20_POLY1305_SHA256: u16 = 0x1302;
const CIPHER_AES_256_GCM_SHA384: u16 = 0x1303;

type HmacSha256 = Hmac<Sha256>;

/// Errors produced by the REALITY layer.
#[derive(Debug, thiserror::Error)]
pub enum RealityError {
    #[error("io error: {0}")]
    Io(#[from] io::Error),
    #[error("invalid configuration: {0}")]
    Config(String),
    #[error("malformed ServerHello: {0}")]
    BadServerHello(String),
    #[error("REALITY authentication failed")]
    AuthFailed,
    #[error("TLS 1.3 handshake failed: {0}")]
    Tls(String),
    #[error("base64 key decode failed: {0}")]
    Base64(#[from] base64::DecodeError),
    #[error("HKDF output length invalid")]
    HkdfLength,
}

/// Configuration for a REALITY outbound. Kept local to this module so the protocol crate does not
/// depend on the option schema; the caller maps its config into this struct.
#[derive(Debug, Clone)]
pub struct RealityOutboundOptions {
    /// Base64 encoded X25519 private key (the client's REALITY identity).
    pub private_key: String,
    /// Base64 encoded X25519 public key of the REALITY server.
    pub public_key: String,
    /// Hex encoded short id, up to 8 bytes.
    pub short_id: Option<String>,
    /// SNI sent to the server (the cover domain).
    pub server_name: String,
    /// Address of the REALITY server.
    pub server: String,
    pub server_port: u16,
    /// `chrome` / `firefox` / `safari`.
    pub fingerprint: Option<String>,
    pub alpn: Vec<String>,
    pub detour: Option<String>,
    pub connect_timeout: Option<u64>,
}

// ---------------------------------------------------------------------------
// REALITY session id authentication (pure, testable)
// ---------------------------------------------------------------------------

/// Derives the REALITY auth key from an X25519 shared secret and the ClientHello random.
///
/// This mirrors Xray's `hkdf.Key(sha256, ecdh, hello.Random[:20], "REALITY", 32)`.
pub fn derive_auth_key(
    client_private: &[u8; 32],
    server_public: &[u8; 32],
    client_random: &[u8; 32],
) -> Result<[u8; 32], RealityError> {
    let shared = x25519(*client_private, *server_public);
    let hkdf = Hkdf::<Sha256>::new(Some(&client_random[..20]), &shared);
    let mut key = [0u8; 32];
    hkdf.expand(b"REALITY", &mut key)
        .map_err(|_| RealityError::HkdfLength)?;
    Ok(key)
}

/// Builds the 32-byte REALITY-authenticated session id:
/// `timestamp(8, big endian) || short_id(8, zero padded) || HMAC-SHA256(auth_key, first 16)[..16]`.
pub fn build_auth_session_id(auth_key: &[u8; 32], short_id: &[u8], timestamp: u64) -> [u8; 32] {
    let mut session_id = [0u8; SESSION_ID_SIZE];
    session_id[..8].copy_from_slice(&timestamp.to_be_bytes());
    let id_len = short_id.len().min(8);
    session_id[8..8 + id_len].copy_from_slice(&short_id[..id_len]);
    let mut mac =
        <HmacSha256 as Mac>::new_from_slice(auth_key).expect("HMAC-SHA256 accepts 32-byte keys");
    mac.update(&session_id[..16]);
    let tag = mac.finalize().into_bytes();
    session_id[16..].copy_from_slice(&tag[..AUTH_TAG_SIZE]);
    session_id
}

/// Verifies the HMAC tag embedded by [`build_auth_session_id`].
pub fn verify_auth_session_id(auth_key: &[u8; 32], session_id: &[u8]) -> Result<(), RealityError> {
    if session_id.len() != SESSION_ID_SIZE {
        return Err(RealityError::BadServerHello(format!(
            "session id length {} != 32",
            session_id.len()
        )));
    }
    let mut mac =
        <HmacSha256 as Mac>::new_from_slice(auth_key).expect("HMAC-SHA256 accepts 32-byte keys");
    mac.update(&session_id[..16]);
    let tag = mac.finalize().into_bytes();
    if bool::from(mac_verify(&tag[..AUTH_TAG_SIZE], &session_id[16..])) {
        Ok(())
    } else {
        Err(RealityError::AuthFailed)
    }
}

fn mac_verify(expected: &[u8], actual: &[u8]) -> subtle::Choice {
    if expected.len() != actual.len() {
        return subtle::Choice::from(0);
    }
    expected.ct_eq(actual)
}

/// Locates the payload of the REALITY authentication extension in a ServerHello record.
fn auth_extension_range(server_hello: &[u8]) -> Result<Range<usize>, RealityError> {
    let ext_ctx = extension_context(server_hello)?;
    for (ext_type, start, len) in ext_ctx {
        if ext_type == REALITY_AUTH_EXTENSION {
            if len != 32 {
                return Err(RealityError::BadServerHello(format!(
                    "auth extension length {len} != 32"
                )));
            }
            return Ok(start..start + len);
        }
    }
    Err(RealityError::BadServerHello(
        "REALITY auth extension missing".into(),
    ))
}

/// Walks a ServerHello and yields `(extension type, absolute data start, data length)`.
fn extension_context(server_hello: &[u8]) -> Result<Vec<(u16, usize, usize)>, RealityError> {
    if server_hello.len() < TLS_HEADER + 4 {
        return Err(RealityError::BadServerHello("too short".into()));
    }
    let record_len = u16::from_be_bytes([server_hello[3], server_hello[4]]) as usize;
    if server_hello.len() < TLS_HEADER + record_len {
        return Err(RealityError::BadServerHello(
            "record length mismatch".into(),
        ));
    }
    if server_hello[0] != RECORD_HANDSHAKE || server_hello[TLS_HEADER] != HANDSHAKE_SERVER_HELLO {
        return Err(RealityError::BadServerHello("not a ServerHello".into()));
    }
    let hs_len = ((server_hello[6] as usize) << 16)
        | ((server_hello[7] as usize) << 8)
        | server_hello[8] as usize;
    if hs_len + 4 != record_len {
        return Err(RealityError::BadServerHello(
            "handshake length mismatch".into(),
        ));
    }
    let mut cursor = TLS_HEADER + 4; // hs header
    cursor += 2 + TLS_RANDOM_SIZE; // legacy_version + random
    if cursor >= server_hello.len() {
        return Err(RealityError::BadServerHello("truncated random".into()));
    }
    cursor += 1 + server_hello[cursor] as usize; // session id
    cursor += 2 + 1; // cipher suite + compression
    if cursor + 2 > server_hello.len() {
        return Err(RealityError::BadServerHello("truncated extensions".into()));
    }
    let ext_total = u16::from_be_bytes([server_hello[cursor], server_hello[cursor + 1]]) as usize;
    cursor += 2;
    let end = cursor + ext_total;
    if end > server_hello.len() {
        return Err(RealityError::BadServerHello(
            "extensions out of bounds".into(),
        ));
    }
    let mut out = Vec::new();
    while cursor + 4 <= end {
        let ext_type = u16::from_be_bytes([server_hello[cursor], server_hello[cursor + 1]]);
        let len = u16::from_be_bytes([server_hello[cursor + 2], server_hello[cursor + 3]]) as usize;
        cursor += 4;
        if cursor + len > end {
            return Err(RealityError::BadServerHello("extension overflow".into()));
        }
        out.push((ext_type, cursor, len));
        cursor += len;
    }
    Ok(out)
}

/// Verifies the REALITY authentication data carried in a ServerHello.
///
/// The 32-byte tag is HMAC-SHA256 keyed with the auth key over the complete ServerHello with the
/// tag bytes zeroed. Verification is constant-time with respect to the tag.
pub fn verify_server_hello(auth_key: &[u8; 32], server_hello: &[u8]) -> Result<(), RealityError> {
    let range = auth_extension_range(server_hello)?;
    let mut zeroed = server_hello.to_vec();
    zeroed[range.clone()].fill(0);
    let mut mac =
        <HmacSha256 as Mac>::new_from_slice(auth_key).expect("HMAC-SHA256 accepts 32-byte keys");
    mac.update(&zeroed);
    let expected = mac.finalize().into_bytes();
    if bool::from(mac_verify(&expected, &server_hello[range])) {
        Ok(())
    } else {
        Err(RealityError::AuthFailed)
    }
}

/// Builds a ServerHello carrying a valid REALITY auth tag. Used by the tests and by a loopback
/// harness; real servers produce the same layout in their ServerHello.
pub fn build_authenticated_server_hello(
    auth_key: &[u8; 32],
    random: &[u8; 32],
    key_share: &[u8; 32],
) -> Vec<u8> {
    let mut ext = Vec::new();
    let mut ks = Vec::new();
    ks.extend_from_slice(&[0x00, 0x24]); // client_shares length: one 36-byte x25519 entry
    ks.extend_from_slice(&GROUP_X25519.to_be_bytes());
    ks.extend_from_slice(&[0x00, 0x20]);
    ks.extend_from_slice(key_share);
    ext.extend_from_slice(&EXT_KEY_SHARE.to_be_bytes());
    ext.extend_from_slice(&(ks.len() as u16).to_be_bytes());
    ext.extend_from_slice(&ks);
    ext.extend_from_slice(&REALITY_AUTH_EXTENSION.to_be_bytes());
    ext.extend_from_slice(&32u16.to_be_bytes());
    ext.extend_from_slice(&[0u8; 32]);

    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]);
    body.extend_from_slice(random);
    body.push(0); // empty session id
    body.extend_from_slice(&CIPHER_AES_128_GCM_SHA256.to_be_bytes());
    body.push(0); // null compression
    body.extend_from_slice(&(ext.len() as u16).to_be_bytes());
    body.extend_from_slice(&ext);

    let mut frame = Vec::new();
    frame.push(RECORD_HANDSHAKE);
    frame.extend_from_slice(&[0x03, 0x03]);
    frame.extend_from_slice(&((body.len() + 4) as u16).to_be_bytes());
    frame.push(HANDSHAKE_SERVER_HELLO);
    frame.extend_from_slice(&[
        ((body.len() >> 16) & 0xff) as u8,
        ((body.len() >> 8) & 0xff) as u8,
        (body.len() & 0xff) as u8,
    ]);
    frame.extend_from_slice(&body);

    // Fill the auth extension tag now that the full ServerHello is known.
    let range = auth_extension_range(&frame).expect("just built a valid ServerHello");
    let mut zeroed = frame.clone();
    zeroed[range.clone()].fill(0);
    let mut mac =
        <HmacSha256 as Mac>::new_from_slice(auth_key).expect("HMAC-SHA256 accepts 32-byte keys");
    mac.update(&zeroed);
    let tag = mac.finalize().into_bytes();
    frame[range].copy_from_slice(&tag);
    frame
}

#[derive(Debug, Clone, Copy)]
struct ServerHelloInfo {
    #[allow(dead_code)]
    random: [u8; 32],
    cipher: u16,
    key_share: [u8; 32],
}

/// Offset of the session-id length byte in a ServerHello record: TLS record header,
/// handshake header, legacy_version, then random.
const SH_SESSION_ID_LEN_OFFSET: usize = TLS_HEADER + 4 + 2 + TLS_RANDOM_SIZE;

fn parse_server_hello(server_hello: &[u8]) -> Result<ServerHelloInfo, RealityError> {
    // The guard must cover the session-id length byte itself, not just everything before it:
    // a record whose payload is exactly `43 - TLS_HEADER + TLS_HEADER` bytes long used to pass
    // the old `< SH_SESSION_ID_LEN_OFFSET` check and then index one past the end. `panic =
    // "abort"` makes that a remote router kill, since the ClientHello is cleartext and any
    // on-path peer can answer with a truncated ServerHello.
    if server_hello.len() < SH_SESSION_ID_LEN_OFFSET + 1 {
        return Err(RealityError::BadServerHello("too short".into()));
    }
    let mut random = [0u8; 32];
    random.copy_from_slice(&server_hello[TLS_HEADER + 4 + 2..TLS_HEADER + 4 + 2 + 32]);
    let sid_len = server_hello[SH_SESSION_ID_LEN_OFFSET] as usize;
    let cursor = SH_SESSION_ID_LEN_OFFSET + 1 + sid_len;
    // The cipher suite is the 2 bytes right after the session id.
    if server_hello.len() < cursor + 2 {
        return Err(RealityError::BadServerHello(
            "truncated cipher suite".into(),
        ));
    }
    let cipher = u16::from_be_bytes([server_hello[cursor], server_hello[cursor + 1]]);
    let ext_ctx = extension_context(server_hello)?;
    for (ext_type, start, len) in ext_ctx {
        if ext_type != EXT_KEY_SHARE {
            continue;
        }
        let data = &server_hello[start..start + len];
        if data.len() < 2 {
            return Err(RealityError::BadServerHello("empty key_share".into()));
        }
        let mut pos = 2; // skip client_shares length
        while pos + 4 <= data.len() {
            let group = u16::from_be_bytes([data[pos], data[pos + 1]]);
            let key_len = u16::from_be_bytes([data[pos + 2], data[pos + 3]]) as usize;
            pos += 4;
            if pos + key_len > data.len() {
                break;
            }
            if group == GROUP_X25519 && key_len == 32 {
                let mut key_share = [0u8; 32];
                key_share.copy_from_slice(&data[pos..pos + 32]);
                return Ok(ServerHelloInfo {
                    random,
                    cipher,
                    key_share,
                });
            }
            pos += key_len;
        }
    }
    Err(RealityError::BadServerHello(
        "x25519 key_share missing from ServerHello".into(),
    ))
}

// ---------------------------------------------------------------------------
// TLS 1.3 key schedule and record AEAD
// ---------------------------------------------------------------------------

fn hkdf_label(label: &[u8], context: &[u8], len: usize) -> Vec<u8> {
    let full_label_len = label.len() + 6; // "tls13 " prefix
    let mut info = Vec::with_capacity(2 + 1 + full_label_len + 1 + context.len());
    info.extend_from_slice(&(len as u16).to_be_bytes());
    info.push(full_label_len as u8);
    info.extend_from_slice(b"tls13 ");
    info.extend_from_slice(label);
    info.push(context.len() as u8);
    info.extend_from_slice(context);
    info
}

fn expand_from(
    hkdf: &Hkdf<Sha256>,
    label: &[u8],
    context: &[u8],
    len: usize,
) -> Result<Vec<u8>, RealityError> {
    let mut out = vec![0u8; len];
    hkdf.expand(&hkdf_label(label, context, len), &mut out)
        .map_err(|_| RealityError::HkdfLength)?;
    Ok(out)
}

fn expand_secret(
    secret: &[u8],
    label: &[u8],
    context: &[u8],
    len: usize,
) -> Result<Vec<u8>, RealityError> {
    let hkdf = Hkdf::<Sha256>::new(None, secret);
    expand_from(&hkdf, label, context, len)
}

fn transcript_hash(transcript: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(transcript);
    let mut out = [0u8; 32];
    out.copy_from_slice(&hasher.finalize());
    out
}

fn apply_record_nonce(iv: &[u8; 12], seq: u64) -> [u8; 12] {
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(iv);
    for i in 0..8 {
        nonce[4 + i] ^= (seq >> (56 - 8 * i)) as u8;
    }
    nonce
}

#[derive(Clone)]
// The AEAD ciphers are stored inline in the per-connection stream state. Boxing them would add
// an allocation to every record operation for a struct that is itself heap-backed; the size
// difference between variants is acceptable here.
#[allow(clippy::large_enum_variant)]
enum AeadKey {
    Aes128(Aes128Gcm),
    Aes256(Aes256Gcm),
    ChaCha20(ChaCha20Poly1305),
}

impl AeadKey {
    fn from_traffic_secret(secret: &[u8], cipher: u16) -> Result<(Self, [u8; 12]), RealityError> {
        let (key_len, alg) = match cipher {
            CIPHER_AES_128_GCM_SHA256 => (16, 0),
            CIPHER_CHACHA20_POLY1305_SHA256 => (32, 1),
            CIPHER_AES_256_GCM_SHA384 => (32, 2),
            other => {
                return Err(RealityError::Tls(format!(
                    "unsupported cipher suite 0x{other:04x}"
                )))
            }
        };
        let key = expand_secret(secret, b"key", &[], key_len)?;
        let iv_bytes = expand_secret(secret, b"iv", &[], 12)?;
        let mut iv = [0u8; 12];
        iv.copy_from_slice(&iv_bytes);
        let key =
            match alg {
                0 => AeadKey::Aes128(
                    Aes128Gcm::new_from_slice(&key)
                        .map_err(|_| RealityError::Tls("invalid AES-128-GCM key length".into()))?,
                ),
                1 => AeadKey::ChaCha20(ChaCha20Poly1305::new_from_slice(&key).map_err(|_| {
                    RealityError::Tls("invalid ChaCha20-Poly1305 key length".into())
                })?),
                _ => AeadKey::Aes256(
                    Aes256Gcm::new_from_slice(&key)
                        .map_err(|_| RealityError::Tls("invalid AES-256-GCM key length".into()))?,
                ),
            };
        Ok((key, iv))
    }

    fn seal(
        &self,
        iv: &[u8; 12],
        seq: u64,
        aad: &[u8],
        plain: &[u8],
    ) -> Result<Vec<u8>, RealityError> {
        let nonce = apply_record_nonce(iv, seq);
        let payload = Payload { msg: plain, aad };
        let out = match self {
            AeadKey::Aes128(c) => c.encrypt(aes_nonce(&nonce), payload),
            AeadKey::Aes256(c) => c.encrypt(aes_nonce(&nonce), payload),
            AeadKey::ChaCha20(c) => c.encrypt(chacha_nonce(&nonce), payload),
        };
        out.map_err(|_| RealityError::Tls("AEAD seal failed".into()))
    }

    fn open(
        &self,
        iv: &[u8; 12],
        seq: u64,
        aad: &[u8],
        cipher: &[u8],
    ) -> Result<Vec<u8>, RealityError> {
        let nonce = apply_record_nonce(iv, seq);
        let payload = Payload { msg: cipher, aad };
        let out = match self {
            AeadKey::Aes128(c) => c.decrypt(aes_nonce(&nonce), payload),
            AeadKey::Aes256(c) => c.decrypt(aes_nonce(&nonce), payload),
            AeadKey::ChaCha20(c) => c.decrypt(chacha_nonce(&nonce), payload),
        };
        out.map_err(|_| RealityError::Tls("AEAD open failed".into()))
    }
}

fn aes_nonce(nonce: &[u8; 12]) -> &GenericArray<u8, aes_gcm::aead::generic_array::typenum::U12> {
    GenericArray::from_slice(nonce)
}

fn chacha_nonce(nonce: &[u8; 12]) -> &GenericArray<u8, aes_gcm::aead::generic_array::typenum::U12> {
    GenericArray::from_slice(nonce)
}

async fn read_record(stream: &mut TcpStream) -> Result<([u8; TLS_HEADER], Vec<u8>), RealityError> {
    let mut header = [0u8; TLS_HEADER];
    stream.read_exact(&mut header).await?;
    let len = u16::from_be_bytes([header[3], header[4]]) as usize;
    if len > MAX_RECORD {
        return Err(RealityError::Tls(format!("record too large: {len}")));
    }
    let mut payload = vec![0u8; len];
    stream.read_exact(&mut payload).await?;
    Ok((header, payload))
}

/// Decrypts one TLS 1.3 record and returns its inner content type and content.
fn decrypt_inner(
    key: &AeadKey,
    iv: &[u8; 12],
    seq: u64,
    header: &[u8; TLS_HEADER],
    ciphertext: &[u8],
) -> Result<(u8, Vec<u8>), RealityError> {
    let plain = key.open(iv, seq, header, ciphertext)?;
    // RFC 8446 §5.2: TLSInnerPlaintext = content || ContentType || zeros. Strip the zero
    // padding first, then the last non-zero byte is the inner content type.
    let mut end = plain.len();
    while end > 0 && plain[end - 1] == 0 {
        end -= 1;
    }
    if end == 0 {
        return Err(RealityError::Tls("empty TLS 1.3 inner plaintext".into()));
    }
    let content_type = plain[end - 1];
    Ok((content_type, plain[..end - 1].to_vec()))
}

/// Completes the TLS 1.3 handshake after the authenticated ServerHello and returns the
/// application-direction AEAD keys.
async fn complete_tls13_handshake(
    stream: &mut TcpStream,
    transcript: &mut Vec<u8>,
    hello: &ServerHelloInfo,
    client_private: &[u8; 32],
    xray_auth_key: Option<[u8; 32]>,
) -> Result<(AeadKey, [u8; 12], AeadKey, [u8; 12], Vec<u8>), RealityError> {
    if hello.cipher != CIPHER_AES_128_GCM_SHA256 && hello.cipher != CIPHER_CHACHA20_POLY1305_SHA256
    {
        return Err(RealityError::Tls(format!(
            "REALITY requires a SHA-256 cipher suite, server selected 0x{:04x}",
            hello.cipher
        )));
    }
    let ecdhe = x25519(*client_private, hello.key_share);

    let early = Hkdf::<Sha256>::new(None, &[0u8; 32]);
    let derived = expand_from(&early, b"derived", &[], 32)?;
    let handshake_hkdf = Hkdf::<Sha256>::new(Some(&derived), &ecdhe);
    let hs_hash = transcript_hash(transcript);
    let c_hs = expand_from(&handshake_hkdf, b"c hs traffic", &hs_hash, 32)?;
    let s_hs = expand_from(&handshake_hkdf, b"s hs traffic", &hs_hash, 32)?;
    let (server_key, server_iv) = AeadKey::from_traffic_secret(&s_hs, hello.cipher)?;
    let (client_key, client_iv) = AeadKey::from_traffic_secret(&c_hs, hello.cipher)?;

    let mut read_seq = 0u64;
    let mut handshake_buf = Vec::new();
    // A TLS 1.3 handshake from a real server is a handful of tens-of-kB messages. `read_record`
    // caps a *single* record but nothing bounded the accumulated buffer, so a server (or, on the
    // xray path where the ServerHello is not yet authenticated, anyone on path) could keep
    // emitting type-22 records and grow client memory without limit.
    const MAX_HANDSHAKE_BUF: usize = 256 * 1024;
    let mut server_finished = false;
    let mut cert_verified = false;
    while !server_finished {
        let (header, payload) = read_record(stream).await?;
        let (content_type, content) =
            decrypt_inner(&server_key, &server_iv, read_seq, &header, &payload)?;
        read_seq += 1;
        if content_type == 22 {
            if handshake_buf.len() + content.len() > MAX_HANDSHAKE_BUF {
                return Err(RealityError::Tls("TLS handshake too large".into()));
            }
            handshake_buf.extend_from_slice(&content);
        } else if content_type == 21 {
            return Err(RealityError::Tls("server closed during handshake".into()));
        } else {
            return Err(RealityError::Tls(format!(
                "unexpected inner content type {content_type} during handshake"
            )));
        }
        while handshake_buf.len() >= 4 {
            let msg_len = ((handshake_buf[1] as usize) << 16)
                | ((handshake_buf[2] as usize) << 8)
                | handshake_buf[3] as usize;
            if handshake_buf.len() < 4 + msg_len {
                break;
            }
            let msg: Vec<u8> = handshake_buf.drain(..4 + msg_len).collect();
            if msg[0] == HANDSHAKE_CERTIFICATE {
                if let Some(auth_key) = xray_auth_key {
                    verify_xray_certificate(&auth_key, &msg)?;
                    cert_verified = true;
                }
            } else if msg[0] == HANDSHAKE_FINISHED {
                if xray_auth_key.is_some() && !cert_verified {
                    return Err(RealityError::AuthFailed);
                }
                let finished_key = expand_secret(&s_hs, b"finished", &[], 32)?;
                let mut mac = <HmacSha256 as Mac>::new_from_slice(&finished_key)
                    .expect("HMAC-SHA256 accepts 32-byte keys");
                mac.update(&transcript_hash(transcript));
                let expected = mac.finalize().into_bytes();
                if msg.len() < 4 + 32 || !bool::from(mac_verify(&expected, &msg[4..4 + 32])) {
                    return Err(RealityError::Tls(
                        "server Finished verification failed".into(),
                    ));
                }
                server_finished = true;
            }
            transcript.extend_from_slice(&msg);
        }
    }

    let c_finished_key = expand_secret(&c_hs, b"finished", &[], 32)?;
    let mut mac = <HmacSha256 as Mac>::new_from_slice(&c_finished_key)
        .expect("HMAC-SHA256 accepts 32-byte keys");
    mac.update(&transcript_hash(transcript));
    let verify_data = mac.finalize().into_bytes();
    let mut finished = vec![HANDSHAKE_FINISHED, 0, 0, 32];
    finished.extend_from_slice(&verify_data);

    // RFC 8446 §7.1: `*_ap_traffic` is derived from ClientHello..server Finished. The client
    // Finished below is not part of that transcript (it only feeds the resumption secret).
    let derived2 = expand_from(&handshake_hkdf, b"derived", &[], 32)?;
    let master = Hkdf::<Sha256>::new(Some(&derived2), &[0u8; 32]);
    let app_hash = transcript_hash(transcript);
    let c_ap = expand_from(&master, b"c ap traffic", &app_hash, 32)?;
    let s_ap = expand_from(&master, b"s ap traffic", &app_hash, 32)?;
    transcript.extend_from_slice(&finished);

    // TLSInnerPlaintext = Finished handshake message || content_type(22). The record header is
    // part of the AEAD additional data and must contain the *ciphertext* length.
    let mut inner = finished.clone();
    inner.push(22u8);
    let ciphertext_len = inner.len() + 16; // AEAD tag
    let mut record_header = [RECORD_APP_DATA, 0x03, 0x03, 0, 0];
    record_header[3] = (ciphertext_len >> 8) as u8;
    record_header[4] = ciphertext_len as u8;
    let encrypted = client_key.seal(&client_iv, 0, &record_header, &inner)?;
    debug_assert_eq!(encrypted.len(), ciphertext_len);
    stream.write_all(&record_header).await?;
    stream.write_all(&encrypted).await?;

    let (read_key, read_iv) = AeadKey::from_traffic_secret(&s_ap, hello.cipher)?;
    let (write_key, write_iv) = AeadKey::from_traffic_secret(&c_ap, hello.cipher)?;
    Ok((read_key, read_iv, write_key, write_iv, s_ap))
}

// ---------------------------------------------------------------------------
// Established tunnel
// ---------------------------------------------------------------------------

/// A TLS 1.3 record layer over the REALITY connection. Application data is encrypted with the
/// traffic keys derived from the authenticated handshake.
pub struct RealityStream<S> {
    inner: S,
    read_key: AeadKey,
    read_iv: [u8; 12],
    read_secret: Vec<u8>,
    read_seq: u64,
    write_key: AeadKey,
    write_iv: [u8; 12],
    write_seq: u64,
    cipher: u16,
    read_plain: Vec<u8>,
    read_off: usize,
    read_header: [u8; TLS_HEADER],
    read_header_len: usize,
    /// Payload of the record currently being read, plus how many bytes have landed so far.
    /// A TLS record routinely spans many TCP segments, so this must survive `Poll::Pending`;
    /// keeping it on the stack silently lost the first N bytes of every multi-segment record
    /// and made the next 5 ciphertext bytes be parsed as a record header.
    read_payload: Vec<u8>,
    read_payload_len: usize,
    write_queue: VecDeque<Vec<u8>>,
}

impl<S> RealityStream<S> {
    fn rotate_read_key(&mut self) -> Result<(), RealityError> {
        let next = expand_secret(&self.read_secret, b"traffic upd", &[], 32)?;
        let (key, iv) = AeadKey::from_traffic_secret(&next, self.cipher)?;
        self.read_key = key;
        self.read_iv = iv;
        self.read_secret = next;
        self.read_seq = 0;
        Ok(())
    }
}

impl<S: AsyncRead + Unpin> RealityStream<S> {
    fn poll_read_records(
        &mut self,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            if self.read_off < self.read_plain.len() {
                let remaining = &self.read_plain[self.read_off..];
                let n = remaining.len().min(buf.remaining());
                buf.put_slice(&remaining[..n]);
                self.read_off += n;
                return Poll::Ready(Ok(()));
            }
            self.read_plain.clear();
            self.read_off = 0;

            while self.read_header_len < TLS_HEADER {
                let mut rb = ReadBuf::new(&mut self.read_header[self.read_header_len..]);
                match Pin::new(&mut self.inner).poll_read(cx, &mut rb) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Ready(Ok(())) if rb.filled().is_empty() => return Poll::Ready(Ok(())),
                    Poll::Ready(Ok(())) => self.read_header_len += rb.filled().len(),
                }
            }
            let header = self.read_header;
            self.read_header_len = 0;
            let len = u16::from_be_bytes([header[3], header[4]]) as usize;
            if len > MAX_RECORD {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "TLS record too large",
                )));
            }
            // Resume an interrupted record instead of restarting it: `len` is re-derived from
            // the same (already complete) header, so a partial payload from a previous poll is
            // still valid.
            if self.read_payload_len > len {
                self.read_payload_len = 0;
            }
            if self.read_payload.len() < len {
                self.read_payload.resize(len, 0);
            }
            while self.read_payload_len < len {
                let mut rb = ReadBuf::new(&mut self.read_payload[self.read_payload_len..len]);
                match Pin::new(&mut self.inner).poll_read(cx, &mut rb) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Ready(Ok(())) if rb.filled().is_empty() => {
                        self.read_payload_len = 0;
                        return Poll::Ready(Ok(()));
                    }
                    Poll::Ready(Ok(())) => self.read_payload_len += rb.filled().len(),
                }
            }
            let payload = &self.read_payload[..len];
            let seq = self.read_seq;
            let decrypted = decrypt_inner(&self.read_key, &self.read_iv, seq, &header, payload);
            self.read_payload_len = 0;
            let (content_type, content) = match decrypted {
                Ok(v) => v,
                Err(e) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        e.to_string(),
                    )))
                }
            };
            self.read_seq += 1;
            match content_type {
                23 => {
                    self.read_plain = content;
                    self.read_off = 0;
                }
                24 => {
                    if let Err(e) = self.rotate_read_key() {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            e.to_string(),
                        )));
                    }
                }
                21 => return Poll::Ready(Ok(())), // close_notify
                22 => continue,                   // post-handshake handshake messages
                other => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("unexpected TLS inner content type {other}"),
                    )))
                }
            }
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for RealityStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.get_mut().poll_read_records(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> RealityStream<S> {
    fn queue_records(&mut self, payload: &[u8]) -> Result<(), RealityError> {
        for chunk in payload.chunks(16_384) {
            // content || content_type(23), and the AAD length is the ciphertext length.
            let mut inner = Vec::with_capacity(chunk.len() + 1);
            inner.extend_from_slice(chunk);
            inner.push(23u8);
            let ciphertext_len = inner.len() + 16;
            let mut header = [RECORD_APP_DATA, 0x03, 0x03, 0, 0];
            header[3] = (ciphertext_len >> 8) as u8;
            header[4] = ciphertext_len as u8;
            let encrypted = self
                .write_key
                .seal(&self.write_iv, self.write_seq, &header, &inner)?;
            debug_assert_eq!(encrypted.len(), ciphertext_len);
            self.write_seq += 1;
            let mut record = Vec::with_capacity(TLS_HEADER + encrypted.len());
            record.extend_from_slice(&header);
            record.extend_from_slice(&encrypted);
            self.write_queue.push_back(record);
        }
        Ok(())
    }

    fn flush_queue(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while let Some(record) = self.write_queue.pop_front() {
            let mut sent = 0;
            while sent < record.len() {
                match Pin::new(&mut self.inner).poll_write(cx, &record[sent..]) {
                    Poll::Pending => {
                        if sent > 0 {
                            self.write_queue.push_front(record[sent..].to_vec());
                        } else {
                            self.write_queue.push_front(record);
                        }
                        return Poll::Pending;
                    }
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Ready(Ok(0)) => {
                        self.write_queue.push_front(record[sent..].to_vec());
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::WriteZero,
                            "TLS record write returned zero",
                        )));
                    }
                    Poll::Ready(Ok(n)) => sent += n,
                }
            }
        }
        Pin::new(&mut self.inner).poll_flush(cx)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for RealityStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let this = self.get_mut();
        if let Err(e) = this.queue_records(buf) {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::InvalidData,
                e.to_string(),
            )));
        }
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.get_mut().flush_queue(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match this.flush_queue(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut this.inner).poll_shutdown(cx),
            other => other,
        }
    }
}

// ---------------------------------------------------------------------------
// Outbound
// ---------------------------------------------------------------------------

pub struct RealityOutbound {
    tag: String,
    options: RealityOutboundOptions,
    dialer: Arc<dyn Dialer>,
    timeout: Duration,
}

impl RealityOutbound {
    pub fn new(tag: impl Into<String>, options: RealityOutboundOptions) -> Self {
        let timeout = Duration::from_secs(options.connect_timeout.unwrap_or(10));
        Self {
            tag: tag.into(),
            options,
            dialer: DirectDialer::new("reality-out", timeout),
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
                    DirectDialer::new_with_resolver("reality-out", self.timeout, resolver);
            }
            // No profile nameserver: fail closed instead of leaking the node domain to the
            // system resolver (cross-profile leakage / possible proxy loop).
            None => {
                self.dialer = DirectDialer::new_strict("reality-out", self.timeout);
            }
        }
        self
    }

    fn parse_keys(&self) -> Result<([u8; 32], [u8; 32]), RealityError> {
        let decode_key = |value: &str| -> Result<[u8; 32], RealityError> {
            let bytes = STANDARD.decode(value.trim())?;
            if bytes.len() != 32 {
                return Err(RealityError::Config(
                    "X25519 key must decode to exactly 32 bytes".into(),
                ));
            }
            let mut out = [0u8; 32];
            out.copy_from_slice(&bytes);
            Ok(out)
        };
        Ok((
            decode_key(&self.options.private_key)?,
            decode_key(&self.options.public_key)?,
        ))
    }

    fn short_id_bytes(&self) -> Result<Vec<u8>, RealityError> {
        let Some(hex) = self.options.short_id.as_deref() else {
            return Ok(Vec::new());
        };
        if hex.len() % 2 != 0 || hex.len() > 16 {
            return Err(RealityError::Config(
                "short_id must be at most 8 bytes of hex".into(),
            ));
        }
        let mut out = Vec::with_capacity(hex.len() / 2);
        for pair in hex.as_bytes().chunks(2) {
            let hi =
                hex_val(pair[0]).ok_or_else(|| RealityError::Config("bad short_id hex".into()))?;
            let lo =
                hex_val(pair[1]).ok_or_else(|| RealityError::Config("bad short_id hex".into()))?;
            out.push((hi << 4) | lo);
        }
        Ok(out)
    }
}

fn to_outbound_error(err: RealityError) -> OutboundError {
    OutboundError::Io(io::Error::other(err.to_string()))
}

fn hex_val(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

#[async_trait]
impl Outbound for RealityOutbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn kind(&self) -> OutboundKind {
        OutboundKind::Proxy
    }

    async fn connect(
        &self,
        _target: &OutboundTarget,
    ) -> Result<Box<dyn OutboundStream>, OutboundError> {
        let (private_key, server_public) = self.parse_keys().map_err(to_outbound_error)?;
        let short_id = self.short_id_bytes().map_err(to_outbound_error)?;
        let fingerprint = self
            .options
            .fingerprint
            .as_deref()
            .and_then(Fingerprint::parse)
            .unwrap_or(Fingerprint::Chrome);
        let server_name = if self.options.server_name.is_empty() {
            self.options.server.clone()
        } else {
            self.options.server_name.clone()
        };

        let mut builder = ClientHelloBuilder::new(fingerprint)
            .server_name(server_name)
            .alpn(self.options.alpn.clone());
        let hello = builder.build_with_secrets();
        let auth_key = derive_auth_key(&private_key, &server_public, &hello.random)
            .map_err(to_outbound_error)?;
        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let session_id = build_auth_session_id(&auth_key, &short_id, timestamp);
        builder = builder.session_id(session_id.to_vec());
        let hello = builder.build_deterministic(hello.random, hello.ephemeral_private);

        let server = parse_listen_addr(&self.options.server, self.options.server_port)
            .map_err(|e| OutboundError::Invalid(format!("invalid REALITY server address: {e}")))?;
        let mut stream = tokio::time::timeout(self.timeout, self.dialer.dial_tcp(&server))
            .await
            .map_err(|_| {
                OutboundError::Io(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "REALITY dial timeout",
                ))
            })?
            .map_err(OutboundError::Io)?;

        stream.write_all(&hello.raw).await?;
        stream.flush().await?;

        let server_hello = loop {
            let (header, payload) = read_record(&mut stream).await.map_err(|e| {
                OutboundError::Io(io::Error::other(format!("REALITY ServerHello read: {e}")))
            })?;
            let mut frame = Vec::with_capacity(TLS_HEADER + payload.len());
            frame.extend_from_slice(&header);
            frame.extend_from_slice(&payload);
            if header[0] == RECORD_HANDSHAKE
                && !payload.is_empty()
                && payload[0] == HANDSHAKE_SERVER_HELLO
            {
                break frame;
            }
        };
        verify_server_hello(&auth_key, &server_hello).map_err(|e| {
            OutboundError::Io(io::Error::other(format!(
                "REALITY authentication failed: {e}"
            )))
        })?;
        let info = parse_server_hello(&server_hello).map_err(|e| {
            OutboundError::Io(io::Error::other(format!("REALITY ServerHello parse: {e}")))
        })?;

        let mut transcript = Vec::new();
        transcript.extend_from_slice(&hello.raw[TLS_HEADER..]);
        transcript.extend_from_slice(&server_hello[TLS_HEADER..]);
        let (read_key, read_iv, write_key, write_iv, read_secret) = complete_tls13_handshake(
            &mut stream,
            &mut transcript,
            &info,
            &hello.ephemeral_private,
            None,
        )
        .await
        .map_err(|e| OutboundError::Io(io::Error::other(format!("REALITY TLS handshake: {e}"))))?;

        Ok(Box::new(RealityStream {
            inner: stream,
            read_key,
            read_iv,
            read_secret,
            read_seq: 0,
            write_key,
            write_iv,
            write_seq: 0,
            cipher: info.cipher,
            read_plain: Vec::new(),
            read_off: 0,
            read_header: [0u8; TLS_HEADER],
            read_header_len: 0,
            read_payload: Vec::new(),
            read_payload_len: 0,
            write_queue: VecDeque::new(),
        }))
    }

    async fn connect_udp(
        &self,
        _target: &OutboundTarget,
    ) -> Result<tokio::net::UdpSocket, OutboundError> {
        Err(OutboundError::NotSupported(format!(
            "{} does not support UDP",
            self.tag
        )))
    }
}

pub fn decode_xray_pubkey(value: &str) -> Result<[u8; 32], RealityError> {
    let trimmed = value.trim();
    let bytes = URL_SAFE_NO_PAD
        .decode(trimmed)
        .or_else(|_| STANDARD.decode(trimmed))?;
    if bytes.len() != 32 {
        return Err(RealityError::Config(
            "REALITY public_key must decode to 32 bytes".into(),
        ));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

fn parse_short_id_hex(hex: Option<&str>) -> Result<Vec<u8>, RealityError> {
    let Some(hex) = hex.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(Vec::new());
    };
    if hex.len() % 2 != 0 || hex.len() > 16 {
        return Err(RealityError::Config(
            "short_id must be at most 8 bytes of hex".into(),
        ));
    }
    let mut out = Vec::with_capacity(hex.len() / 2);
    for pair in hex.as_bytes().chunks(2) {
        let hi = hex_val(pair[0]).ok_or_else(|| RealityError::Config("bad short_id hex".into()))?;
        let lo = hex_val(pair[1]).ok_or_else(|| RealityError::Config("bad short_id hex".into()))?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

/// Verifies an Xray-core REALITY TLS 1.3 `Certificate` message:
/// leaf Ed25519 public key authenticated via `HMAC-SHA512(auth_key, ed25519_pubkey) == sig_64`.
pub fn verify_xray_certificate(auth_key: &[u8; 32], cert_msg: &[u8]) -> Result<(), RealityError> {
    if cert_msg.len() < 8 || cert_msg[0] != HANDSHAKE_CERTIFICATE {
        return Err(RealityError::AuthFailed);
    }
    let ctx_len = cert_msg[4] as usize;
    let list_off = 5 + ctx_len;
    if cert_msg.len() < list_off + 6 {
        return Err(RealityError::AuthFailed);
    }
    let cert_len = ((cert_msg[list_off + 3] as usize) << 16)
        | ((cert_msg[list_off + 4] as usize) << 8)
        | cert_msg[list_off + 5] as usize;
    let der_start = list_off + 6;
    let der_end = der_start + cert_len;
    if cert_msg.len() < der_end || cert_len < 100 {
        return Err(RealityError::AuthFailed);
    }
    let der = &cert_msg[der_start..der_end];
    // X.509 Ed25519 SPKI marker: OID 1.3.101.112 + BIT STRING (33 bytes, 0 unused bits)
    const ED25519_SPKI_PREFIX: &[u8] = &[0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00];
    let spki_pos = der
        .windows(ED25519_SPKI_PREFIX.len())
        .position(|w| w == ED25519_SPKI_PREFIX)
        .ok_or(RealityError::AuthFailed)?;
    let pk_start = spki_pos + ED25519_SPKI_PREFIX.len();
    if pk_start + 32 > der.len() {
        return Err(RealityError::AuthFailed);
    }
    let pubkey = &der[pk_start..pk_start + 32];
    // Trailing signatureValue: BIT STRING `03 41 00 <64 bytes>`
    if der.len() < 67 || der[der.len() - 67..der.len() - 64] != [0x03, 0x41, 0x00] {
        return Err(RealityError::AuthFailed);
    }
    let sig = &der[der.len() - 64..];
    type HmacSha512 = Hmac<Sha512>;
    let mut mac =
        <HmacSha512 as Mac>::new_from_slice(auth_key).expect("HMAC-SHA512 accepts 32-byte keys");
    mac.update(pubkey);
    let expected = mac.finalize().into_bytes();
    if bool::from(mac_verify(&expected, sig)) {
        Ok(())
    } else {
        Err(RealityError::AuthFailed)
    }
}

/// Performs an Xray-core compatible REALITY TLS 1.3 handshake over `stream`.
pub async fn connect_xray_reality(
    mut stream: TcpStream,
    server_name: &str,
    public_key: &str,
    short_id: Option<&str>,
    fingerprint: Option<&str>,
    alpn: Vec<String>,
) -> Result<RealityStream<TcpStream>, RealityError> {
    let server_public = decode_xray_pubkey(public_key)?;
    let short_id_bytes = parse_short_id_hex(short_id)?;
    let fp = fingerprint
        .and_then(Fingerprint::parse)
        .unwrap_or(Fingerprint::Chrome);

    let mut builder = ClientHelloBuilder::new(fp)
        .server_name(server_name.to_string())
        .alpn(alpn);
    let zeroed_hello = builder
        .clone()
        .session_id(vec![0u8; SESSION_ID_SIZE])
        .build_with_secrets();
    let auth_key = derive_auth_key(
        &zeroed_hello.ephemeral_private,
        &server_public,
        &zeroed_hello.random,
    )?;

    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as u32;
    let mut plain = [0u8; 16];
    plain[..4].copy_from_slice(&[1, 8, 1, 0]);
    plain[4..8].copy_from_slice(&ts.to_be_bytes());
    let copy_len = short_id_bytes.len().min(8);
    plain[8..8 + copy_len].copy_from_slice(&short_id_bytes[..copy_len]);

    let aes_key = Aes128Gcm::new_from_slice(&auth_key[..16])
        .map_err(|_| RealityError::Tls("invalid REALITY AEAD key".into()))?;
    let nonce: [u8; 12] = zeroed_hello.random[20..32].try_into().unwrap();
    let sealed_sid = aes_key
        .encrypt(
            GenericArray::from_slice(&nonce),
            Payload {
                msg: &plain,
                aad: &zeroed_hello.raw[TLS_HEADER..],
            },
        )
        .map_err(|_| RealityError::Tls("REALITY session_id seal failed".into()))?;

    builder = builder.session_id(sealed_sid);
    let hello = builder.build_deterministic(zeroed_hello.random, zeroed_hello.ephemeral_private);
    stream.write_all(&hello.raw).await?;
    stream.flush().await?;

    let server_hello = loop {
        let (header, payload) = read_record(&mut stream).await?;
        let mut frame = Vec::with_capacity(TLS_HEADER + payload.len());
        frame.extend_from_slice(&header);
        frame.extend_from_slice(&payload);
        if header[0] == RECORD_HANDSHAKE
            && !payload.is_empty()
            && payload[0] == HANDSHAKE_SERVER_HELLO
        {
            break frame;
        }
    };
    let info = parse_server_hello(&server_hello)?;
    let mut transcript = Vec::new();
    transcript.extend_from_slice(&hello.raw[TLS_HEADER..]);
    transcript.extend_from_slice(&server_hello[TLS_HEADER..]);
    let (read_key, read_iv, write_key, write_iv, read_secret) = complete_tls13_handshake(
        &mut stream,
        &mut transcript,
        &info,
        &hello.ephemeral_private,
        Some(auth_key),
    )
    .await?;

    Ok(RealityStream {
        inner: stream,
        read_key,
        read_iv,
        read_secret,
        read_seq: 0,
        write_key,
        write_iv,
        write_seq: 0,
        cipher: info.cipher,
        read_plain: Vec::new(),
        read_off: 0,
        read_header: [0u8; TLS_HEADER],
        read_header_len: 0,
        read_payload: Vec::new(),
        read_payload_len: 0,
        write_queue: VecDeque::new(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::RngCore;

    fn fixed_auth_key() -> [u8; 32] {
        let mut key = [0u8; 32];
        for (i, byte) in key.iter_mut().enumerate() {
            *byte = (i as u8).wrapping_mul(7).wrapping_add(3);
        }
        key
    }

    /// Regression for the off-by-one in `parse_server_hello`'s length guard: a record whose
    /// payload is exactly long enough to hold the random but not the session-id length byte
    /// used to index past the end. With `panic = "abort"` that was a remote router kill,
    /// because the ClientHello is cleartext and any on-path peer can reply with a truncated
    /// ServerHello.
    #[test]
    fn truncated_server_hello_lengths_are_rejected_not_panicking() {
        let key = fixed_auth_key();
        let mut random = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut random);
        let mut share = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut share);
        let hello = build_authenticated_server_hello(&key, &random, &share);
        assert!(
            parse_server_hello(&hello).is_ok(),
            "the full reference ServerHello must still parse"
        );

        // Every prefix shorter than the full message must return Err, never panic.
        for len in 0..hello.len() {
            let prefix = hello[..len].to_vec();
            let res = std::panic::catch_unwind(move || parse_server_hello(&prefix));
            match res {
                Err(_) => panic!("parse_server_hello panicked on a {len}-byte ServerHello prefix"),
                Ok(Ok(_)) => {
                    panic!("a {len}-byte ServerHello prefix must not parse as a full message")
                }
                Ok(Err(_)) => {}
            }
        }

        // The exact previously-fatal shape: header + handshake header + version + random,
        // nothing else.
        let minimal = vec![0u8; SH_SESSION_ID_LEN_OFFSET];
        assert!(parse_server_hello(&minimal).is_err());
        // ... and one byte longer, where the length byte is read but the cipher suite is not.
        let mut plus_one = minimal.clone();
        plus_one.push(0x00);
        assert!(parse_server_hello(&plus_one).is_err());
        let mut plus_three = minimal.clone();
        plus_three.extend_from_slice(&[0x00, 0x13, 0x01]);
        assert!(parse_server_hello(&plus_three).is_err());
    }

    #[test]
    fn auth_session_id_has_expected_length_and_layout() {
        let key = fixed_auth_key();
        let sid = build_auth_session_id(&key, &[0xde, 0xad, 0xbe, 0xef], 0x0102_0304_0506_0708);
        assert_eq!(sid.len(), 32);
        assert_eq!(&sid[..8], &0x0102_0304_0506_0708u64.to_be_bytes());
        assert_eq!(&sid[8..12], &[0xde, 0xad, 0xbe, 0xef]);
        assert_eq!(sid[12], 0); // zero padded short id
        verify_auth_session_id(&key, &sid).expect("valid session id should verify");
    }

    #[test]
    fn verify_correct_server_hello_succeeds() {
        let key = fixed_auth_key();
        let mut random = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut random);
        let mut share = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut share);
        let hello = build_authenticated_server_hello(&key, &random, &share);
        verify_server_hello(&key, &hello).expect("valid auth tag must verify");
        let info = parse_server_hello(&hello).expect("ServerHello must parse");
        assert_eq!(info.random, random);
        assert_eq!(info.key_share, share);
        assert_eq!(info.cipher, CIPHER_AES_128_GCM_SHA256);
    }

    #[test]
    fn verify_tampered_server_hello_fails() {
        let key = fixed_auth_key();
        let random = [0x11u8; 32];
        let share = [0x22u8; 32];
        let hello = build_authenticated_server_hello(&key, &random, &share);
        let mut tampered = hello.clone();
        let random_offset = TLS_HEADER + 4 + 2;
        tampered[random_offset] ^= 0xff; // flip a server random byte
        assert!(verify_server_hello(&key, &tampered).is_err());

        let mut tampered_tag = hello;
        let range = auth_extension_range(&tampered_tag).unwrap();
        tampered_tag[range.start] ^= 0x01; // flip one auth tag byte
        assert!(verify_server_hello(&key, &tampered_tag).is_err());
    }

    #[test]
    fn auth_key_is_bound_to_private_key_and_random() {
        let server_pub = [0x33u8; 32];
        let random = [0x44u8; 32];
        let k1 = derive_auth_key(&[0x01u8; 32], &server_pub, &random).unwrap();
        let k2 = derive_auth_key(&[0x02u8; 32], &server_pub, &random).unwrap();
        let k3 = derive_auth_key(&[0x01u8; 32], &server_pub, &[0x45u8; 32]).unwrap();
        assert_ne!(k1, k2);
        assert_ne!(k1, k3);
        assert_eq!(
            k1,
            derive_auth_key(&[0x01u8; 32], &server_pub, &random).unwrap()
        );
    }

    #[test]
    fn verify_auth_session_id_rejects_tampering() {
        let key = fixed_auth_key();
        let sid = build_auth_session_id(&key, b"abc", 1);
        let mut bad = sid;
        bad[9] ^= 0x01;
        assert!(verify_auth_session_id(&key, &bad).is_err());
        assert!(verify_auth_session_id(&[0xfeu8; 32], &sid).is_err());
    }

    #[test]
    fn xray_certificate_hmac_verifies_ed25519_cert() {
        let auth_key = fixed_auth_key();
        let pubkey = [0x55u8; 32];
        type HmacSha512 = Hmac<Sha512>;
        let mut mac = <HmacSha512 as Mac>::new_from_slice(&auth_key).unwrap();
        mac.update(&pubkey);
        let sig = mac.finalize().into_bytes();

        let mut der = vec![0x30, 0x82, 0x01, 0x00];
        der.extend_from_slice(&[0u8; 20]);
        der.extend_from_slice(&[0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00]);
        der.extend_from_slice(&pubkey);
        der.extend_from_slice(&[0x03, 0x41, 0x00]);
        der.extend_from_slice(&sig);

        let mut cert_msg = vec![HANDSHAKE_CERTIFICATE, 0, 0, 0, 0];
        let list_len = (3 + der.len()) as u32;
        cert_msg.extend_from_slice(&list_len.to_be_bytes()[1..]);
        cert_msg.extend_from_slice(&(der.len() as u32).to_be_bytes()[1..]);
        cert_msg.extend_from_slice(&der);
        assert!(verify_xray_certificate(&auth_key, &cert_msg).is_ok());

        let mut bad = cert_msg;
        let last = bad.len() - 1;
        bad[last] ^= 1;
        assert!(verify_xray_certificate(&auth_key, &bad).is_err());
    }
}
