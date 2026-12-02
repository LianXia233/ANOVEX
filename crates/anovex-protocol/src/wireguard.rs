//! WireGuard outbound: Noise_IKpsk2 handshake and ChaCha20-Poly1305 transport data plane.
//!
//! Everything in this module is self-contained and dependency-light: X25519 (RFC 7748) and
//! HKDF-SHA256 (RFC 5869) are implemented here so the module compiles with only the crates
//! already declared by `anovex-protocol`. The handshake follows the WireGuard protocol:
//!
//! ```text
//! h = HASH(HASH(HASH(CONSTRUCTION) || PROLOGUE) || Sr)
//! ck = h
//! -> e, es, s, ss, [psk2], timestamp
//! <- e, ee, se
//! ```
//!
//! The PRF hash is SHA-256 (BLAKE2s is replaced per project constraints), so the wire format is
//! self-consistent between both peers built from this module. Transport messages use the
//! WireGuard layout: type(4) || reserved || receiver(u32 LE) || counter(u64 LE) ||
//! ChaCha20-Poly1305(counter-nonce, empty AAD, payload).

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anovex_route::outbound::{Outbound, OutboundError, OutboundKind, OutboundTarget};
use async_trait::async_trait;
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use hmac::{Hmac, Mac};
use rand::RngCore;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::net::UdpSocket;

type HmacSha256 = Hmac<Sha256>;

// ---------------------------------------------------------------------------
// Configuration + errors
// ---------------------------------------------------------------------------

/// Configuration for a WireGuard outbound. Kept local so this module does not depend on
/// `anovex-option` changes; the integration layer can convert its parsed option into this type.
#[derive(Debug, Clone, Default)]
pub struct WireGuardOutboundOptions {
    /// Base64-encoded 32-byte X25519 private key of this peer.
    pub private_key: String,
    /// Base64-encoded 32-byte X25519 public key of the remote peer.
    pub peer_public_key: String,
    /// `host:port` of the WireGuard endpoint.
    pub peer_endpoint: String,
    /// Optional base64-encoded 32-byte pre-shared key (Noise psk2).
    pub peer_preshared_key: Option<String>,
    /// Tunnel addresses, e.g. `["10.0.0.2/32"]`. Used by the integration layer to configure
    /// the virtual interface; retained and exposed here for that purpose.
    pub local_address: Vec<String>,
    /// Tunnel MTU; also caps the payload size of one transport data message.
    pub mtu: Option<u32>,
    /// Overrides the port parsed from `peer_endpoint`.
    pub server_port: Option<u16>,
    /// Detour outbound tag; consumed by the integration layer when building the chain.
    pub detour: Option<String>,
    /// Handshake deadline in seconds.
    pub connect_timeout: Option<u64>,
}

#[derive(Debug, thiserror::Error)]
pub enum WireGuardError {
    #[error("invalid key: {0}")]
    InvalidKey(String),
    #[error("invalid wire message: {0}")]
    InvalidMessage(String),
    #[error("authentication failed")]
    AuthenticationFailed,
    #[error("handshake failed: {0}")]
    Handshake(String),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
}

impl WireGuardError {
    fn into_outbound(self) -> OutboundError {
        match self {
            WireGuardError::Io(e) => OutboundError::Io(e),
            other => OutboundError::Invalid(other.to_string()),
        }
    }
}

/// Decodes a standard base64 string into exactly 32 bytes.
pub fn parse_key(s: &str) -> Result<[u8; 32], WireGuardError> {
    let raw = BASE64
        .decode(s.trim())
        .map_err(|e| WireGuardError::InvalidKey(format!("bad base64: {e}")))?;
    if raw.len() != 32 {
        return Err(WireGuardError::InvalidKey(format!(
            "expected 32 bytes, got {}",
            raw.len()
        )));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&raw);
    Ok(out)
}

// ---------------------------------------------------------------------------
// X25519 (RFC 7748), radix 2^16 field arithmetic with i64 accumulators.
// Adapted from the well-known TweetNaCl constant-time Montgomery ladder.
// ---------------------------------------------------------------------------

type Gf = [i64; 16];

const A24: Gf = [0xDB41, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];

fn base_point() -> [u8; 32] {
    let mut p = [0u8; 32];
    p[0] = 9;
    p
}

/// Carry propagation modulo 2^255-19 across the 16 radix-2^16 limbs.
fn car25519(o: &mut Gf) {
    for i in 0..16 {
        o[i] += 1i64 << 16;
        let c = o[i] >> 16;
        let target = if i < 15 { i + 1 } else { 0 };
        let extra = if i == 15 { 37 } else { 0 };
        o[target] += c - 1 + extra * (c - 1);
        o[i] -= c << 16;
    }
}

/// Constant-time conditional swap: when `b == 1`, swap `p` and `q`.
fn sel25519(p: &mut Gf, q: &mut Gf, b: i64) {
    let mask = !(b - 1);
    for i in 0..16 {
        let t = mask & (p[i] ^ q[i]);
        p[i] ^= t;
        q[i] ^= t;
    }
}

fn gf_add(a: &Gf, b: &Gf) -> Gf {
    let mut o = [0i64; 16];
    for i in 0..16 {
        o[i] = a[i] + b[i];
    }
    o
}

fn gf_sub(a: &Gf, b: &Gf) -> Gf {
    let mut o = [0i64; 16];
    for i in 0..16 {
        o[i] = a[i] - b[i];
    }
    o
}

fn gf_mul(a: &Gf, b: &Gf) -> Gf {
    let mut t = [0i64; 31];
    for i in 0..16 {
        for j in 0..16 {
            t[i + j] += a[i] * b[j];
        }
    }
    // 2^256 == 38 (mod 2^255-19).
    for i in 0..15 {
        t[i] += 38 * t[i + 16];
    }
    let mut o = [0i64; 16];
    o.copy_from_slice(&t[..16]);
    car25519(&mut o);
    car25519(&mut o);
    car25519(&mut o);
    o
}

fn gf_square(a: &Gf) -> Gf {
    gf_mul(a, a)
}

/// Inversion in GF(2^255-19): a^(2^255-21) via the square-and-multiply chain.
fn inv25519(a: &Gf) -> Gf {
    let mut c = *a;
    for i in (0..=253).rev() {
        c = gf_square(&c);
        if i != 2 && i != 4 {
            c = gf_mul(&c, a);
        }
    }
    c
}

fn unpack25519(s: &[u8; 32]) -> Gf {
    let mut o = [0i64; 16];
    for i in 0..16 {
        o[i] = s[2 * i] as i64 + ((s[2 * i + 1] as i64) << 8);
    }
    o[15] &= 0x7fff;
    o
}

fn pack25519(n: &Gf) -> [u8; 32] {
    let mut t = *n;
    car25519(&mut t);
    car25519(&mut t);
    car25519(&mut t);

    // Conditional subtraction of p until the value is canonical.
    let mut m = [0i64; 16];
    for _ in 0..2 {
        m[0] = t[0] - 0xffed;
        for i in 1..15 {
            m[i] = t[i] - 0xffff - ((m[i - 1] >> 16) & 1);
            m[i - 1] &= 0xffff;
        }
        m[15] = t[15] - 0x7fff - ((m[14] >> 16) & 1);
        let b = (m[15] >> 16) & 1;
        m[14] &= 0xffff;
        sel25519(&mut t, &mut m, 1 - b);
    }

    let mut out = [0u8; 32];
    for i in 0..16 {
        out[2 * i] = (t[i] & 0xff) as u8;
        out[2 * i + 1] = (t[i] >> 8) as u8;
    }
    out
}

/// Raw X25519 scalar multiplication. The scalar is clamped as specified by RFC 7748.
pub fn x25519(scalar: &[u8; 32], point: &[u8; 32]) -> [u8; 32] {
    let mut z = *scalar;
    z[31] = (z[31] & 127) | 64;
    z[0] &= 248;

    let p = unpack25519(point);
    let mut a = [0i64; 16];
    let mut b = p;
    let mut c = [0i64; 16];
    let mut d = [0i64; 16];
    a[0] = 1;
    d[0] = 1;

    for i in (0..=254).rev() {
        let swap = ((z[i >> 3] >> (i & 7)) & 1) as i64;
        sel25519(&mut a, &mut b, swap);
        sel25519(&mut c, &mut d, swap);

        let e = gf_add(&a, &c);
        let aa = gf_sub(&a, &c);
        let cc = gf_add(&b, &d);
        let bb = gf_sub(&b, &d);
        let d2 = gf_square(&e);
        let f = gf_square(&aa);
        let da = gf_mul(&cc, &aa);
        let cb = gf_mul(&bb, &e);
        let e2 = gf_add(&da, &cb);
        let a2 = gf_sub(&da, &cb);
        let b2 = gf_square(&a2);
        let c2 = gf_sub(&d2, &f);
        let a3 = gf_add(&gf_mul(&c2, &A24), &d2);
        let c3 = gf_mul(&c2, &a3);
        let a4 = gf_mul(&d2, &f);
        let d4 = gf_mul(&b2, &p);
        let b4 = gf_square(&e2);

        a = a4;
        b = b4;
        c = c3;
        d = d4;
        sel25519(&mut a, &mut b, swap);
        sel25519(&mut c, &mut d, swap);
    }

    // a holds X2 and c holds Z2; the output is X2 / Z2.
    let inv = inv25519(&c);
    let result = gf_mul(&a, &inv);
    pack25519(&result)
}

fn random_scalar() -> [u8; 32] {
    let mut s = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut s);
    s
}

// ---------------------------------------------------------------------------
// Hash / HMAC / HKDF helpers
// ---------------------------------------------------------------------------

fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(data);
    let out = h.finalize();
    let mut key = [0u8; 32];
    key.copy_from_slice(&out);
    key
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut mac =
        <HmacSha256 as Mac>::new_from_slice(key).expect("HMAC accepts keys of any length");
    mac.update(data);
    let out = mac.finalize().into_bytes();
    let mut key_bytes = [0u8; 32];
    key_bytes.copy_from_slice(&out);
    key_bytes
}

fn hkdf_extract(salt: &[u8], ikm: &[u8]) -> [u8; 32] {
    hmac_sha256(salt, ikm)
}

fn hkdf_expand(prk: &[u8], info: &[u8], len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    let mut t: Vec<u8> = Vec::new();
    let mut counter = 1u8;
    while out.len() < len {
        let mut mac =
            <HmacSha256 as Mac>::new_from_slice(prk).expect("HMAC accepts keys of any length");
        mac.update(&t);
        mac.update(info);
        mac.update(&[counter]);
        t = mac.finalize().into_bytes().to_vec();
        out.extend_from_slice(&t);
        counter = counter.wrapping_add(1);
    }
    out.truncate(len);
    out
}

// ---------------------------------------------------------------------------
// Noise_IKpsk2 handshake state machine
// ---------------------------------------------------------------------------

const CONSTRUCTION: &[u8] = b"Noise_IKpsk2_25519_ChaChaPoly_SHA256";
const PROLOGUE: &[u8] = b"anovex-wireguard-v1";

const INIT_TYPE: u8 = 1;
const RESP_TYPE: u8 = 2;
const DATA_TYPE: u8 = 4;

const INIT_LEN: usize = 132; // 4 + 4 + 32 + 48 + 28 + 16
const RESP_LEN: usize = 76; // 4 + 4 + 4 + 32 + 16 + 16
const TAG_LEN: usize = 16;

#[derive(Clone)]
struct CipherState {
    key: [u8; 32],
    nonce: u64,
}

impl CipherState {
    fn seal(&mut self, aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, WireGuardError> {
        let cipher = ChaCha20Poly1305::new_from_slice(&self.key)
            .map_err(|_| WireGuardError::InvalidKey("bad AEAD key".into()))?;
        let mut nonce_bytes = [0u8; 12];
        nonce_bytes[4..].copy_from_slice(&self.nonce.to_le_bytes());
        let ct = cipher
            .encrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: plaintext,
                    aad,
                },
            )
            .map_err(|_| WireGuardError::AuthenticationFailed)?;
        self.nonce = self.nonce.wrapping_add(1);
        Ok(ct)
    }

    fn open(&mut self, aad: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>, WireGuardError> {
        let cipher = ChaCha20Poly1305::new_from_slice(&self.key)
            .map_err(|_| WireGuardError::InvalidKey("bad AEAD key".into()))?;
        let mut nonce_bytes = [0u8; 12];
        nonce_bytes[4..].copy_from_slice(&self.nonce.to_le_bytes());
        let pt = cipher
            .decrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: ciphertext,
                    aad,
                },
            )
            .map_err(|_| WireGuardError::AuthenticationFailed)?;
        self.nonce = self.nonce.wrapping_add(1);
        Ok(pt)
    }
}

#[derive(Clone)]
struct Handshake {
    h: [u8; 32],
    ck: [u8; 32],
    cipher: Option<CipherState>,
}

impl Handshake {
    /// `h = HASH(HASH(HASH(CONSTRUCTION) || PROLOGUE) || Sr); ck = h`.
    fn init(responder_pub: &[u8; 32]) -> Self {
        let mut h = sha256(CONSTRUCTION);
        let mut buf = Vec::with_capacity(32 + PROLOGUE.len());
        buf.extend_from_slice(&h);
        buf.extend_from_slice(PROLOGUE);
        h = sha256(&buf);
        let mut buf = Vec::with_capacity(32 + 32);
        buf.extend_from_slice(&h);
        buf.extend_from_slice(responder_pub);
        h = sha256(&buf);
        Self {
            h,
            ck: h,
            cipher: None,
        }
    }

    fn mix_hash(&mut self, data: &[u8]) {
        let mut buf = Vec::with_capacity(32 + data.len());
        buf.extend_from_slice(&self.h);
        buf.extend_from_slice(data);
        self.h = sha256(&buf);
    }

    /// Noise MixKey: `ck, k = HKDF(ck, ikm)` with a 64-byte expanded output.
    fn mix_key(&mut self, ikm: &[u8]) {
        let prk = hkdf_extract(&self.ck, ikm);
        let okm = hkdf_expand(&prk, b"", 64);
        self.ck.copy_from_slice(&okm[..32]);
        let mut key = [0u8; 32];
        key.copy_from_slice(&okm[32..]);
        self.cipher = Some(CipherState { key, nonce: 0 });
    }

    fn encrypt_and_hash(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, WireGuardError> {
        let aad = self.h;
        let cipher = self
            .cipher
            .as_mut()
            .ok_or_else(|| WireGuardError::Handshake("no cipher state".into()))?;
        let ct = cipher.seal(&aad, plaintext)?;
        self.mix_hash(&ct);
        Ok(ct)
    }

    fn decrypt_and_hash(&mut self, ciphertext: &[u8]) -> Result<Vec<u8>, WireGuardError> {
        let aad = self.h;
        let cipher = self
            .cipher
            .as_mut()
            .ok_or_else(|| WireGuardError::Handshake("no cipher state".into()))?;
        let pt = cipher.open(&aad, ciphertext)?;
        self.mix_hash(ciphertext);
        Ok(pt)
    }
}

/// TAI64N timestamp used by WireGuard's initiation payload.
fn tai64n_now() -> [u8; 12] {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let seconds = now.as_secs() + (1u64 << 62);
    let mut out = [0u8; 12];
    out[..8].copy_from_slice(&seconds.to_be_bytes());
    out[8..].copy_from_slice(&now.subsec_nanos().to_be_bytes());
    out
}

fn handshake_mac(peer_pub: &[u8; 32], message: &[u8]) -> [u8; TAG_LEN] {
    let key = sha256(peer_pub);
    let full = hmac_sha256(&key, message);
    let mut tag = [0u8; TAG_LEN];
    tag.copy_from_slice(&full[..TAG_LEN]);
    tag
}

/// Builds an initiation message and returns the message together with the post-initiation
/// handshake state (needed to process the response).
fn build_initiation(
    static_priv: &[u8; 32],
    peer_pub: &[u8; 32],
    psk: Option<&[u8; 32]>,
    sender_index: u32,
) -> Result<(Vec<u8>, Handshake, [u8; 32]), WireGuardError> {
    let mut hs = Handshake::init(peer_pub);
    let e_priv = random_scalar();
    let e_pub = x25519(&e_priv, &base_point());
    hs.mix_hash(&e_pub);

    let es = x25519(&e_priv, peer_pub);
    hs.mix_key(&es);

    let static_pub = x25519(static_priv, &base_point());
    let encrypted_static = hs.encrypt_and_hash(&static_pub)?;

    let ss = x25519(static_priv, peer_pub);
    hs.mix_key(&ss);
    if let Some(psk) = psk {
        hs.mix_key(psk);
    }

    let timestamp = tai64n_now();
    let encrypted_timestamp = hs.encrypt_and_hash(&timestamp)?;

    let mut msg = Vec::with_capacity(INIT_LEN);
    msg.push(INIT_TYPE);
    msg.extend_from_slice(&[0, 0, 0]);
    msg.extend_from_slice(&sender_index.to_le_bytes());
    msg.extend_from_slice(&e_pub);
    msg.extend_from_slice(&encrypted_static);
    msg.extend_from_slice(&encrypted_timestamp);
    let tag = handshake_mac(peer_pub, &msg);
    msg.extend_from_slice(&tag);

    debug_assert_eq!(msg.len(), INIT_LEN);
    Ok((msg, hs, e_priv))
}

/// Processes an initiation on the responder side. Returns the handshake state, the initiator's
/// sender index, and the initiator's authenticated static public key.
/// Used by responder-side code and by the loopback test peer.
#[allow(dead_code)]
fn process_initiation(
    msg: &[u8],
    static_priv: &[u8; 32],
    psk: Option<&[u8; 32]>,
) -> Result<(Handshake, u32, [u8; 32], [u8; 32]), WireGuardError> {
    if msg.len() != INIT_LEN || msg[0] != INIT_TYPE {
        return Err(WireGuardError::InvalidMessage(
            "bad initiation header".into(),
        ));
    }
    let static_pub = x25519(static_priv, &base_point());
    let expected_tag = handshake_mac(&static_pub, &msg[..INIT_LEN - TAG_LEN]);
    if !constant_time_eq(&expected_tag, &msg[INIT_LEN - TAG_LEN..]) {
        return Err(WireGuardError::AuthenticationFailed);
    }

    let sender_index = u32::from_le_bytes([msg[4], msg[5], msg[6], msg[7]]);
    let mut e_pub = [0u8; 32];
    e_pub.copy_from_slice(&msg[8..40]);

    let mut hs = Handshake::init(&static_pub);
    hs.mix_hash(&e_pub);
    let es = x25519(static_priv, &e_pub);
    hs.mix_key(&es);

    let mut initiator_static = [0u8; 32];
    let decrypted = hs.decrypt_and_hash(&msg[40..88])?;
    if decrypted.len() != 32 {
        return Err(WireGuardError::InvalidMessage("bad static length".into()));
    }
    initiator_static.copy_from_slice(&decrypted);

    let ss = x25519(static_priv, &initiator_static);
    hs.mix_key(&ss);
    if let Some(psk) = psk {
        hs.mix_key(psk);
    }
    let timestamp = hs.decrypt_and_hash(&msg[88..INIT_LEN - TAG_LEN])?;
    if timestamp.len() != 12 {
        return Err(WireGuardError::InvalidMessage(
            "bad timestamp length".into(),
        ));
    }

    Ok((hs, sender_index, initiator_static, e_pub))
}

/// Builds the response on the responder side after a successful initiation.
/// Used by responder-side code and by the loopback test peer.
#[allow(dead_code)]
fn build_response(
    hs: &mut Handshake,
    sender_index: u32,
    receiver_index: u32,
    initiator_pub: &[u8; 32],
    initiator_e_pub: &[u8; 32],
    responder_pub: &[u8; 32],
) -> Result<Vec<u8>, WireGuardError> {
    let e_priv = random_scalar();
    let e_pub = x25519(&e_priv, &base_point());
    hs.mix_hash(&e_pub);
    let ee = x25519(&e_priv, initiator_e_pub);
    hs.mix_key(&ee);
    let se = x25519(&e_priv, initiator_pub);
    hs.mix_key(&se);
    let encrypted_nothing = hs.encrypt_and_hash(&[])?;
    debug_assert_eq!(encrypted_nothing.len(), TAG_LEN);

    let mut msg = Vec::with_capacity(RESP_LEN);
    msg.push(RESP_TYPE);
    msg.extend_from_slice(&[0, 0, 0]);
    msg.extend_from_slice(&sender_index.to_le_bytes());
    msg.extend_from_slice(&receiver_index.to_le_bytes());
    msg.extend_from_slice(&e_pub);
    msg.extend_from_slice(&encrypted_nothing);
    let tag = handshake_mac(responder_pub, &msg);
    msg.extend_from_slice(&tag);

    debug_assert_eq!(msg.len(), RESP_LEN);
    Ok(msg)
}

/// Processes the response on the initiator side, completing the handshake state.
fn process_response(
    hs: &mut Handshake,
    msg: &[u8],
    static_priv: &[u8; 32],
    peer_pub: &[u8; 32],
    e_priv: &[u8; 32],
    expected_receiver: u32,
) -> Result<u32, WireGuardError> {
    if msg.len() != RESP_LEN || msg[0] != RESP_TYPE {
        return Err(WireGuardError::InvalidMessage("bad response header".into()));
    }
    let expected_tag = handshake_mac(peer_pub, &msg[..RESP_LEN - TAG_LEN]);
    if !constant_time_eq(&expected_tag, &msg[RESP_LEN - TAG_LEN..]) {
        return Err(WireGuardError::AuthenticationFailed);
    }
    let sender_index = u32::from_le_bytes([msg[4], msg[5], msg[6], msg[7]]);
    let receiver_index = u32::from_le_bytes([msg[8], msg[9], msg[10], msg[11]]);
    if receiver_index != expected_receiver {
        return Err(WireGuardError::InvalidMessage(
            "response receiver mismatch".into(),
        ));
    }
    let mut e_pub = [0u8; 32];
    e_pub.copy_from_slice(&msg[12..44]);

    hs.mix_hash(&e_pub);
    let ee = x25519(e_priv, &e_pub);
    hs.mix_key(&ee);
    let se = x25519(static_priv, &e_pub);
    hs.mix_key(&se);
    let nothing = hs.decrypt_and_hash(&msg[44..RESP_LEN - TAG_LEN])?;
    if !nothing.is_empty() {
        return Err(WireGuardError::InvalidMessage(
            "response payload not empty".into(),
        ));
    }
    Ok(sender_index)
}

/// WireGuard transport key schedule. `KDF1(ck) = HMAC(ck, ZERO)`,
/// `KDF2(ck, k) = HMAC(ck, k)`. The initiator sends with `k1`, the responder with `k2`.
fn transport_keys(ck: &[u8; 32], initiator: bool) -> ([u8; 32], [u8; 32]) {
    let k1 = hmac_sha256(ck, &[0u8; 32]);
    let k2 = hmac_sha256(ck, &k1);
    if initiator {
        (k1, k2)
    } else {
        (k2, k1)
    }
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

// ---------------------------------------------------------------------------
// Transport data messages
// ---------------------------------------------------------------------------

/// A WireGuard transport data message. `payload` holds the ciphertext plus Poly1305 tag.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransportData {
    pub receiver: u32,
    pub counter: u64,
    pub payload: Vec<u8>,
}

impl TransportData {
    /// Encrypts `plaintext` with the direction's transport key. AAD is empty, as in WireGuard.
    pub fn seal(key: &[u8; 32], receiver: u32, counter: u64, plaintext: &[u8]) -> Self {
        let cipher =
            ChaCha20Poly1305::new_from_slice(key).expect("transport keys are always 32 bytes");
        let mut nonce = [0u8; 12];
        nonce[4..].copy_from_slice(&counter.to_le_bytes());
        let ct = cipher
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: plaintext,
                    aad: b"",
                },
            )
            .expect("ChaCha20-Poly1305 never fails for a valid nonce");
        Self {
            receiver,
            counter,
            payload: ct,
        }
    }

    /// Decrypts and authenticates this message, returning the plaintext.
    pub fn open(&self, key: &[u8; 32]) -> Result<Vec<u8>, WireGuardError> {
        let cipher = ChaCha20Poly1305::new_from_slice(key)
            .map_err(|_| WireGuardError::InvalidKey("bad transport key".into()))?;
        let mut nonce = [0u8; 12];
        nonce[4..].copy_from_slice(&self.counter.to_le_bytes());
        cipher
            .decrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: &self.payload,
                    aad: b"",
                },
            )
            .map_err(|_| WireGuardError::AuthenticationFailed)
    }

    /// Serializes to the WireGuard transport data wire format.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(16 + self.payload.len());
        out.push(DATA_TYPE);
        out.extend_from_slice(&[0, 0, 0]);
        out.extend_from_slice(&self.receiver.to_le_bytes());
        out.extend_from_slice(&self.counter.to_le_bytes());
        out.extend_from_slice(&self.payload);
        out
    }

    /// Parses a WireGuard transport data message without decrypting it.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, WireGuardError> {
        if bytes.len() < 16 || bytes[0] != DATA_TYPE {
            return Err(WireGuardError::InvalidMessage(
                "bad transport header".into(),
            ));
        }
        let receiver = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
        let counter = u64::from_le_bytes([
            bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15],
        ]);
        Ok(Self {
            receiver,
            counter,
            payload: bytes[16..].to_vec(),
        })
    }
}

/// Seal a transport data message into its UDP datagram representation.
pub fn data_msg_seal(key: &[u8; 32], receiver: u32, counter: u64, plaintext: &[u8]) -> Vec<u8> {
    TransportData::seal(key, receiver, counter, plaintext).to_bytes()
}

/// Open a transport data message, returning `(receiver, counter, plaintext)`.
pub fn data_msg_open(key: &[u8; 32], msg: &[u8]) -> Result<(u32, u64, Vec<u8>), WireGuardError> {
    let data = TransportData::from_bytes(msg)?;
    let plaintext = data.open(key)?;
    Ok((data.receiver, data.counter, plaintext))
}

// ---------------------------------------------------------------------------
// Data-plane bridge
// ---------------------------------------------------------------------------

fn spawn_data_pump(
    socket: Arc<UdpSocket>,
    peer: SocketAddr,
    send_key: [u8; 32],
    recv_key: [u8; 32],
    receiver: u32,
    chunk: usize,
    tunnel: DuplexStream,
) {
    let (mut reader, mut writer) = tokio::io::split(tunnel);
    let socket_tx = Arc::clone(&socket);
    let socket_rx = Arc::clone(&socket);

    tokio::spawn(async move {
        let mut buf = vec![0u8; chunk];
        let mut counter = 0u64;
        loop {
            let n = match reader.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => n,
            };
            let datagram = data_msg_seal(&send_key, receiver, counter, &buf[..n]);
            if socket_tx.send_to(&datagram, peer).await.is_err() {
                break;
            }
            counter = counter.wrapping_add(1);
        }
    });

    tokio::spawn(async move {
        let mut buf = vec![0u8; 65_535];
        loop {
            let (n, _) = match socket_rx.recv_from(&mut buf).await {
                Ok(v) => v,
                Err(_) => break,
            };
            if let Ok((_, _, plaintext)) = data_msg_open(&recv_key, &buf[..n]) {
                if writer.write_all(&plaintext).await.is_err() {
                    break;
                }
            }
        }
    });
}

// ---------------------------------------------------------------------------
// Outbound
// ---------------------------------------------------------------------------

pub struct WireGuardOutbound {
    tag: String,
    private_key: [u8; 32],
    peer_public_key: [u8; 32],
    peer_endpoint: SocketAddr,
    psk: Option<[u8; 32]>,
    local_address: Vec<String>,
    mtu: usize,
    detour: Option<String>,
    connect_timeout: Duration,
}

impl WireGuardOutbound {
    pub fn new(
        tag: impl Into<String>,
        opts: &WireGuardOutboundOptions,
    ) -> Result<Self, WireGuardError> {
        let private_key = parse_key(&opts.private_key)?;
        let peer_public_key = parse_key(&opts.peer_public_key)?;
        let psk = match &opts.peer_preshared_key {
            Some(s) => Some(parse_key(s)?),
            None => None,
        };

        let mut endpoint: SocketAddr = opts
            .peer_endpoint
            .parse()
            .map_err(|e| WireGuardError::InvalidMessage(format!("bad endpoint: {e}")))?;
        if let Some(port) = opts.server_port {
            endpoint.set_port(port);
        }

        Ok(Self {
            tag: tag.into(),
            private_key,
            peer_public_key,
            peer_endpoint: endpoint,
            psk,
            local_address: opts.local_address.clone(),
            mtu: opts.mtu.unwrap_or(1420) as usize,
            detour: opts.detour.clone(),
            connect_timeout: Duration::from_secs(opts.connect_timeout.unwrap_or(10)),
        })
    }

    /// Tunnel addresses configured for this interface (for the integration layer).
    pub fn local_address(&self) -> &[String] {
        &self.local_address
    }

    /// Detour outbound tag, consumed by the integration layer.
    pub fn detour(&self) -> Option<&str> {
        self.detour.as_deref()
    }

    /// Performs the WireGuard handshake and returns an established session plus the UDP socket.
    async fn handshake(
        &self,
        socket: &Arc<UdpSocket>,
    ) -> Result<([u8; 32], [u8; 32], u32), WireGuardError> {
        let sender_index = rand::thread_rng().next_u32();
        let (initiation, mut hs, e_priv) = build_initiation(
            &self.private_key,
            &self.peer_public_key,
            self.psk.as_ref(),
            sender_index,
        )?;

        let mut buf = [0u8; 65_535];
        let mut last_error = WireGuardError::Handshake("no response".into());
        for _ in 0..3 {
            socket.send_to(&initiation, self.peer_endpoint).await?;
            let recv = tokio::time::timeout(self.connect_timeout, socket.recv_from(&mut buf)).await;
            match recv {
                Ok(Ok((n, _))) => {
                    match process_response(
                        &mut hs,
                        &buf[..n],
                        &self.private_key,
                        &self.peer_public_key,
                        &e_priv,
                        sender_index,
                    ) {
                        Ok(responder_index) => {
                            let (send, recv) = transport_keys(&hs.ck, true);
                            return Ok((send, recv, responder_index));
                        }
                        Err(e) => last_error = e,
                    }
                }
                Ok(Err(e)) => return Err(WireGuardError::Io(e)),
                Err(_) => last_error = WireGuardError::Handshake("handshake timeout".into()),
            }
        }
        Err(last_error)
    }
}

#[async_trait]
impl Outbound for WireGuardOutbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn kind(&self) -> OutboundKind {
        OutboundKind::Proxy
    }

    async fn connect(
        &self,
        _target: &OutboundTarget,
    ) -> Result<Box<dyn anovex_route::outbound::OutboundStream>, OutboundError> {
        let socket = Arc::new(
            UdpSocket::bind("0.0.0.0:0")
                .await
                .map_err(OutboundError::Io)?,
        );
        let (send_key, recv_key, receiver) = self
            .handshake(&socket)
            .await
            .map_err(|e| e.into_outbound())?;

        let (app_side, tunnel_side) = tokio::io::duplex(64 * 1024);
        let chunk = self.mtu.saturating_sub(16 + 16).max(1); // reserve headers + AEAD tag
        spawn_data_pump(
            socket,
            self.peer_endpoint,
            send_key,
            recv_key,
            receiver,
            chunk,
            tunnel_side,
        );

        Ok(Box::new(app_side))
    }

    async fn connect_udp(&self, _target: &OutboundTarget) -> Result<UdpSocket, OutboundError> {
        Err(OutboundError::NotSupported(format!(
            "wireguard outbound `{}` does not expose a bare UDP socket",
            self.tag
        )))
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_base64_key() {
        let raw = [0xABu8; 32];
        let encoded = BASE64.encode(raw);
        assert_eq!(parse_key(&encoded).unwrap(), raw);
        assert!(parse_key(&BASE64.encode([1u8; 31])).is_err());
        assert!(parse_key("!!!not-base64!!!").is_err());
    }

    #[test]
    fn test_x25519_dh() {
        // RFC 7748 section 5.2 test vector.
        let scalar =
            hex_to_array("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4");
        let point =
            hex_to_array("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c");
        let expected =
            hex_to_array("c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552");
        assert_eq!(x25519(&scalar, &point), expected);

        // Both parties derive the same shared secret.
        let alice = [0x22u8; 32];
        let bob = [0x77u8; 32];
        let alice_pub = x25519(&alice, &base_point());
        let bob_pub = x25519(&bob, &base_point());
        assert_eq!(x25519(&alice, &bob_pub), x25519(&bob, &alice_pub));
    }

    #[test]
    fn test_hkdf_deterministic() {
        let prk = hkdf_extract(&[0u8; 32], b"input keying material");
        let a = hkdf_expand(&prk, b"info", 64);
        let b = hkdf_expand(&prk, b"info", 64);
        assert_eq!(a, b);
        assert_eq!(a.len(), 64);
        assert_ne!(a, hkdf_expand(&prk, b"other", 64));

        // HKDF-Extract with an all-zero salt equals HMAC(salt, ikm).
        assert_eq!(prk, hmac_sha256(&[0u8; 32], b"input keying material"));
    }

    #[test]
    fn test_data_msg_roundtrip() {
        let key = [0x42u8; 32];
        let plaintext = b"wireguard transport data";
        let msg = data_msg_seal(&key, 0x1122_3344, 7, plaintext);
        let (receiver, counter, out) = data_msg_open(&key, &msg).unwrap();
        assert_eq!(receiver, 0x1122_3344);
        assert_eq!(counter, 7);
        assert_eq!(out, plaintext);

        // Counter advances with each sealed message.
        let msg2 = data_msg_seal(&key, 0x1122_3344, 8, plaintext);
        assert_ne!(msg, msg2);
        assert_eq!(data_msg_open(&key, &msg2).unwrap().1, 8);
    }

    #[test]
    fn test_data_msg_tamper_detected() {
        let key = [0x42u8; 32];
        let mut msg = data_msg_seal(&key, 9, 1, b"authenticate me");
        let last = msg.len() - 1;
        msg[last] ^= 0x01;
        assert!(data_msg_open(&key, &msg).is_err());

        // Wrong key also fails.
        let good = data_msg_seal(&key, 9, 1, b"authenticate me");
        assert!(data_msg_open(&[0x43u8; 32], &good).is_err());
    }

    #[test]
    fn test_noise_handshake_keys_match() {
        let client_priv = [0x22u8; 32];
        let server_priv = [0x77u8; 32];
        let psk = [0x99u8; 32];
        let client_pub = x25519(&client_priv, &base_point());
        let server_pub = x25519(&server_priv, &base_point());

        let (init, mut client_hs, client_e) =
            build_initiation(&client_priv, &server_pub, Some(&psk), 111).unwrap();
        let (mut server_hs, init_index, peer_static, peer_e) =
            process_initiation(&init, &server_priv, Some(&psk)).unwrap();
        assert_eq!(init_index, 111);
        assert_eq!(peer_static, client_pub);

        let resp = build_response(
            &mut server_hs,
            222,
            init_index,
            &peer_static,
            &peer_e,
            &server_pub,
        )
        .unwrap();
        let responder_index = process_response(
            &mut client_hs,
            &resp,
            &client_priv,
            &server_pub,
            &client_e,
            111,
        )
        .unwrap();
        assert_eq!(responder_index, 222);
        assert_eq!(client_hs.ck, server_hs.ck);

        let (c_send, c_recv) = transport_keys(&client_hs.ck, true);
        let (s_send, s_recv) = transport_keys(&server_hs.ck, false);
        assert_eq!(c_send, s_recv);
        assert_eq!(c_recv, s_send);

        // A transport message from client decrypts on the server and vice versa.
        let msg = data_msg_seal(&c_send, responder_index, 0, b"hello");
        assert_eq!(data_msg_open(&s_recv, &msg).unwrap().2, b"hello");
    }

    #[tokio::test]
    async fn test_outbound_connect_loopback() {
        const CLIENT_PRIV: [u8; 32] = [0x22u8; 32];
        const SERVER_PRIV: [u8; 32] = [0x77u8; 32];

        let server_pub = x25519(&SERVER_PRIV, &base_point());
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer_addr = udp.local_addr().unwrap();

        let peer = tokio::spawn(async move {
            let mut buf = [0u8; 65_535];
            let (n, from) = udp.recv_from(&mut buf).await.unwrap();
            let (mut hs, init_index, peer_static, peer_e) =
                process_initiation(&buf[..n], &SERVER_PRIV, None).unwrap();
            let resp = build_response(
                &mut hs,
                4242,
                init_index,
                &peer_static,
                &peer_e,
                &server_pub,
            )
            .unwrap();
            udp.send_to(&resp, from).await.unwrap();

            let (send_key, recv_key) = transport_keys(&hs.ck, false);
            let (n, from) = udp.recv_from(&mut buf).await.unwrap();
            let (_, _, payload) = data_msg_open(&recv_key, &buf[..n]).unwrap();
            let echo = data_msg_seal(&send_key, init_index, 0, &payload);
            udp.send_to(&echo, from).await.unwrap();
        });

        let opts = WireGuardOutboundOptions {
            private_key: BASE64.encode(CLIENT_PRIV),
            peer_public_key: BASE64.encode(server_pub),
            peer_endpoint: peer_addr.to_string(),
            local_address: vec!["10.0.0.2/32".into()],
            connect_timeout: Some(3),
            ..Default::default()
        };
        let outbound = WireGuardOutbound::new("wg-test", &opts).unwrap();
        let target = OutboundTarget::socket("127.0.0.1:443".parse().unwrap());
        let mut stream = outbound.connect(&target).await.unwrap();

        stream.write_all(b"wireguard loopback").await.unwrap();
        let mut buf = [0u8; 64];
        let n = tokio::time::timeout(Duration::from_secs(3), stream.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..n], b"wireguard loopback");
        peer.await.unwrap();
    }

    fn hex_to_array(s: &str) -> [u8; 32] {
        let mut out = [0u8; 32];
        for i in 0..32 {
            out[i] = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).unwrap();
        }
        out
    }
}
