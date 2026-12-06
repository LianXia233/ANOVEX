//! WireGuard outbound: Noise_IKpsk2 handshake and ChaCha20-Poly1305 transport data plane.
//!
//! The wire format is the real WireGuard construction (BLAKE2s + MAC1/cookie, 148-byte
//! initiation, 92-byte response), so it interoperates with native WireGuard peers:
//!
//! ```text
//! ck = HASH(CONSTRUCTION)
//! h  = HASH(HASH(ck || IDENTIFIER) || Sr)
//! -> e, es, s, ss, timestamp, mac1, mac2
//! <- e, ee, se, psk2, empty, mac1, mac2
//! ```
//!
//! X25519 (RFC 7748) is implemented in this module; BLAKE2s, HMAC-BLAKE2s and the WireGuard KDF
//! come from the `blake2`/`hmac` crates. Transport messages use the standard layout:
//! type(4) || receiver(u32 LE) || counter(u64 LE) || ChaCha20-Poly1305(nonce, empty AAD, payload).
//!
//! A preshared key is optional and, when absent, an all-zero psk2 is still mixed as WireGuard
//! requires. Cookie replies (type 3, sent by a peer under load) are consumed and answer with
//! MAC2; this side never issues cookie replies of its own.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anovex_route::outbound::{Outbound, OutboundError, OutboundKind, OutboundTarget};
use async_trait::async_trait;
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use rand::RngCore;
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::net::UdpSocket;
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
// BLAKE2s primitives, HMAC and the WireGuard KDF
// ---------------------------------------------------------------------------

type Blake2sMac128 = blake2::Blake2sMac<blake2::digest::consts::U16>;

/// HMAC-BLAKE2s with a 64-byte block, implemented locally because the workspace's `hmac` crate
/// is pinned to digest 0.10 while `blake2` here is 0.11.
fn hmac_blake2s(key: &[u8], data: &[u8]) -> [u8; 32] {
    const BLOCK: usize = 64;
    let mut padded = [0u8; BLOCK];
    if key.len() > BLOCK {
        padded[..32].copy_from_slice(&blake2s(key));
    } else {
        padded[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; BLOCK];
    let mut opad = [0x5cu8; BLOCK];
    for i in 0..BLOCK {
        ipad[i] ^= padded[i];
        opad[i] ^= padded[i];
    }
    let mut inner = Vec::with_capacity(BLOCK + data.len());
    inner.extend_from_slice(&ipad);
    inner.extend_from_slice(data);
    let inner_hash = blake2s(&inner);
    let mut outer = Vec::with_capacity(BLOCK + 32);
    outer.extend_from_slice(&opad);
    outer.extend_from_slice(&inner_hash);
    blake2s(&outer)
}

fn blake2s(data: &[u8]) -> [u8; 32] {
    use blake2::Digest;
    let mut h = blake2::Blake2s256::new();
    h.update(data);
    let out = h.finalize();
    let mut key = [0u8; 32];
    key.copy_from_slice(&out);
    key
}

fn concat(parts: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::with_capacity(parts.iter().map(|p| p.len()).sum());
    for part in parts {
        out.extend_from_slice(part);
    }
    out
}

/// WireGuard `KDF1`: `HMAC(HMAC(key, input), 0x01)`.
fn kdf1(key: &[u8], input: &[u8]) -> [u8; 32] {
    let prk = hmac_blake2s(key, input);
    hmac_blake2s(&prk, &[0x01])
}

/// WireGuard `KDF2`: returns `(HMAC(prk,0x01), HMAC(prk,t0||0x02))`.
fn kdf2(key: &[u8], input: &[u8]) -> ([u8; 32], [u8; 32]) {
    let prk = hmac_blake2s(key, input);
    let t0 = hmac_blake2s(&prk, &[0x01]);
    let t1 = hmac_blake2s(&prk, &concat(&[&t0, &[0x02]]));
    (t0, t1)
}

/// WireGuard `KDF3`: three HKDF-style outputs, used for `(ck, tau, key)` with the psk.
fn kdf3(key: &[u8], input: &[u8]) -> ([u8; 32], [u8; 32], [u8; 32]) {
    let prk = hmac_blake2s(key, input);
    let t0 = hmac_blake2s(&prk, &[0x01]);
    let t1 = hmac_blake2s(&prk, &concat(&[&t0, &[0x02]]));
    let t2 = hmac_blake2s(&prk, &concat(&[&t1, &[0x03]]));
    (t0, t1, t2)
}

/// Keyed BLAKE2s with a 16-byte digest, as used by WireGuard for MAC1/MAC2. The digest length is
/// part of BLAKE2s' parameter block, so this is *not* a truncated 32-byte hash.
fn keyed_blake2s_128(key: &[u8], data: &[u8]) -> [u8; 16] {
    use blake2::digest::{FixedOutput, KeyInit as BlakeKeyInit, Update};
    let mut mac = <Blake2sMac128 as BlakeKeyInit>::new_from_slice(key)
        .expect("BLAKE2s key must be at most 32 bytes");
    Update::update(&mut mac, data);
    let out = mac.finalize_fixed();
    let mut tag = [0u8; 16];
    tag.copy_from_slice(&out);
    tag
}

fn mac1_key(public: &[u8; 32]) -> [u8; 32] {
    blake2s(&concat(&[MAC_LABEL, public]))
}

fn cookie_key(public: &[u8; 32]) -> [u8; 32] {
    blake2s(&concat(&[COOKIE_LABEL, public]))
}

fn mac1_tag(msg: &[u8], receiver_public: &[u8; 32]) -> [u8; 16] {
    keyed_blake2s_128(&mac1_key(receiver_public), msg)
}

// ---------------------------------------------------------------------------
// Noise_IKpsk2 handshake state machine (WireGuard construction)
// ---------------------------------------------------------------------------

const CONSTRUCTION: &[u8] = b"Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s";
const IDENTIFIER: &[u8] = b"WireGuard v1 zx2c4 Jason@zx2c4.com";
const MAC_LABEL: &[u8] = b"mac1----";
const COOKIE_LABEL: &[u8] = b"cookie--";

const INIT_TYPE: u8 = 1;
const RESP_TYPE: u8 = 2;
const COOKIE_TYPE: u8 = 3;
const DATA_TYPE: u8 = 4;

const INIT_LEN: usize = 148; // 4 + 4 + 32 + 48 + 28 + 16 + 16
const RESP_LEN: usize = 92; // 4 + 4 + 4 + 32 + 16 + 16 + 16
const COOKIE_LEN: usize = 64; // 4 + 4 + 24 + 32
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
    /// psk2, zero-padded when the peer has no preshared key (WireGuard always runs psk2).
    psk: [u8; 32],
    cipher: Option<CipherState>,
}

impl Handshake {
    /// `ck = HASH(CONSTRUCTION); h = HASH(ck || IDENTIFIER); h = HASH(h || responder_pub)`.
    fn init(responder_pub: &[u8; 32], psk: Option<&[u8; 32]>) -> Self {
        let ck = blake2s(CONSTRUCTION);
        let mut h = blake2s(&concat(&[&ck, IDENTIFIER]));
        h = blake2s(&concat(&[&h, responder_pub]));
        Self {
            h,
            ck,
            psk: psk.copied().unwrap_or([0u8; 32]),
            cipher: None,
        }
    }

    fn mix_hash(&mut self, data: &[u8]) {
        self.h = blake2s(&concat(&[&self.h, data]));
    }

    /// WireGuard `mixKey`: `ck = KDF1(ck, input)` (no AEAD key output).
    fn mix_key(&mut self, input: &[u8]) {
        self.ck = kdf1(&self.ck, input);
    }

    /// WireGuard's `KDF2(ck, key, ck, ikm)` step: replaces the chain key and AEAD key.
    fn derive_key(&mut self, ikm: &[u8]) {
        let (ck, key) = kdf2(&self.ck, ikm);
        self.ck = ck;
        self.cipher = Some(CipherState { key, nonce: 0 });
    }

    /// Noise `mixKeyAndHash` as used for psk2 in the response.
    fn mix_key_and_hash(&mut self, input: &[u8]) {
        let (ck, tau, key) = kdf3(&self.ck, input);
        self.ck = ck;
        self.mix_hash(&tau);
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

/// Builds an initiation message and returns the message together with the post-initiation
/// handshake state (needed to process the response). `cookie` supplies MAC2 when the responder
/// has previously issued a cookie reply.
fn build_initiation(
    static_priv: &[u8; 32],
    peer_pub: &[u8; 32],
    psk: Option<&[u8; 32]>,
    sender_index: u32,
    cookie: Option<&[u8; 16]>,
) -> Result<(Vec<u8>, Handshake, [u8; 32]), WireGuardError> {
    let e_priv = random_scalar();
    build_initiation_with(
        static_priv,
        peer_pub,
        psk,
        sender_index,
        cookie,
        &e_priv,
        tai64n_now(),
    )
}

/// Deterministic form of [`build_initiation`] used by the interop vector test.
#[allow(clippy::too_many_arguments)]
fn build_initiation_with(
    static_priv: &[u8; 32],
    peer_pub: &[u8; 32],
    psk: Option<&[u8; 32]>,
    sender_index: u32,
    cookie: Option<&[u8; 16]>,
    e_priv: &[u8; 32],
    timestamp: [u8; 12],
) -> Result<(Vec<u8>, Handshake, [u8; 32]), WireGuardError> {
    let mut hs = Handshake::init(peer_pub, psk);
    let e_pub = x25519(e_priv, &base_point());
    hs.mix_key(&e_pub);
    hs.mix_hash(&e_pub);

    let es = x25519(e_priv, peer_pub);
    hs.derive_key(&es);

    let static_pub = x25519(static_priv, &base_point());
    let encrypted_static = hs.encrypt_and_hash(&static_pub)?;

    let ss = x25519(static_priv, peer_pub);
    hs.derive_key(&ss);

    let encrypted_timestamp = hs.encrypt_and_hash(&timestamp)?;

    // Header + body (116 bytes), then MAC1 and MAC2.
    let mut msg = Vec::with_capacity(INIT_LEN);
    msg.push(INIT_TYPE);
    msg.extend_from_slice(&[0, 0, 0]);
    msg.extend_from_slice(&sender_index.to_le_bytes());
    msg.extend_from_slice(&e_pub);
    msg.extend_from_slice(&encrypted_static);
    msg.extend_from_slice(&encrypted_timestamp);
    debug_assert_eq!(msg.len(), INIT_LEN - 2 * TAG_LEN);
    let tag = mac1_tag(&msg, peer_pub);
    msg.extend_from_slice(&tag);
    match cookie {
        Some(cookie) => {
            let mac2 = keyed_blake2s_128(cookie, &msg);
            msg.extend_from_slice(&mac2);
        }
        None => msg.extend_from_slice(&[0u8; TAG_LEN]),
    }

    debug_assert_eq!(msg.len(), INIT_LEN);
    Ok((msg, hs, *e_priv))
}

// ---------------------------------------------------------------------------
// Responder-side cookie mechanism (WireGuard `CookieChecker`)
// ---------------------------------------------------------------------------

/// Offset of the MAC2 field: handshake initiation and response both end with MAC1 || MAC2.
const INIT_MAC2_OFFSET: usize = INIT_LEN - 2 * TAG_LEN;

/// Cookie bound to a peer's source address, so an attacker cannot replay the MAC2 it observed
/// from a different address (WireGuard hashes `ip || port` under the responder's cookie key).
fn cookie_for_address(cookie_key: &[u8; 32], peer: std::net::SocketAddr) -> [u8; 16] {
    let mut address = Vec::with_capacity(19);
    match peer.ip() {
        std::net::IpAddr::V4(v4) => address.extend_from_slice(&v4.octets()),
        std::net::IpAddr::V6(v6) => address.extend_from_slice(&v6.octets()),
    }
    address.extend_from_slice(&peer.port().to_be_bytes());
    keyed_blake2s_128(cookie_key, &address)
}

/// Checks the MAC2 tag of a handshake message against `cookie`.
///
/// MAC2 covers everything before itself — including MAC1 — as wireguard-go's `AddMacs` does
/// (`mac2.Write(msg[:size-CookieSize])`), so the tag is bound to the whole preceding message.
fn mac2_valid(msg: &[u8], cookie: &[u8; 16]) -> bool {
    let Some(offset) = msg.len().checked_sub(TAG_LEN) else {
        return false;
    };
    let expected = keyed_blake2s_128(cookie, &msg[..offset]);
    constant_time_eq(&expected, &msg[offset..])
}

/// Returns the cookie to use when answering with a cookie reply, or `None` when the message
/// carries a valid MAC2 for this peer address and needs no cookie.
pub fn initiation_cookie_required(
    msg: &[u8],
    static_priv: &[u8; 32],
    peer: std::net::SocketAddr,
) -> Option<[u8; 16]> {
    if msg.len() != INIT_LEN || msg[0] != INIT_TYPE {
        return None;
    }
    let static_pub = x25519(static_priv, &base_point());
    let cookie = cookie_for_address(&cookie_key(&static_pub), peer);
    if mac2_valid(msg, &cookie) {
        return None;
    }
    Some(cookie)
}

/// Builds a type-3 cookie reply for an initiation that carried no valid MAC2. The cookie is
/// encrypted with XChaCha20-Poly1305 under the responder's cookie key, using the received MAC1 as
/// associated data, exactly as a standard WireGuard responder does under load.
pub fn cookie_reply(
    msg: &[u8],
    static_priv: &[u8; 32],
    peer: std::net::SocketAddr,
) -> Result<Vec<u8>, WireGuardError> {
    use chacha20poly1305::{XChaCha20Poly1305, XNonce};
    if msg.len() != INIT_LEN || msg[0] != INIT_TYPE {
        return Err(WireGuardError::InvalidMessage(
            "cookie reply needs an initiation".into(),
        ));
    }
    let static_pub = x25519(static_priv, &base_point());
    let key = cookie_key(&static_pub);
    let cookie = cookie_for_address(&key, peer);
    let sender_index = u32::from_le_bytes([msg[4], msg[5], msg[6], msg[7]]);
    let mut nonce = [0u8; 24];
    rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut nonce);
    let cipher = XChaCha20Poly1305::new_from_slice(&key)
        .map_err(|_| WireGuardError::InvalidKey("bad cookie key".into()))?;
    let encrypted = cipher
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: &cookie,
                aad: &msg[INIT_MAC2_OFFSET..INIT_MAC2_OFFSET + TAG_LEN],
            },
        )
        .map_err(|_| WireGuardError::AuthenticationFailed)?;
    let mut out = Vec::with_capacity(COOKIE_LEN);
    out.push(COOKIE_TYPE);
    out.extend_from_slice(&[0, 0, 0]);
    out.extend_from_slice(&sender_index.to_le_bytes());
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&encrypted);
    debug_assert_eq!(out.len(), COOKIE_LEN);
    Ok(out)
}

/// [`process_initiation`] with optional MAC2 verification against a cookie the responder issued.
#[allow(dead_code)]
fn process_initiation_with_cookie(
    msg: &[u8],
    static_priv: &[u8; 32],
    psk: Option<&[u8; 32]>,
    cookie: Option<&[u8; 16]>,
) -> Result<(Handshake, u32, [u8; 32], [u8; 32]), WireGuardError> {
    if let Some(cookie) = cookie {
        if !mac2_valid(msg, cookie) {
            return Err(WireGuardError::AuthenticationFailed);
        }
    }
    process_initiation(msg, static_priv, psk)
}

/// Processes an initiation on the responder side. Returns the handshake state, the initiator's
/// sender index, and the initiator's authenticated static public key.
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
    let expected_tag = mac1_tag(&msg[..INIT_LEN - 2 * TAG_LEN], &static_pub);
    if !constant_time_eq(
        &expected_tag,
        &msg[INIT_LEN - 2 * TAG_LEN..INIT_LEN - TAG_LEN],
    ) {
        return Err(WireGuardError::AuthenticationFailed);
    }

    let sender_index = u32::from_le_bytes([msg[4], msg[5], msg[6], msg[7]]);
    let mut e_pub = [0u8; 32];
    e_pub.copy_from_slice(&msg[8..40]);

    let mut hs = Handshake::init(&static_pub, psk);
    hs.mix_key(&e_pub);
    hs.mix_hash(&e_pub);

    let es = x25519(static_priv, &e_pub);
    hs.derive_key(&es);

    let mut initiator_static = [0u8; 32];
    let decrypted = hs.decrypt_and_hash(&msg[40..88])?;
    if decrypted.len() != 32 {
        return Err(WireGuardError::InvalidMessage("bad static length".into()));
    }
    initiator_static.copy_from_slice(&decrypted);

    let ss = x25519(static_priv, &initiator_static);
    hs.derive_key(&ss);
    let timestamp = hs.decrypt_and_hash(&msg[88..INIT_LEN - 2 * TAG_LEN])?;
    if timestamp.len() != 12 {
        return Err(WireGuardError::InvalidMessage(
            "bad timestamp length".into(),
        ));
    }

    Ok((hs, sender_index, initiator_static, e_pub))
}

/// Builds the response on the responder side after a successful initiation.
#[allow(dead_code)]
fn build_response(
    hs: &mut Handshake,
    sender_index: u32,
    receiver_index: u32,
    initiator_pub: &[u8; 32],
    initiator_e_pub: &[u8; 32],
) -> Result<Vec<u8>, WireGuardError> {
    let e_priv = random_scalar();
    build_response_with(
        hs,
        sender_index,
        receiver_index,
        initiator_pub,
        initiator_e_pub,
        &e_priv,
    )
}

/// Deterministic form of [`build_response`] used by the interop vector test.
#[allow(dead_code)]
fn build_response_with(
    hs: &mut Handshake,
    sender_index: u32,
    receiver_index: u32,
    initiator_pub: &[u8; 32],
    initiator_e_pub: &[u8; 32],
    e_priv: &[u8; 32],
) -> Result<Vec<u8>, WireGuardError> {
    let e_pub = x25519(e_priv, &base_point());
    hs.mix_hash(&e_pub);
    hs.mix_key(&e_pub);
    let ee = x25519(e_priv, initiator_e_pub);
    hs.mix_key(&ee);
    let se = x25519(e_priv, initiator_pub);
    hs.mix_key(&se);
    // psk2: always applied, with an all-zero psk when unset.
    let psk = hs.psk;
    hs.mix_key_and_hash(&psk);
    let encrypted_nothing = hs.encrypt_and_hash(&[])?;
    debug_assert_eq!(encrypted_nothing.len(), TAG_LEN);

    let mut msg = Vec::with_capacity(RESP_LEN);
    msg.push(RESP_TYPE);
    msg.extend_from_slice(&[0, 0, 0]);
    msg.extend_from_slice(&sender_index.to_le_bytes());
    msg.extend_from_slice(&receiver_index.to_le_bytes());
    msg.extend_from_slice(&e_pub);
    msg.extend_from_slice(&encrypted_nothing);
    debug_assert_eq!(msg.len(), RESP_LEN - 2 * TAG_LEN);
    let tag = mac1_tag(&msg, initiator_pub);
    msg.extend_from_slice(&tag);
    msg.extend_from_slice(&[0u8; TAG_LEN]);

    debug_assert_eq!(msg.len(), RESP_LEN);
    Ok(msg)
}

/// Processes the response on the initiator side, completing the handshake state.
fn process_response(
    hs: &mut Handshake,
    msg: &[u8],
    static_priv: &[u8; 32],
    e_priv: &[u8; 32],
    expected_receiver: u32,
) -> Result<u32, WireGuardError> {
    if msg.len() != RESP_LEN || msg[0] != RESP_TYPE {
        return Err(WireGuardError::InvalidMessage("bad response header".into()));
    }
    let static_pub = x25519(static_priv, &base_point());
    let expected_tag = mac1_tag(&msg[..RESP_LEN - 2 * TAG_LEN], &static_pub);
    if !constant_time_eq(
        &expected_tag,
        &msg[RESP_LEN - 2 * TAG_LEN..RESP_LEN - TAG_LEN],
    ) {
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
    hs.mix_key(&e_pub);
    let ee = x25519(e_priv, &e_pub);
    hs.mix_key(&ee);
    let se = x25519(static_priv, &e_pub);
    hs.mix_key(&se);
    let psk = hs.psk;
    hs.mix_key_and_hash(&psk);
    let nothing = hs.decrypt_and_hash(&msg[44..RESP_LEN - 2 * TAG_LEN])?;
    if !nothing.is_empty() {
        return Err(WireGuardError::InvalidMessage(
            "response payload not empty".into(),
        ));
    }
    Ok(sender_index)
}

/// Parses a cookie reply (type 3) and returns the 16-byte cookie to use as MAC2.
fn process_cookie_reply(
    msg: &[u8],
    receiver_index: u32,
    peer_pub: &[u8; 32],
    last_mac1: &[u8; 16],
) -> Option<[u8; 16]> {
    use chacha20poly1305::{XChaCha20Poly1305, XNonce};
    if msg.len() != COOKIE_LEN || msg[0] != COOKIE_TYPE {
        return None;
    }
    if u32::from_le_bytes([msg[4], msg[5], msg[6], msg[7]]) != receiver_index {
        return None;
    }
    let cipher = XChaCha20Poly1305::new_from_slice(&cookie_key(peer_pub)).ok()?;
    let nonce = XNonce::from_slice(&msg[8..32]);
    let cookie = cipher
        .decrypt(
            nonce,
            Payload {
                msg: &msg[32..64],
                aad: last_mac1,
            },
        )
        .ok()?;
    if cookie.len() != 16 {
        return None;
    }
    let mut out = [0u8; 16];
    out.copy_from_slice(&cookie);
    Some(out)
}

/// WireGuard transport key schedule: `KDF2(ck, nil)` gives `(t0, t1)`; the initiator sends with
/// `t0` and receives on `t1`, the responder does the opposite.
fn transport_keys(ck: &[u8; 32], initiator: bool) -> ([u8; 32], [u8; 32]) {
    let (t0, t1) = kdf2(ck, &[]);
    if initiator {
        (t0, t1)
    } else {
        (t1, t0)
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
        let mut buf = [0u8; 65_535];
        let mut cookie: Option<[u8; 16]> = None;
        let mut last_error = WireGuardError::Handshake("no response".into());
        for _ in 0..3 {
            let (initiation, mut hs, e_priv) = build_initiation(
                &self.private_key,
                &self.peer_public_key,
                self.psk.as_ref(),
                sender_index,
                cookie.as_ref(),
            )?;
            socket.send_to(&initiation, self.peer_endpoint).await?;
            let recv = tokio::time::timeout(self.connect_timeout, socket.recv_from(&mut buf)).await;
            match recv {
                Ok(Ok((n, _))) => {
                    if n >= COOKIE_LEN && buf[0] == COOKIE_TYPE {
                        let last_mac1: [u8; 16] = initiation[INIT_LEN - 2 * TAG_LEN..][..TAG_LEN]
                            .try_into()
                            .expect("mac1 slice is 16 bytes");
                        cookie = process_cookie_reply(
                            &buf[..n],
                            sender_index,
                            &self.peer_public_key,
                            &last_mac1,
                        );
                        last_error = WireGuardError::Handshake("cookie reply".into());
                        continue;
                    }
                    match process_response(
                        &mut hs,
                        &buf[..n],
                        &self.private_key,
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
    fn test_blake2s_and_kdf_vectors() {
        // RFC 7693 Appendix B: BLAKE2s-256("abc").
        assert_eq!(
            hex32("508c5e8c327c14e2e1a72ba34eeb452f37458b209ed63a294d999b4c86675982"),
            blake2s(b"abc")
        );

        // Reference values produced with Python's hashlib/hmac (independent implementation).
        let key = [0u8; 32];
        let input = b"input keying material";
        assert_eq!(
            hex32("c08d8e384b2432c6647e8935efc0601c8b165e30a449fb7ae09c137440cf7447"),
            kdf1(&key, input)
        );
        let (t0, t1) = kdf2(&key, input);
        assert_eq!(
            hex32("c08d8e384b2432c6647e8935efc0601c8b165e30a449fb7ae09c137440cf7447"),
            t0
        );
        assert_eq!(
            hex32("f0c56e8b1ddb495fb1da53bad2ea43302d40f13ddac0d7014c306bfbc74ec6f3"),
            t1
        );
        let (t0, t1, t2) = kdf3(&key, input);
        assert_eq!(
            hex32("c08d8e384b2432c6647e8935efc0601c8b165e30a449fb7ae09c137440cf7447"),
            t0
        );
        assert_eq!(
            hex32("f0c56e8b1ddb495fb1da53bad2ea43302d40f13ddac0d7014c306bfbc74ec6f3"),
            t1
        );
        assert_eq!(
            hex32("9ed16f7aefaed934d09370bd654ffd9eed18f97839da0464662b42414520bef8"),
            t2
        );
    }

    fn hex32(s: &str) -> [u8; 32] {
        hex_to_array(s)
    }

    fn hex_bytes(s: &str) -> Vec<u8> {
        (0..s.len() / 2)
            .map(|i| u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).unwrap())
            .collect()
    }

    fn hex12(s: &str) -> [u8; 12] {
        let raw = hex_bytes(s);
        let mut out = [0u8; 12];
        out.copy_from_slice(&raw);
        out
    }

    /// Byte-exact interop vector produced by an independent WireGuard handshake implementation
    /// (Python `cryptography` + `hashlib.blake2s`, transcribed from wireguard-go's
    /// `noise-protocol.go`/`noise-helpers.go`). Matching initiation, response, chain key and
    /// transport keys proves the BLAKE2s KDF, psk2 mixing and MAC1 layout are standard.
    #[test]
    fn test_wireguard_reference_vector() {
        let client_priv = hex32("1111111111111111111111111111111111111111111111111111111111111111");
        let server_priv = hex32("2222222222222222222222222222222222222222222222222222222222222222");
        let client_e_priv =
            hex32("3333333333333333333333333333333333333333333333333333333333333333");
        let server_e_priv =
            hex32("4444444444444444444444444444444444444444444444444444444444444444");
        let psk = hex32("5555555555555555555555555555555555555555555555555555555555555555");
        let client_pub = x25519(&client_priv, &base_point());
        let server_pub = x25519(&server_priv, &base_point());
        assert_eq!(
            client_pub,
            hex32("7b4e909bbe7ffe44c465a220037d608ee35897d31ef972f07f74892cb0f73f13")
        );
        assert_eq!(
            server_pub,
            hex32("0faa684ed28867b97f4a6a2dee5df8ce974e76b7018e3f22a1c4cf2678570f20")
        );
        let timestamp = hex12("400000006553f100075bcd15");

        let (init, mut client_hs, e_priv) = build_initiation_with(
            &client_priv,
            &server_pub,
            Some(&psk),
            0x0102_0304,
            None,
            &client_e_priv,
            timestamp,
        )
        .unwrap();
        assert_eq!(
            init,
            hex_bytes(concat!(
                "01000000040302017b0d47d93427f8311160781c7c733fd89f88970aef490d8a",
                "a0ee19a4cb8a1b1481e498317da959fba46669572516a5e6c021bfa620bb6c56",
                "ca0082e1feae14988c2c64d024c617734a263f76a008df04d0f94bad8ee75ec2",
                "e699a4409b009f65dd2862df9885111bb11805d93ed39a106fa0dce62a2c5f44",
                "5dbe309f00000000000000000000000000000000"
            ))
        );
        assert_eq!(e_priv, client_e_priv);

        let (mut server_hs, init_index, got_client_pub, got_client_e) =
            process_initiation(&init, &server_priv, Some(&psk)).unwrap();
        assert_eq!(init_index, 0x0102_0304);
        assert_eq!(got_client_pub, client_pub);
        assert_eq!(got_client_e, x25519(&client_e_priv, &base_point()));

        let resp = build_response_with(
            &mut server_hs,
            0x0506_0708,
            init_index,
            &got_client_pub,
            &got_client_e,
            &server_e_priv,
        )
        .unwrap();
        assert_eq!(
            resp,
            hex_bytes(concat!(
                "020000000807060504030201ff2ee45601ec1b67310c7790404585ae697331ee",
                "e1c1f8cf2419731c1fff3e6bd7f89a674a43e60ce331c1d71d751db655e2802a",
                "38035be8173fc51fb59279c400000000000000000000000000000000"
            ))
        );

        let responder_index = process_response(
            &mut client_hs,
            &resp,
            &client_priv,
            &client_e_priv,
            0x0102_0304,
        )
        .unwrap();
        assert_eq!(responder_index, 0x0506_0708);
        assert_eq!(
            client_hs.ck,
            hex32("209dea3ad2dc1f199fbabd13b4f744c30fe13520a3978ce6d931d8f30e20853c")
        );
        assert_eq!(client_hs.ck, server_hs.ck);

        let (c_send, c_recv) = transport_keys(&client_hs.ck, true);
        let (s_send, s_recv) = transport_keys(&server_hs.ck, false);
        assert_eq!(
            c_send,
            hex32("a007faf842d83f5bd3be20a14e0ffcec34c84867b78b051980602713205922de")
        );
        assert_eq!(
            c_recv,
            hex32("d982d5cd10d34a7802b6c19fa441cd9164d70e4f4d62007ab416879ee8bd1b99")
        );
        assert_eq!(c_send, s_recv);
        assert_eq!(c_recv, s_send);
    }

    #[test]
    fn test_noise_handshake_keys_match() {
        let client_priv = [0x22u8; 32];
        let server_priv = [0x77u8; 32];
        let psk = [0x99u8; 32];
        let client_pub = x25519(&client_priv, &base_point());
        let server_pub = x25519(&server_priv, &base_point());

        let (init, mut client_hs, client_e) =
            build_initiation(&client_priv, &server_pub, Some(&psk), 111, None).unwrap();
        let (mut server_hs, init_index, peer_static, peer_e) =
            process_initiation(&init, &server_priv, Some(&psk)).unwrap();
        assert_eq!(init_index, 111);
        assert_eq!(peer_static, client_pub);

        let resp = build_response(&mut server_hs, 222, init_index, &peer_static, &peer_e).unwrap();
        let responder_index =
            process_response(&mut client_hs, &resp, &client_priv, &client_e, 111).unwrap();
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
            let resp = build_response(&mut hs, 4242, init_index, &peer_static, &peer_e).unwrap();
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

    #[test]
    fn cookie_reply_roundtrip_is_deterministic() {
        const CLIENT_PRIV: [u8; 32] = [0x44u8; 32];
        const SERVER_PRIV: [u8; 32] = [0x55u8; 32];
        let server_pub = x25519(&SERVER_PRIV, &base_point());
        let peer: std::net::SocketAddr = "192.0.2.10:51820".parse().unwrap();

        let (init, _hs, _e_priv) =
            build_initiation(&CLIENT_PRIV, &server_pub, None, 7, None).unwrap();
        let cookie = initiation_cookie_required(&init, &SERVER_PRIV, peer).expect("no mac2");
        let reply = cookie_reply(&init, &SERVER_PRIV, peer).unwrap();
        let mut mac1 = [0u8; 16];
        mac1.copy_from_slice(&init[INIT_MAC2_OFFSET..INIT_MAC2_OFFSET + TAG_LEN]);
        assert_eq!(
            process_cookie_reply(&reply, 7, &server_pub, &mac1),
            Some(cookie)
        );

        let (second, _hs, _e) =
            build_initiation(&CLIENT_PRIV, &server_pub, None, 7, Some(&cookie)).unwrap();
        assert_ne!(&second[INIT_MAC2_OFFSET + TAG_LEN..], &[0u8; 16][..]);
        assert!(initiation_cookie_required(&second, &SERVER_PRIV, peer).is_none());
        assert!(process_initiation_with_cookie(&second, &SERVER_PRIV, None, Some(&cookie)).is_ok());
        // MAC2 is bound to the address: a different source port invalidates it.
        let other: std::net::SocketAddr = "192.0.2.10:51821".parse().unwrap();
        assert!(initiation_cookie_required(&second, &SERVER_PRIV, other).is_some());
    }

    /// A responder that issues a cookie reply under load must see the client resend its
    /// initiation with a valid MAC2, and the tunnel must then come up and carry data.
    #[tokio::test]
    async fn cookie_reply_makes_client_resend_with_mac2() {
        const CLIENT_PRIV: [u8; 32] = [0x33u8; 32];
        const SERVER_PRIV: [u8; 32] = [0x88u8; 32];

        let server_pub = x25519(&SERVER_PRIV, &base_point());
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer_addr = server.local_addr().unwrap();

        let peer = tokio::spawn(async move {
            let mut buf = [0u8; 65_535];

            // First initiation: no MAC2, so the responder answers with a cookie reply.
            let (n, from) = server.recv_from(&mut buf).await.unwrap();
            let cookie = initiation_cookie_required(&buf[..n], &SERVER_PRIV, from)
                .expect("unvalidated MAC2 must trigger a cookie reply");
            assert_eq!(
                &buf[..n][INIT_MAC2_OFFSET + TAG_LEN..INIT_LEN],
                &[0u8; 16][..]
            );
            let reply = cookie_reply(&buf[..n], &SERVER_PRIV, from).unwrap();
            server.send_to(&reply, from).await.unwrap();

            // Second initiation: MAC2 must now validate against the cookie we issued.
            let (n, from) = server.recv_from(&mut buf).await.unwrap();
            assert!(
                initiation_cookie_required(&buf[..n], &SERVER_PRIV, from).is_none(),
                "client must resend with a valid MAC2"
            );
            let (mut hs, init_index, peer_static, peer_e) =
                process_initiation_with_cookie(&buf[..n], &SERVER_PRIV, None, Some(&cookie))
                    .unwrap();
            let resp = build_response(&mut hs, 0x5151, init_index, &peer_static, &peer_e).unwrap();
            server.send_to(&resp, from).await.unwrap();

            let (send_key, recv_key) = transport_keys(&hs.ck, false);
            let (n, from) = server.recv_from(&mut buf).await.unwrap();
            let (_, _, payload) = data_msg_open(&recv_key, &buf[..n]).unwrap();
            let echo = data_msg_seal(&send_key, init_index, 0, &payload);
            server.send_to(&echo, from).await.unwrap();
        });

        let opts = WireGuardOutboundOptions {
            private_key: BASE64.encode(CLIENT_PRIV),
            peer_public_key: BASE64.encode(server_pub),
            peer_endpoint: peer_addr.to_string(),
            local_address: vec!["10.0.0.2/32".into()],
            connect_timeout: Some(3),
            ..Default::default()
        };
        let outbound = WireGuardOutbound::new("wg-cookie", &opts).unwrap();
        let target = OutboundTarget::socket("127.0.0.1:443".parse().unwrap());
        let mut stream = outbound.connect(&target).await.unwrap();
        stream.write_all(b"cookie ok").await.unwrap();
        let mut buf = [0u8; 32];
        let n = tokio::time::timeout(Duration::from_secs(3), stream.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..n], b"cookie ok");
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
