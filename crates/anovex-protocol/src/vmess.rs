//! VMess (AEAD authentication, standard data format) implemented natively.
//!
//! Follows the V2Fly VMess specification: `EAuID | ALength | Nonce | AHeader | chunks`.
//! Scope: AEAD request authentication, `security = "aes-128-gcm"` payload, standard chunked
//! transport (Opt S) without metadata masking/padding/auth-length, `alter_id = 0`. Anything else
//! (legacy MD5 auth, alter_id > 0, other ciphers) is rejected explicitly at config validation.

use std::collections::HashMap;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use aes::cipher::{BlockDecrypt, BlockEncrypt, KeyInit as AesInit};
use aes::Aes128;
use aes_gcm::aead::Aead;
use aes_gcm::Aes128Gcm;

use anovex_common::addr::SocksAddr;
use anovex_common::dial::{Dialer, DirectDialer, DomainResolver};
use anovex_dns::tls_client::TlsClientOptions;
use anovex_route::outbound::{
    Outbound, OutboundError, OutboundKind, OutboundStream, OutboundTarget, OutboundUdp,
};
use async_trait::async_trait;
use md5::Md5;
use sha2::{Digest, Sha256};
use sha3::digest::{ExtendableOutput, XofReader};
use sha3::{Shake128, Shake128Reader};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::TcpStream;

pub const OPT_STANDARD: u8 = 0x01;
pub const SEC_AES128_GCM: u8 = 0x03;
pub const SEC_CHACHA20_POLY1305: u8 = 0x04;
pub const SEC_NONE: u8 = 0x05;
pub const CMD_TCP: u8 = 0x01;
pub const CMD_UDP: u8 = 0x02;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum VmessCipher {
    #[default]
    Aes128Gcm,
    ChaCha20Poly1305,
    None,
}

impl VmessCipher {
    pub fn from_config(name: Option<&str>) -> Option<Self> {
        match name.unwrap_or("auto") {
            "" | "auto" | "aes-128-gcm" => Some(Self::Aes128Gcm),
            "chacha20-poly1305" => Some(Self::ChaCha20Poly1305),
            "none" | "zero" => Some(Self::None),
            _ => None,
        }
    }

    pub fn from_wire(sec: u8) -> Option<Self> {
        match sec {
            SEC_AES128_GCM => Some(Self::Aes128Gcm),
            SEC_CHACHA20_POLY1305 => Some(Self::ChaCha20Poly1305),
            SEC_NONE => Some(Self::None),
            _ => None,
        }
    }

    pub fn wire_byte(self) -> u8 {
        match self {
            Self::Aes128Gcm => SEC_AES128_GCM,
            Self::ChaCha20Poly1305 => SEC_CHACHA20_POLY1305,
            Self::None => SEC_NONE,
        }
    }

    /// AEAD tag overhead appended to each sealed chunk.
    pub fn tag_len(self) -> usize {
        match self {
            Self::Aes128Gcm | Self::ChaCha20Poly1305 => 16,
            Self::None => 0,
        }
    }
}

fn chacha20_key(key: &[u8; 16]) -> [u8; 32] {
    let k1 = Md5::digest(key);
    let k2 = Md5::digest(k1);
    let mut out = [0u8; 32];
    out[..16].copy_from_slice(&k1);
    out[16..].copy_from_slice(&k2);
    out
}

fn seal_chunk(
    cipher_kind: VmessCipher,
    key: &[u8; 16],
    nonce: &[u8; 12],
    plain: &[u8],
) -> io::Result<Vec<u8>> {
    use aes_gcm::aead::Payload;
    use chacha20poly1305::{ChaCha20Poly1305, KeyInit};
    match cipher_kind {
        VmessCipher::Aes128Gcm => seal(key, nonce, plain, &[]),
        VmessCipher::ChaCha20Poly1305 => {
            let k = chacha20_key(key);
            let cipher = ChaCha20Poly1305::new_from_slice(&k)
                .map_err(|_| io::Error::other("vmess: bad chacha20 key"))?;
            cipher
                .encrypt(
                    nonce.into(),
                    Payload {
                        msg: plain,
                        aad: &[],
                    },
                )
                .map_err(|_| io::Error::other("vmess: chacha20 seal failed"))
        }
        VmessCipher::None => Ok(plain.to_vec()),
    }
}

fn open_chunk(
    cipher_kind: VmessCipher,
    key: &[u8; 16],
    nonce: &[u8; 12],
    sealed: &[u8],
) -> io::Result<Vec<u8>> {
    use aes_gcm::aead::Payload;
    use chacha20poly1305::{ChaCha20Poly1305, KeyInit};
    match cipher_kind {
        VmessCipher::Aes128Gcm => open(key, nonce, sealed, &[]),
        VmessCipher::ChaCha20Poly1305 => {
            let k = chacha20_key(key);
            let cipher = ChaCha20Poly1305::new_from_slice(&k)
                .map_err(|_| io::Error::other("vmess: bad chacha20 key"))?;
            cipher
                .decrypt(
                    nonce.into(),
                    Payload {
                        msg: sealed,
                        aad: &[],
                    },
                )
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "vmess: auth failed"))
        }
        VmessCipher::None => Ok(sealed.to_vec()),
    }
}
const VERSION: u8 = 1;
/// Maximum on-wire chunk length (2-byte length field, VMess spec caps it at 2^14).
/// The VMess AEAD chunk nonce is `counter_be16 || iv[2..12]`, so the 16-bit counter is part of
/// the on-wire format and cannot be widened without breaking interop. It must therefore never
/// wrap: two chunks sharing a nonce under the same per-connection key leak the XOR of their
/// plaintexts (and make the tag forgeable for AES-GCM). With `MAX_CHUNK` that is exactly 1 GiB
/// per direction, which a single large download reaches routinely and silently. Once exhausted,
/// the stream is terminated instead of continuing insecurely.
const VMESS_MAX_CHUNKS: u64 = 65_536;

#[inline]
fn next_chunk_counter(counter: &mut u16, dir: &str) -> io::Result<()> {
    match counter.checked_add(1) {
        Some(next) => {
            *counter = next;
            Ok(())
        }
        None => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "VMess AEAD {dir} chunk counter exhausted after {VMESS_MAX_CHUNKS} chunks \
                 (~1 GiB): refusing to reuse an AEAD nonce, the stream must be rekeyed"
            ),
        )),
    }
}

const MAX_CHUNK: usize = 1 << 14;
/// Maximum plaintext bytes per chunk; the length field carries the *sealed* length.
const MAX_CHUNK_PLAIN: usize = MAX_CHUNK - 16;

/// HMAC block size for SHA-256 (also used for the nested chain).
const HMAC_BLOCK: usize = 64;

fn sha256_hash(data: &[u8]) -> [u8; 32] {
    let digest = Sha256::digest(data);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

/// HMAC-SHA256 generalised over an arbitrary 32-byte "hash function", which is
/// what the V2Fly `hMacCreator` chain requires: every level uses the *parent*
/// HMAC as its compression function rather than the parent's output as a key.
fn hmac_with<F>(hash: &F, key: &[u8], msg: &[u8]) -> [u8; 32]
where
    F: Fn(&[u8]) -> [u8; 32],
{
    let mut padded = [0u8; HMAC_BLOCK];
    if key.len() > HMAC_BLOCK {
        padded[..32].copy_from_slice(&hash(key));
    } else {
        padded[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; HMAC_BLOCK];
    let mut opad = [0x5cu8; HMAC_BLOCK];
    for i in 0..HMAC_BLOCK {
        ipad[i] ^= padded[i];
        opad[i] ^= padded[i];
    }
    let mut inner_input = Vec::with_capacity(HMAC_BLOCK + msg.len());
    inner_input.extend_from_slice(&ipad);
    inner_input.extend_from_slice(msg);
    let inner = hash(&inner_input);
    let mut outer_input = Vec::with_capacity(HMAC_BLOCK + 32);
    outer_input.extend_from_slice(&opad);
    outer_input.extend_from_slice(&inner);
    hash(&outer_input)
}

/// Evaluates the nested HMAC chain for `levels` over `data`.
/// `levels[0]` is the root salt (`"VMess AEAD KDF"`) keyed with plain SHA-256;
/// each subsequent level wraps its parent as the hash function.
fn kdf_chain(levels: &[&[u8]], data: &[u8]) -> [u8; 32] {
    match levels {
        [] => sha256_hash(data),
        [root] => hmac_with(&sha256_hash, root, data),
        _ => {
            let (parent, key) = levels.split_at(levels.len() - 1);
            let hash = |d: &[u8]| kdf_chain(parent, d);
            hmac_with(&hash, key[0], data)
        }
    }
}

/// V2Fly KDF: nested HMAC-SHA256 chain over `paths`, then absorb the master key.
///
/// The reference implementation builds `hmac.New(parent.Create, value)`, i.e.
/// each level is an HMAC whose *compression function* is the parent HMAC.
/// Flattening that into "use the parent digest as the next key" produces
/// entirely different output and makes every server reject the auth ID.
pub fn kdf(key: &[u8], paths: &[&[u8]]) -> [u8; 32] {
    let mut levels: Vec<&[u8]> = Vec::with_capacity(paths.len() + 1);
    levels.push(b"VMess AEAD KDF");
    levels.extend_from_slice(paths);
    kdf_chain(&levels, key)
}

pub fn cmd_key(uuid: &[u8; 16]) -> [u8; 16] {
    let mut hasher = Md5::new();
    hasher.update(uuid);
    hasher.update(b"c48619fe-8f02-49e0-b9e9-edf763e17e21");
    let digest = hasher.finalize();
    let mut key = [0u8; 16];
    key.copy_from_slice(&digest);
    key
}

pub fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for byte in data {
        crc ^= *byte as u32;
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xedb8_8320 & mask);
        }
    }
    !crc
}

pub fn fnv1a(data: &[u8]) -> u32 {
    let mut hash = 0x811c_9dc5u32;
    for byte in data {
        hash ^= *byte as u32;
        hash = hash.wrapping_mul(0x0100_0193);
    }
    hash
}

fn aes_ecb_encrypt(key: &[u8], block: &mut [u8; 16]) -> io::Result<()> {
    let cipher = Aes128::new_from_slice(key).map_err(|_| io::Error::other("vmess: bad AES key"))?;
    let mut b = aes::Block::from(*block);
    cipher.encrypt_block(&mut b);
    block.copy_from_slice(&b);
    Ok(())
}

fn aes_ecb_decrypt(key: &[u8], block: &mut [u8; 16]) -> io::Result<()> {
    let cipher = Aes128::new_from_slice(key).map_err(|_| io::Error::other("vmess: bad AES key"))?;
    let mut b = aes::Block::from(*block);
    cipher.decrypt_block(&mut b);
    block.copy_from_slice(&b);
    Ok(())
}

fn seal(key: &[u8], nonce: &[u8], plain: &[u8], ad: &[u8]) -> io::Result<Vec<u8>> {
    use aes_gcm::aead::Payload;
    let cipher =
        Aes128Gcm::new_from_slice(key).map_err(|_| io::Error::other("vmess: bad AEAD key"))?;
    let nonce_arr: [u8; 12] = nonce
        .try_into()
        .map_err(|_| io::Error::other("vmess: bad nonce length"))?;
    cipher
        .encrypt(
            &nonce_arr.into(),
            Payload {
                msg: plain,
                aad: ad,
            },
        )
        .map_err(|_| io::Error::other("vmess: seal failed"))
}

fn open(key: &[u8], nonce: &[u8], cipher_text: &[u8], ad: &[u8]) -> io::Result<Vec<u8>> {
    use aes_gcm::aead::Payload;
    let cipher =
        Aes128Gcm::new_from_slice(key).map_err(|_| io::Error::other("vmess: bad AEAD key"))?;
    let nonce_arr: [u8; 12] = nonce
        .try_into()
        .map_err(|_| io::Error::other("vmess: bad nonce length"))?;
    cipher
        .decrypt(
            &nonce_arr.into(),
            Payload {
                msg: cipher_text,
                aad: ad,
            },
        )
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "vmess: auth failed"))
}

fn header_aead_keys(cmd_key: &[u8; 16], eauid: &[u8], nonce: &[u8]) -> ([u8; 16], [u8; 12]) {
    let key = kdf(cmd_key, &[b"VMess Header AEAD Key", eauid, nonce]);
    let iv = kdf(cmd_key, &[b"VMess Header AEAD Nonce", eauid, nonce]);
    let mut k = [0u8; 16];
    k.copy_from_slice(&key[..16]);
    let mut n = [0u8; 12];
    n.copy_from_slice(&iv[..12]);
    (k, n)
}

fn length_aead_keys(cmd_key: &[u8; 16], eauid: &[u8], nonce: &[u8]) -> ([u8; 16], [u8; 12]) {
    let key = kdf(cmd_key, &[b"VMess Header AEAD Key_Length", eauid, nonce]);
    let iv = kdf(cmd_key, &[b"VMess Header AEAD Nonce_Length", eauid, nonce]);
    let mut k = [0u8; 16];
    k.copy_from_slice(&key[..16]);
    let mut n = [0u8; 12];
    n.copy_from_slice(&iv[..12]);
    (k, n)
}

fn resp_header_keys(resp_key: &[u8; 16], resp_iv: &[u8; 16]) -> ([u8; 16], [u8; 12]) {
    let key = kdf(resp_key, &[b"AEAD Resp Header Key"]);
    let iv = kdf(resp_iv, &[b"AEAD Resp Header IV"]);
    let mut k = [0u8; 16];
    k.copy_from_slice(&key[..16]);
    let mut n = [0u8; 12];
    n.copy_from_slice(&iv[..12]);
    (k, n)
}

fn resp_len_keys(resp_key: &[u8; 16], resp_iv: &[u8; 16]) -> ([u8; 16], [u8; 12]) {
    let key = kdf(resp_key, &[b"AEAD Resp Header Len Key"]);
    let iv = kdf(resp_iv, &[b"AEAD Resp Header Len IV"]);
    let mut k = [0u8; 16];
    k.copy_from_slice(&key[..16]);
    let mut n = [0u8; 12];
    n.copy_from_slice(&iv[..12]);
    (k, n)
}

pub struct RequestHeader {
    pub iv: [u8; 16],
    pub key: [u8; 16],
    /// Response authentication byte `V`. The VMess spec defines it as a single random byte, and
    /// the server echoes it back in the response header.
    pub response_v: u8,
    pub option: u8,
    pub security: u8,
    pub command: u8,
    pub target: SocksAddr,
}

/// VMess address types. These differ from SOCKS5 (`Domain=3, IPv6=4`) and must not be reused
/// from the Shadowsocks codec.
const ATYP_IPV4: u8 = 0x01;
const ATYP_DOMAIN: u8 = 0x02;
const ATYP_IPV6: u8 = 0x03;

/// Encodes the VMess instruction address: `T | A` (no port; the port precedes the address).
fn encode_vmess_addr(target: &SocksAddr, out: &mut Vec<u8>) {
    match target {
        SocksAddr::Ip(std::net::IpAddr::V4(ip), _) => {
            out.push(ATYP_IPV4);
            out.extend_from_slice(&ip.octets());
        }
        SocksAddr::Ip(std::net::IpAddr::V6(ip), _) => {
            out.push(ATYP_IPV6);
            out.extend_from_slice(&ip.octets());
        }
        SocksAddr::Domain(domain, _) => {
            out.push(ATYP_DOMAIN);
            out.push(domain.len() as u8);
            out.extend_from_slice(domain.as_bytes());
        }
    }
}

fn decode_vmess_addr(buf: &[u8], port: u16) -> io::Result<SocksAddr> {
    let (atyp, rest) = buf
        .split_first()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "empty vmess address"))?;
    match *atyp {
        ATYP_IPV4 => {
            if rest.len() < 4 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "short vmess ipv4",
                ));
            }
            Ok(SocksAddr::Ip(
                std::net::Ipv4Addr::new(rest[0], rest[1], rest[2], rest[3]).into(),
                port,
            ))
        }
        ATYP_IPV6 => {
            if rest.len() < 16 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "short vmess ipv6",
                ));
            }
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&rest[..16]);
            Ok(SocksAddr::Ip(std::net::Ipv6Addr::from(octets).into(), port))
        }
        ATYP_DOMAIN => {
            let len = *rest
                .first()
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "short vmess domain"))?
                as usize;
            if rest.len() < 1 + len {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "short vmess domain body",
                ));
            }
            Ok(SocksAddr::Domain(
                String::from_utf8_lossy(&rest[1..1 + len]).into_owned(),
                port,
            ))
        }
        other => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unsupported vmess address type {other}"),
        )),
    }
}

/// Encodes the full AEAD request envelope: `EAuID | ALength | Nonce | AHeader`.
pub fn encode_request(uuid: &[u8; 16], header: &RequestHeader) -> io::Result<Vec<u8>> {
    let cmd_key = cmd_key(uuid);

    // EAuID plaintext: timestamp(8) | rand(4) | crc32(timestamp|rand)(4)
    let mut eauid_plain = [0u8; 16];
    let timestamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or_default();
    eauid_plain[..8].copy_from_slice(&timestamp.to_be_bytes());
    let rand: [u8; 4] = rand::random();
    eauid_plain[8..12].copy_from_slice(&rand);
    let crc = crc32(&eauid_plain[..12]);
    eauid_plain[12..].copy_from_slice(&crc.to_be_bytes());
    let eauid_key = kdf(&cmd_key, &[b"AES Auth ID Encryption"]);
    let mut eauid = eauid_plain;
    aes_ecb_encrypt(&eauid_key[..16], &mut eauid)?;

    // Instruction plaintext. Layout per the VMess specification:
    //   Version(1) | RequestIV(16) | RequestKey(16) | ResponseV(1) | Option(1)
    //   | (PaddingLen<<4 | Security)(1) | Reserved(1, 0x00) | Command(1)
    //   | Port(2, BE) | AddressType(1) | Address | Padding | FNV1a(4)
    let mut body = Vec::with_capacity(96);
    body.push(VERSION);
    body.extend_from_slice(&header.iv);
    body.extend_from_slice(&header.key);
    body.push(header.response_v);
    body.push(header.option);
    // Random header padding (0..=15), announced in the high nibble.
    let padding_len = (rand::random::<u8>() & 0x0f) as usize;
    body.push(((padding_len as u8) << 4) | (header.security & 0x0f));
    body.push(0); // Reserved, must be zero.
    body.push(header.command);
    body.extend_from_slice(&header.target.port().to_be_bytes());
    encode_vmess_addr(&header.target, &mut body);
    if padding_len > 0 {
        let padding: Vec<u8> = (0..padding_len).map(|_| rand::random::<u8>()).collect();
        body.extend_from_slice(&padding);
    }
    let checksum = fnv1a(&body);
    body.extend_from_slice(&checksum.to_be_bytes());

    let nonce: [u8; 8] = rand::random();
    let (hk, hn) = header_aead_keys(&cmd_key, &eauid, &nonce);
    let aheader = seal(&hk, &hn, &body, &eauid)?;
    let (lk, ln) = length_aead_keys(&cmd_key, &eauid, &nonce);
    let alength = seal(&lk, &ln, &(body.len() as u16).to_be_bytes(), &eauid)?;

    let mut out = Vec::with_capacity(16 + alength.len() + 8 + aheader.len());
    out.extend_from_slice(&eauid);
    out.extend_from_slice(&alength);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&aheader);
    Ok(out)
}

/// Validates `EAuID` and returns the instruction length for this candidate UUID.
/// `None` means "not enough bytes yet", `Err` means this UUID did not authenticate.
pub fn parse_header_len(prefix: &[u8], uuid: &[u8; 16]) -> io::Result<Option<u16>> {
    if prefix.len() < 16 + 18 + 8 {
        return Ok(None);
    }
    let cmd_key = cmd_key(uuid);
    let eauid_key = kdf(&cmd_key, &[b"AES Auth ID Encryption"]);
    let mut eauid = [0u8; 16];
    eauid.copy_from_slice(&prefix[..16]);
    aes_ecb_decrypt(&eauid_key[..16], &mut eauid)?;
    let crc = crc32(&eauid[..12]);
    if crc != u32::from_be_bytes([eauid[12], eauid[13], eauid[14], eauid[15]]) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "vmess auth id mismatch",
        ));
    }
    let nonce: [u8; 8] = prefix[16 + 18..16 + 18 + 8]
        .try_into()
        .expect("length checked");
    let (lk, ln) = length_aead_keys(&cmd_key, &prefix[..16], &nonce);
    let len_plain = open(&lk, &ln, &prefix[16..16 + 18], &prefix[..16])?;
    if len_plain.len() != 2 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "vmess bad length frame",
        ));
    }
    Ok(Some(u16::from_be_bytes([len_plain[0], len_plain[1]])))
}

/// Parses a request from `prefix` using the candidate UUID. `Ok(None)` means the prefix is too
/// short to decide yet, `Err` means this UUID did not authenticate.
pub fn parse_request(prefix: &[u8], uuid: &[u8; 16]) -> io::Result<Option<(RequestHeader, usize)>> {
    if prefix.len() < 16 {
        return Ok(None);
    }
    let cmd_key = cmd_key(uuid);
    let eauid_key = kdf(&cmd_key, &[b"AES Auth ID Encryption"]);
    let mut eauid = [0u8; 16];
    eauid.copy_from_slice(&prefix[..16]);
    aes_ecb_decrypt(&eauid_key[..16], &mut eauid)?;
    let crc = crc32(&eauid[..12]);
    if crc != u32::from_be_bytes([eauid[12], eauid[13], eauid[14], eauid[15]]) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "vmess auth id mismatch",
        ));
    }
    if prefix.len() < 16 + 18 + 8 {
        return Ok(None);
    }
    let nonce: [u8; 8] = prefix[16 + 18..16 + 18 + 8]
        .try_into()
        .expect("length checked");
    let (lk, ln) = length_aead_keys(&cmd_key, &prefix[..16], &nonce);
    let len_plain = open(&lk, &ln, &prefix[16..16 + 18], &prefix[..16])?;
    if len_plain.len() != 2 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "vmess bad length frame",
        ));
    }
    let header_len = u16::from_be_bytes([len_plain[0], len_plain[1]]) as usize;
    let total = 16 + 18 + 8 + header_len + 16;
    if prefix.len() < total {
        return Ok(None);
    }
    let (hk, hn) = header_aead_keys(&cmd_key, &prefix[..16], &nonce);
    let body = open(&hk, &hn, &prefix[16 + 18 + 8..total], &prefix[..16])?;
    let header = parse_instruction(&body)?;
    Ok(Some((header, total)))
}

fn parse_instruction(body: &[u8]) -> io::Result<RequestHeader> {
    // Version(1) IV(16) Key(16) V(1) Option(1) P|S(1) Reserved(1) Cmd(1) Port(2) T(1) + FNV1a(4)
    if body.len() < 1 + 16 + 16 + 1 + 1 + 1 + 1 + 1 + 2 + 1 + 4 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "vmess header too short",
        ));
    }
    if body[0] != VERSION {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "vmess version"));
    }
    let checksum = fnv1a(&body[..body.len() - 4]);
    let expected = u32::from_be_bytes([
        body[body.len() - 4],
        body[body.len() - 3],
        body[body.len() - 2],
        body[body.len() - 1],
    ]);
    if checksum != expected {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "vmess checksum"));
    }
    let mut iv = [0u8; 16];
    iv.copy_from_slice(&body[1..17]);
    let mut key = [0u8; 16];
    key.copy_from_slice(&body[17..33]);
    let response_v = body[33];
    let option = body[34];
    let padding_len = (body[35] >> 4) as usize;
    let security = body[35] & 0x0f;
    // body[36] is the reserved byte and is ignored on read.
    let command = body[37];
    let port = u16::from_be_bytes([body[38], body[39]]);
    // Address runs from 40 up to the checksum, minus any trailing padding.
    let addr_end = body
        .len()
        .checked_sub(4 + padding_len)
        .filter(|end| *end >= 40)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "vmess bad padding"))?;
    let target = decode_vmess_addr(&body[40..addr_end], port)?;
    Ok(RequestHeader {
        iv,
        key,
        response_v,
        option,
        security,
        command,
        target,
    })
}

pub fn encode_response_header(response_v: u8, req_key: &[u8], req_iv: &[u8]) -> Vec<u8> {
    let mut resp_key = [0u8; 16];
    let mut resp_iv = [0u8; 16];
    resp_key.copy_from_slice(&Sha256::digest(req_key)[..16]);
    resp_iv.copy_from_slice(&Sha256::digest(req_iv)[..16]);
    let (lk, ln) = resp_len_keys(&resp_key, &resp_iv);
    let (hk, hn) = resp_header_keys(&resp_key, &resp_iv);

    // Content: responseV | opt | cmd | length(=0)
    let content = [response_v, 0u8, 0u8, 0u8];
    let sealed_len = seal(&lk, &ln, &(content.len() as u16).to_be_bytes(), &[]).expect("seal");
    let sealed_body = seal(&hk, &hn, &content, &[]).expect("seal");
    let mut out = Vec::with_capacity(sealed_len.len() + sealed_body.len());
    out.extend_from_slice(&sealed_len);
    out.extend_from_slice(&sealed_body);
    out
}

/// Response-header reader state, driven lazily from the chunk reader's first `poll_read`.
///
/// VMess servers commonly withhold the response header until they have seen the client's first
/// application bytes (TLS ClientHello / HTTP request), so reading it eagerly inside `connect()`
/// deadlocks against those servers. Reading it on the first read instead both matches the
/// reference behaviour (sing-vmess / v2ray-core read it lazily) and removes the deadlock.
pub struct ResponseHeaderState {
    lk: [u8; 16],
    ln: [u8; 12],
    hk: [u8; 16],
    hn: [u8; 12],
    expect_v: u8,
    len_buf: [u8; 18],
    len_filled: usize,
    body: Vec<u8>,
    body_filled: usize,
}

impl ResponseHeaderState {
    pub fn new(req_key: &[u8; 16], req_iv: &[u8; 16], expect_v: u8) -> Self {
        let mut resp_key = [0u8; 16];
        let mut resp_iv = [0u8; 16];
        resp_key.copy_from_slice(&Sha256::digest(req_key)[..16]);
        resp_iv.copy_from_slice(&Sha256::digest(req_iv)[..16]);
        let (lk, ln) = resp_len_keys(&resp_key, &resp_iv);
        let (hk, hn) = resp_header_keys(&resp_key, &resp_iv);
        Self {
            lk,
            ln,
            hk,
            hn,
            expect_v,
            len_buf: [0u8; 18],
            len_filled: 0,
            body: Vec::new(),
            body_filled: 0,
        }
    }

    /// Drives the state machine to completion. `Poll::Ready(Ok(()))` means the header has been
    /// consumed and verified and the caller may proceed to read chunks.
    pub fn poll_consume<R>(&mut self, inner: &mut R, cx: &mut Context<'_>) -> Poll<io::Result<()>>
    where
        R: AsyncRead + Unpin,
    {
        loop {
            if self.body.is_empty() {
                // Phase 1: sealed 2-byte length.
                if self.len_filled < 18 {
                    let mut rb = ReadBuf::new(&mut self.len_buf[self.len_filled..]);
                    match Pin::new(&mut *inner).poll_read(cx, &mut rb) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Ready(Ok(())) => {}
                    }
                    let n = rb.filled().len();
                    if n == 0 {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "vmess response header truncated",
                        )));
                    }
                    self.len_filled += n;
                    if self.len_filled < 18 {
                        continue;
                    }
                }
                let len_plain = open(&self.lk, &self.ln, &self.len_buf, &[])?;
                if len_plain.len() != 2 {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "vmess response length",
                    )));
                }
                let m = u16::from_be_bytes([len_plain[0], len_plain[1]]) as usize;
                if m == 0 || m > MAX_CHUNK {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "vmess response header length out of range",
                    )));
                }
                self.body = vec![0u8; m + 16];
                self.body_filled = 0;
            }

            // Phase 2: sealed body.
            while self.body_filled < self.body.len() {
                let mut rb = ReadBuf::new(&mut self.body[self.body_filled..]);
                match Pin::new(&mut *inner).poll_read(cx, &mut rb) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Ready(Ok(())) => {}
                }
                let n = rb.filled().len();
                if n == 0 {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "vmess response body truncated",
                    )));
                }
                self.body_filled += n;
            }

            let content = open(&self.hk, &self.hn, &self.body, &[])?;
            // Content: V | opt | cmd | cmdLen | cmd
            if content.len() < 4 {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "vmess response header too short",
                )));
            }
            if content[0] != self.expect_v {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "vmess response header V mismatch",
                )));
            }
            let cmd_len = content[3] as usize;
            if content.len() < 4 + cmd_len {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "vmess response command truncated",
                )));
            }
            return Poll::Ready(Ok(()));
        }
    }
}

/// Eagerly reads and verifies the response header. Kept for tests and callers that know the
/// server answers immediately; the outbound path uses [`ResponseHeaderState`] lazily instead.
pub async fn read_response_header<S>(
    stream: &mut S,
    req_key: &[u8; 16],
    req_iv: &[u8; 16],
    expect_v: u8,
) -> io::Result<()>
where
    S: AsyncRead + Unpin,
{
    let mut state = ResponseHeaderState::new(req_key, req_iv, expect_v);
    std::future::poll_fn(|cx| state.poll_consume(stream, cx)).await
}

/// Chunk writer: 2-byte plaintext length, then AES-128-GCM(plaintext) with a counter nonce.
pub struct ChunkWriter {
    inner: OwnedWriteHalf,
    key: [u8; 16],
    iv: [u8; 16],
    cipher: VmessCipher,
    counter: u16,
    out: Vec<u8>,
    /// Bytes accepted by a poll_write that returned Pending; the retry only drains them.
    pending: Option<usize>,
}

impl ChunkWriter {
    pub fn new(inner: OwnedWriteHalf, key: [u8; 16], iv: [u8; 16]) -> Self {
        Self::with_cipher(inner, key, iv, VmessCipher::Aes128Gcm)
    }

    pub fn with_cipher(
        inner: OwnedWriteHalf,
        key: [u8; 16],
        iv: [u8; 16],
        cipher: VmessCipher,
    ) -> Self {
        Self {
            inner,
            key,
            iv,
            cipher,
            counter: 0,
            out: Vec::new(),
            pending: None,
        }
    }

    fn nonce(&self) -> [u8; 12] {
        let mut nonce = [0u8; 12];
        nonce[..2].copy_from_slice(&self.counter.to_be_bytes());
        nonce[2..].copy_from_slice(&self.iv[2..12]);
        nonce
    }

    fn encode(&mut self, data: &[u8]) -> io::Result<()> {
        let nonce = self.nonce();
        let sealed = seal_chunk(self.cipher, &self.key, &nonce, data)?;
        // The length field carries the *sealed* length (plaintext + AEAD tag), matching
        // v2ray-core / sing-vmess where the AEAD codec sits inside the chunk-length codec.
        self.out
            .extend_from_slice(&(sealed.len() as u16).to_be_bytes());
        self.out.extend_from_slice(&sealed);
        next_chunk_counter(&mut self.counter, "outbound")?;
        Ok(())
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
                        "vmess socket closed",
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

impl AsyncWrite for ChunkWriter {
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
                    if let Some(accepted) = self.pending.take() {
                        return Poll::Ready(Ok(accepted));
                    }
                }
            }
        }
        let take = buf.len().min(MAX_CHUNK_PLAIN);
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
        if !self.out.is_empty() {
            match self.as_mut().poll_drain(cx)? {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(()) => {}
            }
        }
        // Explicit zero-length chunk marks a clean end of stream.
        match Pin::new(&mut self.inner).poll_write(cx, &[0u8, 0u8]) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(_)) => {}
        }
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Chunk reader for the other direction.
/// Xray/v2ray chunk-size mask + global padding generator (`SHAKE128(bodyIV)` stream).
struct ShakeSizeParser {
    reader: Shake128Reader,
}

impl ShakeSizeParser {
    fn new(seed: &[u8; 16]) -> Self {
        let mut hasher = Shake128::default();
        sha3::digest::Update::update(&mut hasher, seed);
        Self {
            reader: hasher.finalize_xof(),
        }
    }

    fn next(&mut self) -> u16 {
        let mut buf = [0u8; 2];
        self.reader.read(&mut buf);
        u16::from_be_bytes(buf)
    }

    fn padding_len(&mut self) -> usize {
        self.next() as usize % 64
    }

    fn decode(&mut self, masked: [u8; 2]) -> u16 {
        self.next() ^ u16::from_be_bytes(masked)
    }

    fn encode(&mut self, size: u16) -> [u8; 2] {
        (self.next() ^ size).to_be_bytes()
    }
}

pub struct ChunkReader {
    inner: OwnedReadHalf,
    key: [u8; 16],
    iv: [u8; 16],
    cipher: VmessCipher,
    counter: u16,
    plain: Vec<u8>,
    pos: usize,
    eof: bool,
    response_header: Option<ResponseHeaderState>,
    /// Partially received sealed chunk. Must survive a `Poll::Pending` return, otherwise the
    /// bytes already consumed from the socket are lost and the stream desynchronises.
    pending_sealed: Vec<u8>,
    pending_filled: usize,
    /// Partially received 2-byte chunk length; same rationale as `pending_sealed`.
    pending_len: [u8; 2],
    pending_len_filled: usize,
}

impl ChunkReader {
    pub fn new(inner: OwnedReadHalf, key: [u8; 16], iv: [u8; 16]) -> Self {
        Self::with_cipher(inner, key, iv, VmessCipher::Aes128Gcm)
    }

    pub fn with_cipher(
        inner: OwnedReadHalf,
        key: [u8; 16],
        iv: [u8; 16],
        cipher: VmessCipher,
    ) -> Self {
        Self {
            inner,
            key,
            iv,
            cipher,
            counter: 0,
            plain: Vec::new(),
            pos: 0,
            eof: false,
            response_header: None,
            pending_sealed: Vec::new(),
            pending_filled: 0,
            pending_len: [0u8; 2],
            pending_len_filled: 0,
        }
    }

    /// Makes this reader consume the VMess response header before the first chunk.
    pub fn with_response_header(mut self, state: ResponseHeaderState) -> Self {
        self.response_header = Some(state);
        self
    }

    fn nonce(&self) -> [u8; 12] {
        let mut nonce = [0u8; 12];
        nonce[..2].copy_from_slice(&self.counter.to_be_bytes());
        nonce[2..].copy_from_slice(&self.iv[2..12]);
        nonce
    }
}

impl AsyncRead for ChunkReader {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        if let Some(mut state) = this.response_header.take() {
            match state.poll_consume(&mut this.inner, cx) {
                Poll::Pending => {
                    this.response_header = Some(state);
                    return Poll::Pending;
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {}
            }
        }
        loop {
            if this.pos < this.plain.len() {
                let take = (this.plain.len() - this.pos).min(buf.remaining());
                buf.put_slice(&this.plain[this.pos..this.pos + take]);
                this.pos += take;
                return Poll::Ready(Ok(()));
            }
            if this.eof {
                return Poll::Ready(Ok(()));
            }
            // The 2-byte length may arrive split across TCP segments, and a `Poll::Pending` return
            // must not discard what was already read — otherwise the stream desynchronises and
            // every later length field decodes as garbage.
            while this.pending_len_filled < 2 {
                let mut rb = ReadBuf::new(&mut this.pending_len[this.pending_len_filled..]);
                match Pin::new(&mut this.inner).poll_read(cx, &mut rb)? {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(()) => {}
                }
                let n = rb.filled().len();
                if n == 0 {
                    if this.pending_len_filled == 0 {
                        this.eof = true;
                        return Poll::Ready(Ok(()));
                    }
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "vmess stream ended mid-length",
                    )));
                }
                this.pending_len_filled += n;
            }
            // NOTE: `pending_len_filled` is reset only after the chunk body is fully consumed.
            // Resetting it here would make a `Poll::Pending` during the body read re-enter this
            // loop and consume the *next* chunk's length, desynchronising the stream.
            let len_buf = this.pending_len;
            // Sealed length: plaintext + AEAD tag.
            let len = u16::from_be_bytes(len_buf) as usize;
            if len == 0 {
                this.eof = true;
                return Poll::Ready(Ok(()));
            }
            // The length field carries the *sealed* size (plaintext + AEAD tag), so a peer that
            // fills a full 2^14 plaintext chunk legitimately sends MAX_CHUNK + tag bytes.
            if std::env::var("ANOVEX_VMESS_DEBUG").is_ok() {
                eprintln!(
                    "[vmess-len] counter={} len={} len_buf={:02x?} limit={}",
                    this.counter,
                    len,
                    len_buf,
                    MAX_CHUNK + this.cipher.tag_len()
                );
            }
            if len > MAX_CHUNK + this.cipher.tag_len() {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "vmess chunk too large",
                )));
            }
            let total = len;
            if this.pending_sealed.len() != total {
                this.pending_sealed = vec![0u8; total];
                this.pending_filled = 0;
            }
            while this.pending_filled < total {
                let mut rb = ReadBuf::new(&mut this.pending_sealed[this.pending_filled..]);
                match Pin::new(&mut this.inner).poll_read(cx, &mut rb)? {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(()) => {}
                }
                let n = rb.filled().len();
                if n == 0 {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "vmess stream ended mid-chunk",
                    )));
                }
                this.pending_filled += n;
            }
            let sealed = std::mem::take(&mut this.pending_sealed);
            this.pending_filled = 0;
            this.pending_len_filled = 0;
            let nonce = this.nonce();
            if std::env::var("ANOVEX_VMESS_DEBUG").is_ok() {
                eprintln!(
                    "[vmess-read] counter={} len={} len_buf={:02x?}",
                    this.counter, len, len_buf
                );
            }
            let plain = open_chunk(this.cipher, &this.key, &nonce, &sealed)?;
            if let Err(e) = next_chunk_counter(&mut this.counter, "inbound") {
                return Poll::Ready(Err(e));
            }
            this.plain = plain;
            this.pos = 0;
        }
    }
}

fn split(stream: TcpStream, key: [u8; 16], iv: [u8; 16]) -> (ChunkReader, ChunkWriter) {
    let (read_half, write_half) = stream.into_split();
    (
        ChunkReader::new(read_half, key, iv),
        ChunkWriter::new(write_half, key, iv),
    )
}

/// Combined VMess stream (request direction on the client, response direction on the server).
pub struct VmessStream {
    reader: ChunkReader,
    writer: ChunkWriter,
}

impl VmessStream {
    pub fn new(reader: ChunkReader, writer: ChunkWriter) -> Self {
        Self { reader, writer }
    }
}

impl AsyncRead for VmessStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.reader).poll_read(cx, buf)
    }
}

impl AsyncWrite for VmessStream {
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

pub struct VmessOutbound {
    tag: String,
    server: SocksAddr,
    uuid: [u8; 16],
    server_name: Option<String>,
    insecure: bool,
    tls: bool,
    alpn: Vec<String>,
    cipher: VmessCipher,
    dialer: Arc<dyn Dialer>,
    timeout: Duration,
}

impl VmessOutbound {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        tag: impl Into<String>,
        server: SocksAddr,
        uuid: [u8; 16],
        tls: bool,
        server_name: Option<String>,
        insecure: bool,
        alpn: Vec<String>,
        timeout: Duration,
    ) -> Self {
        Self {
            tag: tag.into(),
            server,
            uuid,
            server_name,
            insecure,
            tls,
            alpn,
            cipher: VmessCipher::Aes128Gcm,
            dialer: DirectDialer::new("vmess-out", timeout),
            timeout,
        }
    }

    pub fn with_cipher(mut self, cipher: VmessCipher) -> Self {
        self.cipher = cipher;
        self
    }

    /// Scopes this outbound's own server-domain resolution to the proxy-server nameserver.
    pub fn with_resolver(mut self, resolver: Option<Arc<dyn DomainResolver>>) -> Self {
        match resolver {
            Some(resolver) => {
                self.dialer = DirectDialer::new_with_resolver("vmess-out", self.timeout, resolver);
            }
            // No profile nameserver: fail closed instead of leaking the node domain to the
            // system resolver (cross-profile leakage / possible proxy loop).
            None => {
                self.dialer = DirectDialer::new_strict("vmess-out", self.timeout);
            }
        }
        self
    }
}

#[async_trait]
impl Outbound for VmessOutbound {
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
        let socks_target = match (&target.addr, &target.domain) {
            (_, Some(domain)) => SocksAddr::Domain(domain.clone(), target.port),
            (Some(addr), None) => SocksAddr::Ip(addr.ip(), target.port),
            (None, None) => return Err(OutboundError::Invalid("vmess needs a destination".into())),
        };
        self.connect_chunk_stream(CMD_TCP, &socks_target).await
    }

    async fn connect_udp_session(&self) -> Result<Box<dyn OutboundUdp>, OutboundError> {
        let (tx, rx) = tokio::sync::mpsc::channel(256);
        Ok(Box::new(VmessUdpSession {
            outbound: VmessUdpParams {
                server: self.server.clone(),
                uuid: self.uuid,
                server_name: self.server_name.clone(),
                insecure: self.insecure,
                tls: self.tls,
                alpn: self.alpn.clone(),
                cipher: self.cipher,
                dialer: Arc::clone(&self.dialer),
                timeout: self.timeout,
            },
            streams: tokio::sync::Mutex::new(HashMap::new()),
            tx,
            rx: tokio::sync::Mutex::new(rx),
        }))
    }
}

impl VmessOutbound {
    /// Opens a VMess connection with the given command and returns its AEAD chunk stream.
    async fn connect_chunk_stream(
        &self,
        command: u8,
        socks_target: &SocksAddr,
    ) -> Result<Box<dyn OutboundStream>, OutboundError> {
        vmess_chunk_stream(
            &self.dialer,
            &self.server,
            self.uuid,
            self.server_name.as_deref(),
            self.insecure,
            self.tls,
            &self.alpn,
            self.cipher,
            self.timeout,
            command,
            socks_target,
        )
        .await
    }
}

/// Free helper building a VMess AEAD chunk stream from explicit parameters (shared by the TCP
/// outbound and the UDP session which must open one stream per destination).
#[allow(clippy::too_many_arguments)]
async fn vmess_chunk_stream(
    dialer: &Arc<dyn Dialer>,
    server: &SocksAddr,
    uuid: [u8; 16],
    server_name: Option<&str>,
    insecure: bool,
    tls: bool,
    alpn: &[String],
    cipher: VmessCipher,
    timeout: Duration,
    command: u8,
    socks_target: &SocksAddr,
) -> Result<Box<dyn OutboundStream>, OutboundError> {
    let stream = tokio::time::timeout(timeout, dialer.dial_tcp(server))
        .await
        .map_err(|_| {
            OutboundError::Io(io::Error::new(
                io::ErrorKind::TimedOut,
                "vmess dial timeout",
            ))
        })?
        .map_err(OutboundError::Io)?;

    let header = RequestHeader {
        iv: rand::random(),
        key: rand::random(),
        response_v: rand::random(),
        option: OPT_STANDARD,
        security: cipher.wire_byte(),
        command,
        target: socks_target.clone(),
    };
    let envelope = encode_request(&uuid, &header)
        .map_err(|e| OutboundError::Invalid(format!("vmess header: {e}")))?;
    let resp_header = ResponseHeaderState::new(&header.key, &header.iv, header.response_v);

    if tls {
        let name = server_name
            .map(str::to_string)
            .unwrap_or_else(|| server.host_string());
        let config = anovex_dns::tls_client::client_config(&TlsClientOptions {
            alpn: alpn.to_vec(),
            insecure,
            ..Default::default()
        })
        .map_err(|e| OutboundError::Invalid(format!("vmess TLS setup: {e}")))?;
        let connector = tokio_rustls::TlsConnector::from(config);
        let server_name = anovex_dns::tls_client::server_name(&name)
            .map_err(|e| OutboundError::Invalid(format!("vmess SNI: {e}")))?;
        let mut tls_stream = connector
            .connect(server_name, stream)
            .await
            .map_err(|e| OutboundError::Io(io::Error::other(format!("vmess TLS: {e}"))))?;
        tls_stream
            .write_all(&envelope)
            .await
            .map_err(OutboundError::Io)?;
        tls_stream.flush().await.map_err(OutboundError::Io)?;
        // The response header is consumed lazily on the first read, not here: some servers only
        // emit it after receiving the client's first application bytes.
        let (read_half, write_half) = tokio::io::split(tls_stream);
        let reader = SplitChunkReader::with_cipher(
            read_half,
            resp_key(&header.key),
            resp_iv(&header.iv),
            cipher,
        )
        .with_response_header(resp_header);
        let writer = SplitChunkWriter::with_cipher(write_half, header.key, header.iv, cipher);
        return Ok(Box::new(VmessStreamGeneric { reader, writer }));
    }

    let mut stream = stream;
    stream
        .write_all(&envelope)
        .await
        .map_err(OutboundError::Io)?;
    stream.flush().await.map_err(OutboundError::Io)?;
    let (read_half, write_half) = stream.into_split();
    let reader = ChunkReader::with_cipher(
        read_half,
        resp_key(&header.key),
        resp_iv(&header.iv),
        cipher,
    )
    .with_response_header(resp_header);
    let writer = ChunkWriter::with_cipher(write_half, header.key, header.iv, cipher);
    Ok(Box::new(VmessStream::new(reader, writer)))
}

/// Parameters needed to open a fresh VMess UDP chunk stream per destination.
struct VmessUdpParams {
    server: SocksAddr,
    uuid: [u8; 16],
    server_name: Option<String>,
    insecure: bool,
    tls: bool,
    alpn: Vec<String>,
    cipher: VmessCipher,
    dialer: Arc<dyn Dialer>,
    timeout: Duration,
}

/// A VMess UDP session. VMess binds one AEAD chunk stream per destination (the destination is in
/// the handshake header), so this session lazily opens a stream per target. A dedicated reader
/// task per stream pushes decoded datagrams into a shared channel tagged with its target, avoiding
/// cross-stream read races.
type VmessUdpStream = Arc<tokio::sync::Mutex<Box<dyn OutboundStream>>>;
type VmessUdpDatagram = (usize, SocksAddr, Vec<u8>);

struct VmessUdpSession {
    outbound: VmessUdpParams,
    streams: tokio::sync::Mutex<HashMap<SocksAddr, VmessUdpStream>>,
    tx: tokio::sync::mpsc::Sender<VmessUdpDatagram>,
    rx: tokio::sync::Mutex<tokio::sync::mpsc::Receiver<VmessUdpDatagram>>,
}

#[async_trait]
impl OutboundUdp for VmessUdpSession {
    async fn send_to(&self, data: &[u8], target: &SocksAddr) -> Result<(), OutboundError> {
        let (stream, need_reader) = {
            let mut map = self.streams.lock().await;
            if let Some(existing) = map.get(target) {
                (Arc::clone(existing), false)
            } else {
                let p = &self.outbound;
                let dialer: Arc<dyn Dialer> = Arc::clone(&p.dialer);
                let stream = vmess_chunk_stream(
                    &dialer,
                    &p.server,
                    p.uuid,
                    p.server_name.as_deref(),
                    p.insecure,
                    p.tls,
                    &p.alpn,
                    p.cipher,
                    p.timeout,
                    CMD_UDP,
                    target,
                )
                .await?;
                let stream = Arc::new(tokio::sync::Mutex::new(stream));
                map.insert(target.clone(), Arc::clone(&stream));
                (stream, true)
            }
        };
        if need_reader {
            let reader_stream = Arc::clone(&stream);
            let reader_target = target.clone();
            let tx = self.tx.clone();
            tokio::spawn(async move {
                let mut s = reader_stream.lock().await;
                let mut buf = vec![0u8; 64 * 1024];
                loop {
                    match s.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if tx
                                .send((n, reader_target.clone(), buf[..n].to_vec()))
                                .await
                                .is_err()
                            {
                                break;
                            }
                        }
                    }
                }
            });
        }
        let mut s = stream.lock().await;
        s.write_all(data).await.map_err(OutboundError::Io)?;
        s.flush().await.map_err(OutboundError::Io)?;
        Ok(())
    }

    async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, SocksAddr), OutboundError> {
        let (n, target, payload) = self
            .rx
            .lock()
            .await
            .recv()
            .await
            .ok_or_else(|| OutboundError::Invalid("vmess udp channel closed".into()))?;
        let take = buf.len().min(n.min(payload.len()));
        buf[..take].copy_from_slice(&payload[..take]);
        Ok((take, target))
    }
}

fn resp_key(req_key: &[u8; 16]) -> [u8; 16] {
    let mut out = [0u8; 16];
    out.copy_from_slice(&Sha256::digest(req_key)[..16]);
    out
}

fn resp_iv(req_iv: &[u8; 16]) -> [u8; 16] {
    let mut out = [0u8; 16];
    out.copy_from_slice(&Sha256::digest(req_iv)[..16]);
    out
}

/// Generic chunk reader over any split read half (TLS or plain TCP).
pub struct SplitChunkReader<R> {
    inner: R,
    key: [u8; 16],
    iv: [u8; 16],
    cipher: VmessCipher,
    counter: u16,
    plain: Vec<u8>,
    pos: usize,
    eof: bool,
    response_header: Option<ResponseHeaderState>,
    /// See [`ChunkReader::pending_sealed`].
    pending_sealed: Vec<u8>,
    pending_filled: usize,
    /// See [`ChunkReader::pending_len`].
    pending_len: [u8; 2],
    pending_len_filled: usize,
    mask: Option<ShakeSizeParser>,
    padding: bool,
    /// Decoded (total length, padding length) for the current pending length field.
    decoded: Option<(usize, usize)>,
}

impl<R> SplitChunkReader<R> {
    pub fn new(inner: R, key: [u8; 16], iv: [u8; 16]) -> Self {
        Self::with_cipher(inner, key, iv, VmessCipher::Aes128Gcm)
    }

    pub fn with_cipher(inner: R, key: [u8; 16], iv: [u8; 16], cipher: VmessCipher) -> Self {
        Self {
            inner,
            key,
            iv,
            cipher,
            counter: 0,
            plain: Vec::new(),
            pos: 0,
            eof: false,
            response_header: None,
            pending_sealed: Vec::new(),
            pending_filled: 0,
            pending_len: [0u8; 2],
            pending_len_filled: 0,
            mask: None,
            padding: false,
            decoded: None,
        }
    }

    /// Enables Xray-compatible chunk masking (0x04) and global padding (0x08). `seed` is the
    /// request body IV for the request direction / response body IV for the response direction.
    pub fn with_masking(mut self, seed: &[u8; 16], padding: bool) -> Self {
        self.mask = Some(ShakeSizeParser::new(seed));
        self.padding = padding;
        self
    }

    /// Makes this reader consume the VMess response header before the first chunk.
    pub fn with_response_header(mut self, state: ResponseHeaderState) -> Self {
        self.response_header = Some(state);
        self
    }
}

pub struct SplitChunkWriter<W> {
    inner: W,
    key: [u8; 16],
    iv: [u8; 16],
    cipher: VmessCipher,
    counter: u16,
    out: Vec<u8>,
    /// Bytes accepted by a poll_write that returned Pending; the retry only drains them.
    pending: Option<usize>,
    mask: Option<ShakeSizeParser>,
    padding: bool,
}

impl<W> SplitChunkWriter<W> {
    pub fn new(inner: W, key: [u8; 16], iv: [u8; 16]) -> Self {
        Self::with_cipher(inner, key, iv, VmessCipher::Aes128Gcm)
    }

    pub fn with_cipher(inner: W, key: [u8; 16], iv: [u8; 16], cipher: VmessCipher) -> Self {
        Self {
            inner,
            key,
            iv,
            cipher,
            counter: 0,
            out: Vec::new(),
            pending: None,
            mask: None,
            padding: false,
        }
    }

    /// Enables Xray-compatible chunk masking/global padding for this write direction.
    pub fn with_masking(mut self, seed: &[u8; 16], padding: bool) -> Self {
        self.mask = Some(ShakeSizeParser::new(seed));
        self.padding = padding;
        self
    }
}

pub struct VmessStreamGeneric<R, W> {
    reader: SplitChunkReader<R>,
    writer: SplitChunkWriter<W>,
}

impl<R, W> VmessStreamGeneric<R, W> {
    pub fn new(reader: SplitChunkReader<R>, writer: SplitChunkWriter<W>) -> Self {
        Self { reader, writer }
    }
}

impl<R> AsyncRead for SplitChunkReader<R>
where
    R: AsyncRead + Unpin,
{
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        if let Some(mut state) = this.response_header.take() {
            match state.poll_consume(&mut this.inner, cx) {
                Poll::Pending => {
                    this.response_header = Some(state);
                    return Poll::Pending;
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {}
            }
        }
        loop {
            if this.pos < this.plain.len() {
                let take = (this.plain.len() - this.pos).min(buf.remaining());
                buf.put_slice(&this.plain[this.pos..this.pos + take]);
                this.pos += take;
                return Poll::Ready(Ok(()));
            }
            if this.eof {
                return Poll::Ready(Ok(()));
            }
            // The 2-byte length may arrive split across TCP segments, and a `Poll::Pending` return
            // must not discard what was already read — otherwise the stream desynchronises and
            // every later length field decodes as garbage.
            while this.pending_len_filled < 2 {
                let mut rb = ReadBuf::new(&mut this.pending_len[this.pending_len_filled..]);
                match Pin::new(&mut this.inner).poll_read(cx, &mut rb)? {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(()) => {}
                }
                let n = rb.filled().len();
                if n == 0 {
                    if this.pending_len_filled == 0 {
                        this.eof = true;
                        return Poll::Ready(Ok(()));
                    }
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "vmess stream ended mid-length",
                    )));
                }
                this.pending_len_filled += n;
            }
            // NOTE: `pending_len_filled` is reset only after the chunk body is fully consumed.
            // Resetting it here would make a `Poll::Pending` during the body read re-enter this
            // loop and consume the *next* chunk's length, desynchronising the stream.
            // Padding is generated before the size mask (same order as v2ray's readSize).
            let (total, padding) = if let Some(cached) = this.decoded {
                cached
            } else {
                let padding = if this.padding {
                    this.mask
                        .as_mut()
                        .expect("padding requires a size parser")
                        .padding_len()
                } else {
                    0
                };
                let len = match this.mask.as_mut() {
                    Some(mask) => mask.decode(this.pending_len) as usize,
                    None => u16::from_be_bytes(this.pending_len) as usize,
                };
                this.decoded = Some((len, padding));
                (len, padding)
            };
            let tag = this.cipher.tag_len();
            if total == 0 || (this.mask.is_some() && total == tag + padding) {
                this.eof = true;
                return Poll::Ready(Ok(()));
            }
            if padding > total || total < tag + padding {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "vmess chunk shorter than padding/tag",
                )));
            }
            // The length field carries sealed payload + clear-text padding.
            if total > MAX_CHUNK + tag + 64 {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "vmess chunk too large",
                )));
            }
            let cipher_len = total - padding;
            if this.pending_sealed.len() != total {
                this.pending_sealed = vec![0u8; total];
                this.pending_filled = 0;
            }
            while this.pending_filled < total {
                let mut rb = ReadBuf::new(&mut this.pending_sealed[this.pending_filled..]);
                match Pin::new(&mut this.inner).poll_read(cx, &mut rb)? {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(()) => {}
                }
                let n = rb.filled().len();
                if n == 0 {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "vmess stream ended mid-chunk",
                    )));
                }
                this.pending_filled += n;
            }
            let sealed = std::mem::take(&mut this.pending_sealed);
            this.pending_filled = 0;
            this.pending_len_filled = 0;
            this.decoded = None;
            let mut nonce = [0u8; 12];
            nonce[..2].copy_from_slice(&this.counter.to_be_bytes());
            nonce[2..].copy_from_slice(&this.iv[2..12]);
            let plain = open_chunk(this.cipher, &this.key, &nonce, &sealed[..cipher_len])?;
            if let Err(e) = next_chunk_counter(&mut this.counter, "inbound") {
                return Poll::Ready(Err(e));
            }
            this.plain = plain;
            this.pos = 0;
        }
    }
}

impl<W> AsyncWrite for SplitChunkWriter<W>
where
    W: AsyncWrite + Unpin,
{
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
                    if let Some(accepted) = self.pending.take() {
                        return Poll::Ready(Ok(accepted));
                    }
                }
            }
        }
        let take = buf.len().min(MAX_CHUNK_PLAIN);
        let this = self.as_mut().get_mut();
        let mut nonce = [0u8; 12];
        nonce[..2].copy_from_slice(&this.counter.to_be_bytes());
        nonce[2..].copy_from_slice(&this.iv[2..12]);
        let sealed = seal_chunk(this.cipher, &this.key, &nonce, &buf[..take])?;
        if let Err(e) = next_chunk_counter(&mut this.counter, "outbound") {
            return Poll::Ready(Err(e));
        }
        // v2ray's writer draws the padding length first, then masks (sealed + padding).
        let padding_len = if this.padding {
            this.mask
                .as_mut()
                .expect("padding requires a size parser")
                .padding_len()
        } else {
            0
        };
        let total = sealed.len() + padding_len;
        let size_bytes = match this.mask.as_mut() {
            Some(mask) => mask.encode(total as u16),
            None => (total as u16).to_be_bytes(),
        };
        this.out.extend_from_slice(&size_bytes);
        this.out.extend_from_slice(&sealed);
        if padding_len > 0 {
            let mut padding = vec![0u8; padding_len];
            use rand::RngCore;
            rand::thread_rng().fill_bytes(&mut padding);
            this.out.extend_from_slice(&padding);
        }
        this.pending = Some(take);
        match self.as_mut().poll_drain(cx)? {
            Poll::Pending => Poll::Pending,
            Poll::Ready(()) => {
                self.as_mut().get_mut().pending = None;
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
        if !self.out.is_empty() {
            match self.as_mut().poll_drain(cx)? {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(()) => {}
            }
        }
        let this = self.as_mut().get_mut();
        // EOF chunk: size = tag length + padding (no payload); padding is sent in clear.
        let padding_len = if this.padding {
            this.mask
                .as_mut()
                .expect("padding requires a size parser")
                .padding_len()
        } else {
            0
        };
        let eof_size = this.cipher.tag_len() + padding_len;
        let size_bytes = match this.mask.as_mut() {
            Some(mask) => mask.encode(eof_size as u16),
            None => (eof_size as u16).to_be_bytes(),
        };
        this.out.extend_from_slice(&size_bytes);
        if padding_len > 0 {
            let mut padding = vec![0u8; padding_len];
            use rand::RngCore;
            rand::thread_rng().fill_bytes(&mut padding);
            this.out.extend_from_slice(&padding);
        }
        match self.as_mut().poll_drain(cx)? {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(()) => {}
        }
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

impl<W> SplitChunkWriter<W> {
    fn poll_drain(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>>
    where
        W: AsyncWrite + Unpin,
    {
        let this = self.as_mut().get_mut();
        while !this.out.is_empty() {
            match Pin::new(&mut this.inner).poll_write(cx, &this.out) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "vmess socket closed",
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

impl<R, W> AsyncRead for VmessStreamGeneric<R, W>
where
    R: AsyncRead + Unpin,
    W: Unpin,
{
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().reader).poll_read(cx, buf)
    }
}

impl<R, W> AsyncWrite for VmessStreamGeneric<R, W>
where
    R: Unpin,
    W: AsyncWrite + Unpin,
{
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().writer).poll_write(cx, buf)
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().writer).poll_flush(cx)
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().writer).poll_shutdown(cx)
    }
}

/// Server-side split: response direction uses response key/IV.
pub fn server_split(stream: TcpStream, req_key: [u8; 16], req_iv: [u8; 16]) -> VmessStream {
    let key = resp_key(&req_key);
    let iv = resp_iv(&req_iv);
    let (r, w) = split(stream, key, iv);
    VmessStream::new(r, w)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kdf_matches_v2fly_reference_vectors() {
        // Vectors produced by the reference Go `hMacCreator` chain.
        let key = [0x11u8; 16];
        let hex = |b: [u8; 32]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();

        assert_eq!(
            hex(kdf(&key, &[b"AES Auth ID Encryption"])),
            "17006ab48d2107259c44f8ff7eb8348aaa910497084f75620e632f8a20be5ccd"
        );
        assert_eq!(
            hex(kdf(&key, &[b"VMess Header AEAD Key"])),
            "0e0626d8788a9b148461dbf54ca07a88bb4ce6d1e97d3540f62edeab928ff562"
        );
        assert_eq!(
            hex(kdf(
                &key,
                &[
                    b"VMess Header AEAD Key_Length",
                    &[1u8, 2, 3],
                    &[4u8, 5, 6, 7, 8, 9, 10, 11]
                ]
            )),
            "6930f70fc3c6188469935a4076350f08c9494ea07499873153074735b3ac8468"
        );
    }

    #[test]
    fn kdf_and_cmd_key_are_stable() {
        let uuid = [0x11u8; 16];
        let key = cmd_key(&uuid);
        assert_eq!(key.len(), 16);
        let a = kdf(&key, &[b"VMess Header AEAD Key"]);
        let b = kdf(&key, &[b"VMess Header AEAD Key"]);
        assert_eq!(a, b);
        let c = kdf(&key, &[b"VMess Header AEAD Nonce"]);
        assert_ne!(a, c);
    }

    #[test]
    fn request_envelope_round_trips() {
        let uuid = [0x22u8; 16];
        let header = RequestHeader {
            iv: [1u8; 16],
            key: [2u8; 16],
            response_v: 0x5a,
            option: OPT_STANDARD,
            security: SEC_AES128_GCM,
            command: CMD_TCP,
            target: SocksAddr::Domain("example.com".into(), 443),
        };
        let envelope = encode_request(&uuid, &header).unwrap();
        let (parsed, consumed) = parse_request(&envelope, &uuid).unwrap().expect("complete");
        assert_eq!(consumed, envelope.len());
        assert_eq!(parsed.target, header.target);
        assert_eq!(parsed.security, SEC_AES128_GCM);
        assert_eq!(parsed.iv, header.iv);
        assert_eq!(parsed.key, header.key);
        assert_eq!(parsed.response_v, header.response_v);
        assert_eq!(parsed.option, OPT_STANDARD);
        assert_eq!(parsed.command, CMD_TCP);
        // A different UUID must not authenticate.
        assert!(parse_request(&envelope, &[0x33u8; 16]).is_err());
    }

    /// The instruction body must follow the spec byte-for-byte: 1-byte V, a zero reserved byte,
    /// and VMess address types (IPv4=1 / Domain=2 / IPv6=3) rather than SOCKS5 ones.
    #[test]
    fn instruction_layout_matches_spec() {
        let uuid = [0x44u8; 16];
        let header = RequestHeader {
            iv: [1u8; 16],
            key: [2u8; 16],
            response_v: 0x7f,
            option: OPT_STANDARD,
            security: SEC_AES128_GCM,
            command: CMD_TCP,
            target: SocksAddr::Domain("example.com".into(), 443),
        };
        let envelope = encode_request(&uuid, &header).unwrap();
        // Recover the instruction plaintext through the same AEAD path parse_request uses.
        let nonce = &envelope[34..42];
        let (hk, hn) = header_aead_keys(&cmd_key(&uuid), &envelope[..16], nonce);
        let body = open(&hk, &hn, &envelope[42..], &envelope[..16]).unwrap();

        assert_eq!(body[0], VERSION);
        assert_eq!(&body[1..17], &header.iv);
        assert_eq!(&body[17..33], &header.key);
        assert_eq!(body[33], header.response_v, "V must be a single byte");
        assert_eq!(body[34], OPT_STANDARD);
        assert_eq!(body[35] & 0x0f, SEC_AES128_GCM, "security in low nibble");
        assert_eq!(body[36], 0, "reserved byte must be zero");
        assert_eq!(body[37], CMD_TCP);
        assert_eq!(u16::from_be_bytes([body[38], body[39]]), 443);
        assert_eq!(
            body[40], 0x02,
            "domain address type must be 0x02, not SOCKS5 0x03"
        );
        assert_eq!(body[41] as usize, "example.com".len());
    }

    #[test]
    fn vmess_address_types_round_trip() {
        for target in [
            SocksAddr::Ip("1.2.3.4".parse().unwrap(), 80),
            SocksAddr::Ip("2001:db8::1".parse().unwrap(), 80),
            SocksAddr::Domain("a.example".into(), 80),
        ] {
            let mut buf = Vec::new();
            encode_vmess_addr(&target, &mut buf);
            let port = target.port();
            assert_eq!(decode_vmess_addr(&buf, port).unwrap(), target);
        }
        // SOCKS5 codes must be rejected, not silently misparsed as VMess types.
        assert!(decode_vmess_addr(&[0x04, 0, 0, 0, 0], 80).is_err());
    }

    #[tokio::test]
    async fn response_header_round_trip() {
        let req_key = [7u8; 16];
        let req_iv = [9u8; 16];
        let bytes = encode_response_header(0x5a, &req_key, &req_iv);
        let (mut a, mut b) = tokio::io::duplex(128);
        a.write_all(&bytes).await.unwrap();
        read_response_header(&mut b, &req_key, &req_iv, 0x5a)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn response_header_rejects_wrong_v() {
        let req_key = [7u8; 16];
        let req_iv = [9u8; 16];
        let bytes = encode_response_header(0x5a, &req_key, &req_iv);
        let (mut a, mut b) = tokio::io::duplex(128);
        a.write_all(&bytes).await.unwrap();
        assert!(read_response_header(&mut b, &req_key, &req_iv, 0x11)
            .await
            .is_err());
    }

    /// Chunk framing must use the sealed length so a v2ray/sing-vmess peer can decode it.
    #[tokio::test]
    async fn chunk_length_carries_sealed_size() {
        use tokio::io::AsyncReadExt;
        let (a, b) = tokio::io::duplex(1024);
        let (_, write_half) = tokio::io::split(a);
        let mut writer =
            SplitChunkWriter::with_cipher(write_half, [3u8; 16], [4u8; 16], VmessCipher::Aes128Gcm);
        writer.write_all(b"hello").await.unwrap();
        writer.flush().await.unwrap();

        let mut raw = vec![0u8; 2 + 5 + 16];
        let mut reader = b;
        reader.read_exact(&mut raw).await.unwrap();
        let len = u16::from_be_bytes([raw[0], raw[1]]) as usize;
        assert_eq!(
            len,
            5 + 16,
            "length field must include the 16-byte AEAD tag"
        );
        assert_eq!(raw.len() - 2, len);
    }

    #[test]
    fn checksum_and_fnv() {
        assert_eq!(fnv1a(b""), 0x811c9dc5);
        assert_eq!(crc32(b"123456789"), 0xcbf43926);
    }
    #[tokio::test]
    async fn chunk_masking_matches_reference_vector() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (client, mut server) = tokio::io::duplex(4096);
        let (read_half, write_half) = tokio::io::split(client);
        drop(read_half);
        let mut writer =
            SplitChunkWriter::with_cipher(write_half, [0u8; 16], [0u8; 16], VmessCipher::None)
                .with_masking(&[0u8; 16], false);
        let task = tokio::spawn(async move {
            writer.write_all(b"abc").await.unwrap();
            writer.shutdown().await.unwrap();
        });
        let mut wire = Vec::new();
        server.read_to_end(&mut wire).await.unwrap();
        task.await.unwrap();
        // SHAKE128(16 zero bytes) stream: 8f8e 4f61; sizes are XOR-masked.
        assert_eq!(
            wire,
            hex_bytes("8f8d6162634f61"),
            "masked chunk framing must match the v2ray wire layout"
        );
    }

    #[tokio::test]
    async fn masked_padding_roundtrip() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (client, server) = tokio::io::duplex(8192);
        let (cr, cw) = tokio::io::split(client);
        let (sr, sw) = tokio::io::split(server);
        drop((cr, sw));
        let mut writer = SplitChunkWriter::with_cipher(cw, [7u8; 16], [9u8; 16], VmessCipher::None)
            .with_masking(&[3u8; 16], true);
        let mut reader = SplitChunkReader::with_cipher(sr, [7u8; 16], [9u8; 16], VmessCipher::None)
            .with_masking(&[3u8; 16], true);
        let payload: Vec<u8> = (0..200).map(|i| i as u8).collect();
        let expected = payload.clone();
        let task = tokio::spawn(async move {
            writer.write_all(&payload).await.unwrap();
            writer.shutdown().await.unwrap();
        });
        let mut got = Vec::new();
        reader.read_to_end(&mut got).await.unwrap();
        task.await.unwrap();
        assert_eq!(got, expected);
    }

    fn hex_bytes(text: &str) -> Vec<u8> {
        text.as_bytes()
            .chunks(2)
            .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
            .collect()
    }
}
