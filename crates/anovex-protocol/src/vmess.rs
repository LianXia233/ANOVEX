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
use hmac::{Hmac, Mac};
use md5::Md5;
use sha2::{Digest, Sha256};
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

    fn tag_len(self) -> usize {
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
const MAX_CHUNK: usize = 16 * 1024;

type HmacSha256 = Hmac<Sha256>;

/// V2Fly KDF: chain HMAC-SHA256 over `paths`, then absorb the master key.
pub fn kdf(key: &[u8], paths: &[&[u8]]) -> [u8; 32] {
    let mut creator: Vec<u8> = {
        let mut mac = <HmacSha256 as Mac>::new_from_slice(b"VMess AEAD KDF").expect("hmac key");
        mac.update(&[]);
        mac.finalize().into_bytes().to_vec()
    };
    for path in paths {
        let mut mac = <HmacSha256 as Mac>::new_from_slice(&creator).expect("hmac key");
        mac.update(path);
        creator = mac.finalize().into_bytes().to_vec();
    }
    let mut mac = <HmacSha256 as Mac>::new_from_slice(&creator).expect("hmac key");
    mac.update(key);
    let out = mac.finalize().into_bytes();
    let mut result = [0u8; 32];
    result.copy_from_slice(&out);
    result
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
    pub response_v: [u8; 16],
    pub option: u8,
    pub security: u8,
    pub command: u8,
    pub target: SocksAddr,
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

    // Instruction plaintext.
    let mut body = Vec::with_capacity(64);
    body.push(VERSION);
    body.extend_from_slice(&header.iv);
    body.extend_from_slice(&header.key);
    body.extend_from_slice(&header.response_v);
    body.push(header.option);
    body.push(header.security);
    body.push(header.command);
    body.extend_from_slice(&header.target.port().to_be_bytes());
    let addr = crate::shadow::encode_target(&header.target);
    body.extend_from_slice(&addr[..addr.len() - 2]);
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
    if body.len() < 1 + 16 + 16 + 16 + 3 + 2 + 1 + 4 {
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
    let mut response_v = [0u8; 16];
    response_v.copy_from_slice(&body[33..49]);
    let option = body[49];
    let security = body[50];
    let command = body[51];
    let port = u16::from_be_bytes([body[52], body[53]]);
    let mut addr = body[54..body.len() - 4].to_vec();
    addr.extend_from_slice(&port.to_be_bytes());
    let target = crate::shadow::decode_target(&addr)?;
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

pub fn encode_response_header(response_v: &[u8; 16], req_key: &[u8], req_iv: &[u8]) -> Vec<u8> {
    let mut resp_key = [0u8; 16];
    let mut resp_iv = [0u8; 16];
    resp_key.copy_from_slice(&Sha256::digest(req_key)[..16]);
    resp_iv.copy_from_slice(&Sha256::digest(req_iv)[..16]);
    let (lk, ln) = resp_len_keys(&resp_key, &resp_iv);
    let (hk, hn) = resp_header_keys(&resp_key, &resp_iv);

    // Content: responseV | opt | cmd | length(=0)
    let content = [response_v[0], 0u8, 0u8, 0u8];
    let sealed_len = seal(&lk, &ln, &(content.len() as u16).to_be_bytes(), &[]).expect("seal");
    let sealed_body = seal(&hk, &hn, &content, &[]).expect("seal");
    let mut out = Vec::with_capacity(sealed_len.len() + sealed_body.len());
    out.extend_from_slice(&sealed_len);
    out.extend_from_slice(&sealed_body);
    out
}

pub async fn read_response_header<S>(
    stream: &mut S,
    req_key: &[u8],
    req_iv: &[u8],
) -> io::Result<()>
where
    S: AsyncRead + Unpin,
{
    let mut resp_key = [0u8; 16];
    let mut resp_iv = [0u8; 16];
    resp_key.copy_from_slice(&Sha256::digest(req_key)[..16]);
    resp_iv.copy_from_slice(&Sha256::digest(req_iv)[..16]);
    let (lk, ln) = resp_len_keys(&resp_key, &resp_iv);
    let (hk, hn) = resp_header_keys(&resp_key, &resp_iv);

    let mut sealed_len = [0u8; 18];
    stream.read_exact(&mut sealed_len).await?;
    let len_plain = open(&lk, &ln, &sealed_len, &[])?;
    if len_plain.len() != 2 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "vmess response length",
        ));
    }
    let m = u16::from_be_bytes([len_plain[0], len_plain[1]]) as usize;
    let mut sealed_body = vec![0u8; m + 16];
    stream.read_exact(&mut sealed_body).await?;
    let _ = open(&hk, &hn, &sealed_body, &[])?;
    Ok(())
}

/// Chunk writer: 2-byte plaintext length, then AES-128-GCM(plaintext) with a counter nonce.
pub struct ChunkWriter {
    inner: OwnedWriteHalf,
    key: [u8; 16],
    iv: [u8; 16],
    cipher: VmessCipher,
    counter: u16,
    out: Vec<u8>,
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
        self.out
            .extend_from_slice(&(data.len() as u16).to_be_bytes());
        self.out.extend_from_slice(&sealed);
        self.counter = self.counter.wrapping_add(1);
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
                Poll::Ready(()) => {}
            }
        }
        let take = buf.len().min(MAX_CHUNK);
        self.encode(&buf[..take])?;
        match self.as_mut().poll_drain(cx)? {
            Poll::Pending => Poll::Pending,
            Poll::Ready(()) => Poll::Ready(Ok(take)),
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
pub struct ChunkReader {
    inner: OwnedReadHalf,
    key: [u8; 16],
    iv: [u8; 16],
    cipher: VmessCipher,
    counter: u16,
    plain: Vec<u8>,
    pos: usize,
    eof: bool,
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
        }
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
            let mut len_buf = [0u8; 2];
            let mut rb = ReadBuf::new(&mut len_buf);
            match Pin::new(&mut self.inner).poll_read(cx, &mut rb)? {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(()) => {}
            }
            if rb.filled().len() < 2 {
                self.eof = true;
                return Poll::Ready(Ok(()));
            }
            let len = u16::from_be_bytes(len_buf) as usize;
            if len == 0 {
                self.eof = true;
                return Poll::Ready(Ok(()));
            }
            if len > MAX_CHUNK {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "vmess chunk too large",
                )));
            }
            let total = len + self.cipher.tag_len();
            let mut sealed = vec![0u8; total];
            let mut rb = ReadBuf::new(&mut sealed);
            while rb.filled().len() < total {
                match Pin::new(&mut self.inner).poll_read(cx, &mut rb)? {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(()) => {}
                }
                if rb.filled().is_empty() {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "vmess stream ended mid-chunk",
                    )));
                }
            }
            let nonce = self.nonce();
            let plain = open_chunk(self.cipher, &self.key, &nonce, &sealed)?;
            self.counter = self.counter.wrapping_add(1);
            self.plain = plain;
            self.pos = 0;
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
        if let Some(resolver) = resolver {
            self.dialer = DirectDialer::new_with_resolver("vmess-out", self.timeout, resolver);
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
        read_response_header(&mut tls_stream, &header.key, &header.iv)
            .await
            .map_err(OutboundError::Io)?;
        let (read_half, write_half) = tokio::io::split(tls_stream);
        let reader = SplitChunkReader::with_cipher(
            read_half,
            resp_key(&header.key),
            resp_iv(&header.iv),
            cipher,
        );
        let writer = SplitChunkWriter::with_cipher(write_half, header.key, header.iv, cipher);
        return Ok(Box::new(VmessStreamGeneric { reader, writer }));
    }

    let mut stream = stream;
    stream
        .write_all(&envelope)
        .await
        .map_err(OutboundError::Io)?;
    stream.flush().await.map_err(OutboundError::Io)?;
    read_response_header(&mut stream, &header.key, &header.iv)
        .await
        .map_err(OutboundError::Io)?;
    let (read_half, write_half) = stream.into_split();
    let reader = ChunkReader::with_cipher(
        read_half,
        resp_key(&header.key),
        resp_iv(&header.iv),
        cipher,
    );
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
        }
    }
}

pub struct SplitChunkWriter<W> {
    inner: W,
    key: [u8; 16],
    iv: [u8; 16],
    cipher: VmessCipher,
    counter: u16,
    out: Vec<u8>,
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
        }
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
            let mut len_buf = [0u8; 2];
            let mut rb = ReadBuf::new(&mut len_buf);
            match Pin::new(&mut self.inner).poll_read(cx, &mut rb)? {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(()) => {}
            }
            if rb.filled().len() < 2 {
                self.eof = true;
                return Poll::Ready(Ok(()));
            }
            let len = u16::from_be_bytes(len_buf) as usize;
            if len == 0 {
                self.eof = true;
                return Poll::Ready(Ok(()));
            }
            let total = len + self.cipher.tag_len();
            let mut sealed = vec![0u8; total];
            let mut rb = ReadBuf::new(&mut sealed);
            while rb.filled().len() < total {
                match Pin::new(&mut self.inner).poll_read(cx, &mut rb)? {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(()) => {}
                }
                if rb.filled().is_empty() {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "vmess stream ended mid-chunk",
                    )));
                }
            }
            let mut nonce = [0u8; 12];
            nonce[..2].copy_from_slice(&self.counter.to_be_bytes());
            nonce[2..].copy_from_slice(&self.iv[2..12]);
            let plain = open_chunk(self.cipher, &self.key, &nonce, &sealed)?;
            self.counter = self.counter.wrapping_add(1);
            self.plain = plain;
            self.pos = 0;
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
                Poll::Ready(()) => {}
            }
        }
        let take = buf.len().min(MAX_CHUNK);
        let this = self.as_mut().get_mut();
        let mut nonce = [0u8; 12];
        nonce[..2].copy_from_slice(&this.counter.to_be_bytes());
        nonce[2..].copy_from_slice(&this.iv[2..12]);
        let sealed = seal_chunk(this.cipher, &this.key, &nonce, &buf[..take])?;
        this.counter = this.counter.wrapping_add(1);
        this.out.extend_from_slice(&(take as u16).to_be_bytes());
        this.out.extend_from_slice(&sealed);
        match self.as_mut().poll_drain(cx)? {
            Poll::Pending => Poll::Pending,
            Poll::Ready(()) => Poll::Ready(Ok(take)),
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
        match Pin::new(&mut this.inner).poll_write(cx, &[0u8, 0u8]) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(_)) => {}
        }
        Pin::new(&mut this.inner).poll_shutdown(cx)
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
            response_v: [3u8; 16],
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
        // A different UUID must not authenticate.
        assert!(parse_request(&envelope, &[0x33u8; 16]).is_err());
    }

    #[tokio::test]
    async fn response_header_round_trip() {
        let req_key = [7u8; 16];
        let req_iv = [9u8; 16];
        let bytes = encode_response_header(&[3u8; 16], &req_key, &req_iv);
        let (mut a, mut b) = tokio::io::duplex(128);
        a.write_all(&bytes).await.unwrap();
        read_response_header(&mut b, &req_key, &req_iv)
            .await
            .unwrap();
    }

    #[test]
    fn checksum_and_fnv() {
        assert_eq!(fnv1a(b""), 0x811c9dc5);
        assert_eq!(crc32(b"123456789"), 0xcbf43926);
    }
}
