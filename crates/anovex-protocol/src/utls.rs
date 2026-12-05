//! uTLS-style TLS 1.3 ClientHello fingerprint builder.
//!
//! This module constructs the ClientHello bytes directly instead of delegating to rustls, so the
//! caller controls the exact ordering of cipher suites and extensions. Three browser profiles
//! (Chrome / Firefox / Safari) are provided with visibly different wire layouts. The builder also
//! performs a real X25519 key exchange for the `key_share` extension and returns the ephemeral
//! private key alongside the handshake so callers (REALITY) can derive a shared secret from the
//! same key share they advertised.

use rand::RngCore;
use x25519_dalek::PublicKey;

const RECORD_HANDSHAKE: u8 = 22;
const HANDSHAKE_CLIENT_HELLO: u8 = 1;
const TLS_RECORD_VERSION: [u8; 2] = [0x03, 0x01];
const TLS_LEGACY_VERSION: [u8; 2] = [0x03, 0x03];

const EXT_SERVER_NAME: u16 = 0x0000;
const EXT_STATUS_REQUEST: u16 = 0x0005;
const EXT_SUPPORTED_GROUPS: u16 = 0x000a;
const EXT_EC_POINT_FORMATS: u16 = 0x000b;
const EXT_SIGNATURE_ALGORITHMS: u16 = 0x000d;
const EXT_ALPN: u16 = 0x0010;
const EXT_PADDING: u16 = 0x0015;
const EXT_EXTENDED_MASTER_SECRET: u16 = 0x0017;
const EXT_COMPRESS_CERTIFICATE: u16 = 0x001b;
const EXT_RECORD_SIZE_LIMIT: u16 = 0x001c;
const EXT_SESSION_TICKET: u16 = 0x0029;
const EXT_SUPPORTED_VERSIONS: u16 = 0x002b;
const EXT_PSK_KEY_EXCHANGE_MODES: u16 = 0x002d;
const EXT_KEY_SHARE: u16 = 0x0033;
const EXT_RENEGOTIATION_INFO: u16 = 0xff01;

const GROUP_X25519: u16 = 0x001d;
const CIPHER_AES_128_GCM_SHA256: u16 = 0x1301;
const CIPHER_CHACHA20_POLY1305_SHA256: u16 = 0x1302;
const CIPHER_AES_256_GCM_SHA384: u16 = 0x1303;

/// Browser fingerprint profile. Each profile has its own cipher-suite list and extension order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fingerprint {
    Chrome,
    Firefox,
    Safari,
}

impl Fingerprint {
    pub fn as_str(self) -> &'static str {
        match self {
            Fingerprint::Chrome => "chrome",
            Fingerprint::Firefox => "firefox",
            Fingerprint::Safari => "safari",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "chrome" | "chromium" => Some(Fingerprint::Chrome),
            "firefox" => Some(Fingerprint::Firefox),
            "safari" => Some(Fingerprint::Safari),
            _ => None,
        }
    }
}

/// A generated ClientHello together with the key material used by its `key_share` extension.
pub struct ClientHello {
    /// Complete TLS record ready to be written to the wire.
    pub raw: Vec<u8>,
    /// The 32-byte client random from the handshake body.
    pub random: [u8; 32],
    /// The 32-byte X25519 ephemeral private key matching the advertised public key.
    pub ephemeral_private: [u8; 32],
}

#[derive(Debug, Clone, Copy)]
enum ExtKind {
    ServerName,
    Grease,
    SupportedGroups,
    EcPointFormats,
    SessionTicket,
    Alpn,
    StatusRequest,
    SignatureAlgorithms,
    PskModes,
    SupportedVersions,
    CompressCertificate,
    RecordSizeLimit,
    KeyShare,
    Padding,
    ExtendedMasterSecret,
    RenegotiationInfo,
}

/// Configurable TLS 1.3 ClientHello builder.
#[derive(Clone)]
pub struct ClientHelloBuilder {
    fingerprint: Fingerprint,
    server_name: Option<String>,
    alpn: Vec<String>,
    session_id: Vec<u8>,
    cipher_suites: Option<Vec<u16>>,
    grease: u16,
}

impl ClientHelloBuilder {
    pub fn new(fingerprint: Fingerprint) -> Self {
        Self {
            fingerprint,
            server_name: None,
            alpn: vec!["h2".to_string(), "http/1.1".to_string()],
            session_id: Vec::new(),
            cipher_suites: None,
            grease: 0x0a0a,
        }
    }

    pub fn server_name(mut self, name: impl Into<String>) -> Self {
        self.server_name = Some(name.into());
        self
    }

    pub fn alpn(mut self, alpn: Vec<String>) -> Self {
        self.alpn = alpn;
        self
    }

    pub fn session_id(mut self, session_id: Vec<u8>) -> Self {
        self.session_id = session_id.into_iter().take(32).collect();
        self
    }

    pub fn cipher_suites(mut self, suites: Vec<u16>) -> Self {
        self.cipher_suites = Some(suites);
        self
    }

    pub fn grease(mut self, grease: u16) -> Self {
        self.grease = grease;
        self
    }

    /// Builds the ClientHello with fresh randomness and a fresh X25519 ephemeral key.
    pub fn build(&self) -> Vec<u8> {
        let mut rng = rand::rngs::OsRng;
        let mut random = [0u8; 32];
        rng.fill_bytes(&mut random);
        let mut private = [0u8; 32];
        rng.fill_bytes(&mut private);
        self.build_deterministic(random, private).raw
    }

    /// Builds the ClientHello with caller supplied randomness. Used by REALITY (which needs the
    /// random as HKDF salt) and by tests that compare profiles byte-for-byte.
    pub fn build_with_secrets(&self) -> ClientHello {
        let mut rng = rand::rngs::OsRng;
        let mut random = [0u8; 32];
        rng.fill_bytes(&mut random);
        let mut private = [0u8; 32];
        rng.fill_bytes(&mut private);
        self.build_deterministic(random, private)
    }

    pub fn build_deterministic(&self, random: [u8; 32], private: [u8; 32]) -> ClientHello {
        let public = PublicKey::from(private);

        let suites = self
            .cipher_suites
            .clone()
            .unwrap_or_else(|| profile_cipher_suites(self.fingerprint, self.grease));

        let mut extensions = Vec::new();
        for kind in profile_extension_order(self.fingerprint) {
            let data = match kind {
                ExtKind::ServerName => match self.server_name.as_deref() {
                    Some(name) if !name.is_empty() => ext_server_name(name),
                    _ => continue,
                },
                ExtKind::Grease => ext_grease(self.fingerprint, self.grease),
                ExtKind::SupportedGroups => ext_supported_groups(self.fingerprint, self.grease),
                ExtKind::EcPointFormats => vec![1, 0],
                ExtKind::SessionTicket => Vec::new(),
                ExtKind::Alpn => {
                    if self.alpn.is_empty() {
                        continue;
                    }
                    ext_alpn(&self.alpn)
                }
                ExtKind::StatusRequest => vec![0x01, 0x00, 0x00, 0x00, 0x00],
                ExtKind::SignatureAlgorithms => {
                    ext_signature_algorithms(self.fingerprint, self.grease)
                }
                ExtKind::PskModes => vec![0x01, 0x01],
                ExtKind::SupportedVersions => ext_supported_versions(self.fingerprint, self.grease),
                // RFC 8879: u16 algorithms length followed by u16 algorithm ids (brotli, zlib).
                ExtKind::CompressCertificate => vec![0x00, 0x04, 0x00, 0x01, 0x00, 0x02],
                ExtKind::RecordSizeLimit => vec![0x40, 0x00],
                ExtKind::KeyShare => {
                    ext_key_share(self.fingerprint, self.grease, public.as_bytes())
                }
                ExtKind::Padding => ext_padding(self.fingerprint),
                ExtKind::ExtendedMasterSecret => Vec::new(),
                ExtKind::RenegotiationInfo => vec![0x00],
            };
            let ext_type = match kind {
                ExtKind::ServerName => EXT_SERVER_NAME,
                ExtKind::Grease => self.grease,
                ExtKind::SupportedGroups => EXT_SUPPORTED_GROUPS,
                ExtKind::EcPointFormats => EXT_EC_POINT_FORMATS,
                ExtKind::SessionTicket => EXT_SESSION_TICKET,
                ExtKind::Alpn => EXT_ALPN,
                ExtKind::StatusRequest => EXT_STATUS_REQUEST,
                ExtKind::SignatureAlgorithms => EXT_SIGNATURE_ALGORITHMS,
                ExtKind::PskModes => EXT_PSK_KEY_EXCHANGE_MODES,
                ExtKind::SupportedVersions => EXT_SUPPORTED_VERSIONS,
                ExtKind::CompressCertificate => EXT_COMPRESS_CERTIFICATE,
                ExtKind::RecordSizeLimit => EXT_RECORD_SIZE_LIMIT,
                ExtKind::KeyShare => EXT_KEY_SHARE,
                ExtKind::Padding => EXT_PADDING,
                ExtKind::ExtendedMasterSecret => EXT_EXTENDED_MASTER_SECRET,
                ExtKind::RenegotiationInfo => EXT_RENEGOTIATION_INFO,
            };
            push_extension(&mut extensions, ext_type, &data);
        }

        let mut body = Vec::new();
        body.extend_from_slice(&TLS_LEGACY_VERSION);
        body.extend_from_slice(&random);
        body.push(self.session_id.len() as u8);
        body.extend_from_slice(&self.session_id);
        body.extend_from_slice(&((suites.len() * 2) as u16).to_be_bytes());
        for suite in suites {
            body.extend_from_slice(&suite.to_be_bytes());
        }
        body.push(1); // compression_methods length
        body.push(0); // null compression
        body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
        body.extend_from_slice(&extensions);

        let handshake_len = body.len() as u32;
        let mut raw = Vec::with_capacity(5 + 4 + body.len());
        raw.push(RECORD_HANDSHAKE);
        raw.extend_from_slice(&TLS_RECORD_VERSION);
        raw.extend_from_slice(&(((4 + body.len()) as u16).to_be_bytes()));
        raw.push(HANDSHAKE_CLIENT_HELLO);
        raw.extend_from_slice(&[
            (handshake_len >> 16) as u8,
            (handshake_len >> 8) as u8,
            handshake_len as u8,
        ]);
        raw.extend_from_slice(&body);

        ClientHello {
            raw,
            random,
            ephemeral_private: private,
        }
    }
}

fn push_extension(out: &mut Vec<u8>, ext_type: u16, data: &[u8]) {
    out.extend_from_slice(&ext_type.to_be_bytes());
    out.extend_from_slice(&(data.len() as u16).to_be_bytes());
    out.extend_from_slice(data);
}

fn push_u16_list(out: &mut Vec<u8>, values: &[u16]) {
    out.extend_from_slice(&((values.len() * 2) as u16).to_be_bytes());
    for value in values {
        out.extend_from_slice(&value.to_be_bytes());
    }
}

fn profile_cipher_suites(fingerprint: Fingerprint, grease: u16) -> Vec<u16> {
    match fingerprint {
        Fingerprint::Chrome => vec![
            grease,
            CIPHER_AES_128_GCM_SHA256,
            CIPHER_CHACHA20_POLY1305_SHA256,
            CIPHER_AES_256_GCM_SHA384,
            0xc02b,
            0xc02f,
            0xc02c,
            0xc030,
            0xcca8,
            0xcca9,
            0xc00a,
            0xc009,
            0xc013,
            0xc014,
            0x009c,
            0x009d,
            0x002f,
            0x0035,
        ],
        Fingerprint::Firefox => vec![
            CIPHER_AES_128_GCM_SHA256,
            CIPHER_CHACHA20_POLY1305_SHA256,
            CIPHER_AES_256_GCM_SHA384,
            0xc02b,
            0xc02f,
            0xc02c,
            0xc030,
            0xcca8,
            0xcca9,
            0xc013,
            0xc014,
            0x009c,
            0x009d,
            0x002f,
            0x0035,
            grease,
        ],
        Fingerprint::Safari => vec![
            CIPHER_AES_128_GCM_SHA256,
            CIPHER_CHACHA20_POLY1305_SHA256,
            CIPHER_AES_256_GCM_SHA384,
            0xc02b,
            0xc02f,
            0xc02c,
            0xc030,
            0xc013,
            0xc014,
            0x009c,
            0x009d,
            0x002f,
            0x0035,
            grease,
        ],
    }
}

/// Extension order is the most stable part of a browser's TLS fingerprint.
fn profile_extension_order(fingerprint: Fingerprint) -> Vec<ExtKind> {
    use ExtKind::*;
    match fingerprint {
        Fingerprint::Chrome => vec![
            Grease,
            ServerName,
            ExtendedMasterSecret,
            RenegotiationInfo,
            SupportedGroups,
            EcPointFormats,
            SessionTicket,
            Alpn,
            StatusRequest,
            SignatureAlgorithms,
            PskModes,
            SupportedVersions,
            CompressCertificate,
            RecordSizeLimit,
            KeyShare,
            Padding,
        ],
        Fingerprint::Firefox => vec![
            ServerName,
            ExtendedMasterSecret,
            RenegotiationInfo,
            SupportedGroups,
            SignatureAlgorithms,
            Alpn,
            StatusRequest,
            EcPointFormats,
            SessionTicket,
            PskModes,
            SupportedVersions,
            KeyShare,
            Grease,
            Padding,
        ],
        Fingerprint::Safari => vec![
            ServerName,
            SupportedGroups,
            EcPointFormats,
            SignatureAlgorithms,
            Alpn,
            StatusRequest,
            SessionTicket,
            SupportedVersions,
            PskModes,
            KeyShare,
            Grease,
            Padding,
        ],
    }
}

fn ext_server_name(name: &str) -> Vec<u8> {
    let name_bytes = name.as_bytes();
    let mut entry = Vec::with_capacity(3 + name_bytes.len());
    entry.push(0); // host_name
    entry.extend_from_slice(&(name_bytes.len() as u16).to_be_bytes());
    entry.extend_from_slice(name_bytes);
    let mut out = Vec::with_capacity(entry.len() + 3);
    out.extend_from_slice(&((entry.len() + 2) as u16).to_be_bytes());
    out.push(entry.len() as u8);
    out.extend_from_slice(&entry);
    out
}

fn ext_supported_versions(fingerprint: Fingerprint, grease: u16) -> Vec<u8> {
    let mut out = Vec::new();
    match fingerprint {
        Fingerprint::Chrome => {
            push_u16_list(&mut out, &[grease, 0x0304, 0x0303]);
        }
        Fingerprint::Firefox => {
            push_u16_list(&mut out, &[0x0304, 0x0303, grease]);
        }
        Fingerprint::Safari => {
            push_u16_list(&mut out, &[0x0304, 0x0303]);
        }
    }
    out
}

fn ext_supported_groups(fingerprint: Fingerprint, grease: u16) -> Vec<u8> {
    let mut out = Vec::new();
    match fingerprint {
        Fingerprint::Chrome => {
            push_u16_list(&mut out, &[grease, GROUP_X25519, 0x0017, 0x0018]);
        }
        Fingerprint::Firefox => {
            push_u16_list(&mut out, &[GROUP_X25519, 0x0017, 0x0018, grease]);
        }
        Fingerprint::Safari => {
            push_u16_list(&mut out, &[GROUP_X25519, 0x0017, 0x0018]);
        }
    }
    out
}

fn ext_signature_algorithms(fingerprint: Fingerprint, grease: u16) -> Vec<u8> {
    let mut out = Vec::new();
    let values: Vec<u16> = match fingerprint {
        Fingerprint::Chrome => vec![
            grease, 0x0403, 0x0804, 0x0201, 0x0503, 0x0805, 0x0202, 0x0806, 0x0203,
        ],
        Fingerprint::Firefox => vec![
            0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806, 0x0201, 0x0202, 0x0203, grease,
        ],
        Fingerprint::Safari => vec![
            0x0403, 0x0804, 0x0201, 0x0503, 0x0805, 0x0202, 0x0806, 0x0203,
        ],
    };
    push_u16_list(&mut out, &values);
    out
}

fn ext_alpn(protocols: &[String]) -> Vec<u8> {
    let mut names = Vec::new();
    for protocol in protocols {
        let bytes = protocol.as_bytes();
        names.push(bytes.len() as u8);
        names.extend_from_slice(bytes);
    }
    let mut out = Vec::with_capacity(names.len() + 2);
    out.extend_from_slice(&(names.len() as u16).to_be_bytes());
    out.extend_from_slice(&names);
    out
}

fn ext_key_share(fingerprint: Fingerprint, grease: u16, public: &[u8; 32]) -> Vec<u8> {
    let mut shares = Vec::new();
    match fingerprint {
        Fingerprint::Chrome => {
            shares.extend_from_slice(&grease.to_be_bytes());
            shares.extend_from_slice(&[0x00, 0x01]);
            shares.push(0x00);
            shares.extend_from_slice(&GROUP_X25519.to_be_bytes());
            shares.extend_from_slice(&[0x00, 0x20]);
            shares.extend_from_slice(public);
        }
        Fingerprint::Firefox => {
            shares.extend_from_slice(&GROUP_X25519.to_be_bytes());
            shares.extend_from_slice(&[0x00, 0x20]);
            shares.extend_from_slice(public);
            shares.extend_from_slice(&grease.to_be_bytes());
            shares.extend_from_slice(&[0x00, 0x01]);
            shares.push(0x00);
        }
        Fingerprint::Safari => {
            shares.extend_from_slice(&GROUP_X25519.to_be_bytes());
            shares.extend_from_slice(&[0x00, 0x20]);
            shares.extend_from_slice(public);
        }
    }
    let mut out = Vec::with_capacity(shares.len() + 2);
    out.extend_from_slice(&(shares.len() as u16).to_be_bytes());
    out.extend_from_slice(&shares);
    out
}

fn ext_grease(fingerprint: Fingerprint, grease: u16) -> Vec<u8> {
    match fingerprint {
        Fingerprint::Chrome => vec![0x00],
        Fingerprint::Firefox => vec![0x00, 0x00],
        Fingerprint::Safari => Vec::new(),
    }
    .into_iter()
    .chain(grease.to_be_bytes())
    .collect()
}

fn ext_padding(fingerprint: Fingerprint) -> Vec<u8> {
    let len = match fingerprint {
        Fingerprint::Chrome => 64,
        Fingerprint::Firefox => 32,
        Fingerprint::Safari => 16,
    };
    vec![0u8; len]
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Collects (type, data) pairs of the ClientHello extensions.
    fn extensions(hello: &[u8]) -> Vec<(u16, Vec<u8>)> {
        assert_eq!(hello[0], RECORD_HANDSHAKE);
        assert_eq!(&hello[1..3], &TLS_RECORD_VERSION);
        let record_len = u16::from_be_bytes([hello[3], hello[4]]) as usize;
        assert_eq!(hello.len(), 5 + record_len);
        assert_eq!(hello[5], HANDSHAKE_CLIENT_HELLO);
        let hs_len = ((hello[6] as usize) << 16) | ((hello[7] as usize) << 8) | hello[8] as usize;
        assert_eq!(hs_len, record_len - 4);

        let mut cursor = 9 + 2 + 32; // handshake header + legacy_version + random
        let sid_len = hello[cursor] as usize;
        cursor += 1 + sid_len;
        let suites_len = u16::from_be_bytes([hello[cursor], hello[cursor + 1]]) as usize;
        cursor += 2 + suites_len;
        cursor += 1 + hello[cursor] as usize; // compression
        let ext_total = u16::from_be_bytes([hello[cursor], hello[cursor + 1]]) as usize;
        cursor += 2;
        let end = cursor + ext_total;
        assert_eq!(end, hello.len());
        let mut out = Vec::new();
        while cursor + 4 <= end {
            let ext_type = u16::from_be_bytes([hello[cursor], hello[cursor + 1]]);
            let ext_len = u16::from_be_bytes([hello[cursor + 2], hello[cursor + 3]]) as usize;
            cursor += 4;
            assert!(cursor + ext_len <= end);
            out.push((ext_type, hello[cursor..cursor + ext_len].to_vec()));
            cursor += ext_len;
        }
        out
    }

    #[test]
    fn record_header_type_and_length_are_consistent() {
        for fp in [
            Fingerprint::Chrome,
            Fingerprint::Firefox,
            Fingerprint::Safari,
        ] {
            let hello = ClientHelloBuilder::new(fp).build();
            assert_eq!(hello[0], 0x16, "TLS handshake record type");
            assert_eq!(&hello[1..3], &[0x03, 0x01], "TLS record version");
            let record_len = u16::from_be_bytes([hello[3], hello[4]]) as usize;
            assert_eq!(hello.len(), 5 + record_len, "record length must match body");
            assert_eq!(hello[5], 0x01, "ClientHello handshake type");
            let hs_len =
                ((hello[6] as usize) << 16) | ((hello[7] as usize) << 8) | hello[8] as usize;
            assert_eq!(hs_len, record_len - 4, "handshake length must match body");
        }
    }

    #[test]
    fn sni_extension_contains_hostname() {
        let hello = ClientHelloBuilder::new(Fingerprint::Chrome)
            .server_name("cloudflare.com")
            .build();
        let ext = extensions(&hello)
            .into_iter()
            .find(|(t, _)| *t == EXT_SERVER_NAME)
            .expect("SNI extension present");
        assert!(ext
            .1
            .windows("cloudflare.com".len())
            .any(|w| w == b"cloudflare.com"));
        assert_eq!(ext.1[0..2], [0x00, 0x13]);
    }

    #[test]
    fn three_profiles_produce_distinct_bytes() {
        let random = [0x11u8; 32];
        let private = [0x22u8; 32];
        let build = |fp| {
            ClientHelloBuilder::new(fp)
                .server_name("example.com")
                .build_deterministic(random, private)
                .raw
        };
        let chrome = build(Fingerprint::Chrome);
        let firefox = build(Fingerprint::Firefox);
        let safari = build(Fingerprint::Safari);
        assert_ne!(chrome, firefox);
        assert_ne!(chrome, safari);
        assert_ne!(firefox, safari);
    }

    #[test]
    fn key_share_x25519_entry_has_32_byte_key() {
        for fp in [
            Fingerprint::Chrome,
            Fingerprint::Firefox,
            Fingerprint::Safari,
        ] {
            let hello = ClientHelloBuilder::new(fp).build();
            let ext = extensions(&hello)
                .into_iter()
                .find(|(t, _)| *t == EXT_KEY_SHARE)
                .expect("key_share extension present");
            let data = &ext.1;
            let total = u16::from_be_bytes([data[0], data[1]]) as usize;
            assert_eq!(total, data.len() - 2);
            let mut cursor = 2;
            let mut found = false;
            while cursor + 4 <= data.len() {
                let group = u16::from_be_bytes([data[cursor], data[cursor + 1]]);
                let key_len = u16::from_be_bytes([data[cursor + 2], data[cursor + 3]]) as usize;
                let entry_len = 4 + key_len;
                if group == GROUP_X25519 {
                    assert_eq!(key_len, 32, "x25519 public key is 32 bytes");
                    assert_eq!(entry_len, 36, "x25519 key_share entry is 4+32 bytes");
                    found = true;
                }
                cursor += entry_len;
            }
            assert!(found, "x25519 key share present");
        }
    }

    #[test]
    fn session_id_is_embedded_verbatim() {
        let sid = vec![0x42u8; 32];
        let hello = ClientHelloBuilder::new(Fingerprint::Chrome)
            .session_id(sid.clone())
            .build();
        let cursor = 9 + 2 + 32; // legacy_version + random
        assert_eq!(hello[cursor], 32);
        assert_eq!(&hello[cursor + 1..cursor + 33], &sid[..]);
    }
}
