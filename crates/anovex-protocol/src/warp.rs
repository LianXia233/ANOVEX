//! Cloudflare WARP support.
//!
//! WARP is a WireGuard-based service: the registration API provisions an X25519
//! key pair and returns the peer public key plus tunnel addresses, while the
//! data plane is the standard WireGuard construction already implemented in
//! [`crate::wireguard`]. This module therefore owns only the WARP-specific
//! parts: device registration/key rotation, account file persistence, endpoint
//! candidate generation and configuration rendering.
//!
//! The protocol constants mirror the official client and the `warpscout`
//! reference implementation: `POST /v0a4005/reg` with `{"key": <public key>}`,
//! followed by `PATCH /v0a4005/reg/<id>` with `{"warp_enabled": true}`.

use std::path::Path;
use std::time::Duration;

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use x25519_dalek::{x25519, X25519_BASEPOINT_BYTES};

use crate::wireguard::WireGuardOutboundOptions;

/// Registration endpoint used by the official Android/iOS WARP clients.
pub const REG_BASE_URL: &str = "https://api.devices.cloudflare.com/v0a4005/reg";
pub const API_HOST: &str = "api.devices.cloudflare.com";
pub const CLIENT_USER_AGENT: &str = "okhttp/3.12.1";
pub const CLIENT_VERSION: &str = "a-6.11-2223";

/// Default WARP tunnel addresses kept when the registration response omits them.
pub const DEFAULT_IPV4: &str = "172.16.0.2";
pub const DEFAULT_IPV6: &str = "2606:4700:110:8d87:b0ba:4148:5a61:4873";
pub const WARP_DNS_V4: &str = "1.1.1.1, 1.0.0.1";
pub const WARP_DNS_V6: &str = "2606:4700:4700::1111, 2606:4700:4700::1001";
pub const DEFAULT_MTU: u32 = 1280;
pub const DEFAULT_KEEPALIVE: u32 = 25;

/// Primary UDP ports served by Cloudflare WARP edge nodes.
pub const PRIMARY_PORTS: [u16; 4] = [2408, 500, 1701, 4500];
/// IPv4 prefixes allocated to WARP endpoints.
pub const IPV4_PREFIXES: [&str; 7] = [
    "162.159.192.0/24",
    "162.159.193.0/24",
    "162.159.195.0/24",
    "162.159.198.0/24",
    "162.159.199.0/24",
    "188.114.96.0/24",
    "188.114.98.0/24",
];
/// IPv6 endpoint prefixes (Cloudflare assigns WARP edge addresses in these ranges).
pub const IPV6_PREFIXES: [&str; 4] = [
    "2606:4700:d0::/48",
    "2606:4700:d1::/48",
    "2606:4700:d2::/48",
    "2606:4700:d3::/48",
];

#[derive(Debug, thiserror::Error)]
pub enum WarpError {
    #[error("invalid key: {0}")]
    InvalidKey(String),
    #[error("registration failed: {0}")]
    Register(String),
    #[error("HTTP error: {0}")]
    Http(#[from] reqwest::Error),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("invalid account file: {0}")]
    InvalidAccount(String),
}

/// A registered WARP device. Both `token` and `private_key` are secrets; the
/// account file must be written with mode 0600.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct WarpAccount {
    pub id: String,
    pub token: String,
    pub private_key: String,
    pub peer_public_key: String,
    #[serde(default)]
    pub ipv4: String,
    #[serde(default)]
    pub ipv6: String,
}

impl WarpAccount {
    pub fn is_complete(&self) -> bool {
        !self.private_key.is_empty() && !self.peer_public_key.is_empty()
    }

    /// Tunnel address to hand to the WireGuard integration layer.
    pub fn local_address(&self) -> String {
        let addr = if self.ipv4.is_empty() {
            DEFAULT_IPV4
        } else {
            &self.ipv4
        };
        format!("{addr}/32")
    }

    /// A redacted view safe for logs and the WebUI status card.
    pub fn redacted(&self) -> Value {
        json!({
            "id": self.id,
            "private_key": redact(&self.private_key),
            "token": redact(&self.token),
            "peer_public_key": self.peer_public_key,
            "ipv4": self.ipv4,
            "ipv6": self.ipv6,
        })
    }
}

fn redact(value: &str) -> String {
    if value.is_empty() {
        return String::new();
    }
    let keep = value.len().min(4);
    format!("{}…({} bytes)", &value[..keep], value.len())
}

/// A candidate WARP edge endpoint.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WarpEndpoint {
    pub host: String,
    pub port: u16,
    pub network: String,
}

impl WarpEndpoint {
    pub fn address(&self) -> String {
        format!("{}:{}", self.host, self.port)
    }
}

/// Generates a clamped X25519 key pair and returns `(private, public)` in
/// standard base64, the format WireGuard and the Cloudflare API both use.
pub fn generate_keypair() -> Result<(String, String), WarpError> {
    let mut raw = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut raw);
    // `x25519()` clamps the scalar exactly as WireGuard does.
    let public = x25519(raw, X25519_BASEPOINT_BYTES);
    Ok((BASE64.encode(raw), BASE64.encode(public)))
}

fn client(timeout: Duration, proxy: Option<&str>) -> Result<reqwest::Client, WarpError> {
    let mut headers = reqwest::header::HeaderMap::new();
    headers.insert(
        "CF-Client-Version",
        reqwest::header::HeaderValue::from_static(CLIENT_VERSION),
    );
    let mut builder = reqwest::Client::builder()
        .user_agent(CLIENT_USER_AGENT)
        .default_headers(headers)
        .timeout(timeout);
    if let Some(proxy) = proxy.filter(|p| !p.is_empty()) {
        builder = builder.proxy(
            reqwest::Proxy::all(proxy)
                .map_err(|e| WarpError::Register(format!("invalid proxy `{proxy}`: {e}")))?,
        );
    }
    Ok(builder.build()?)
}

async fn request_json(
    client: &reqwest::Client,
    method: reqwest::Method,
    url: &str,
    token: Option<&str>,
    payload: Value,
) -> Result<Value, WarpError> {
    // reqwest is built without the optional `json` feature, so serialize
    // explicitly and set the content type ourselves.
    let body = serde_json::to_string(&payload)?;
    let mut req = client
        .request(method, url)
        .header("Content-Type", "application/json")
        .body(body);
    if let Some(token) = token.filter(|t| !t.is_empty()) {
        req = req.bearer_auth(token);
    }
    let response = req.send().await?;
    let status = response.status();
    let body = response.text().await?;
    if !status.is_success() {
        return Err(WarpError::Register(format!(
            "{} {url}: HTTP {status}: {}",
            "request",
            body.trim()
        )));
    }
    Ok(serde_json::from_str(&body)?)
}

fn account_from_response(body: &Value, private_key: String) -> Result<WarpAccount, WarpError> {
    let peer = body
        .pointer("/config/peers/0/public_key")
        .and_then(Value::as_str)
        .ok_or_else(|| WarpError::Register("response missing peer public key".into()))?;
    let id = body
        .get("id")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    let token = body
        .get("token")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    let addresses = body.pointer("/config/interface/addresses");
    let v4 = addresses
        .and_then(|a| a.get("v4"))
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    let v6 = addresses
        .and_then(|a| a.get("v6"))
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    Ok(WarpAccount {
        id,
        token,
        private_key,
        peer_public_key: peer.to_string(),
        ipv4: v4,
        ipv6: v6,
    })
}

async fn enable_warp(client: &reqwest::Client, account: &WarpAccount) -> Result<(), WarpError> {
    let url = format!("{REG_BASE_URL}/{}", account.id);
    request_json(
        client,
        reqwest::Method::PATCH,
        &url,
        Some(&account.token),
        json!({ "warp_enabled": true }),
    )
    .await?;
    Ok(())
}

/// Registers a fresh WARP device. The private key never leaves this process.
pub async fn register(timeout: Duration, proxy: Option<&str>) -> Result<WarpAccount, WarpError> {
    let (private, public) = generate_keypair()?;
    let client = client(timeout, proxy)?;
    let body = request_json(
        &client,
        reqwest::Method::POST,
        REG_BASE_URL,
        None,
        json!({ "key": public }),
    )
    .await?;
    let account = account_from_response(&body, private)?;
    enable_warp(&client, &account).await?;
    Ok(account)
}

/// Rotates the WireGuard key of an existing device, preserving its `id` and
/// `token`. Falls back to a fresh registration when rotation fails.
pub async fn rotate(
    existing: &WarpAccount,
    timeout: Duration,
    proxy: Option<&str>,
) -> Result<WarpAccount, WarpError> {
    if existing.id.is_empty() || existing.token.is_empty() {
        return register(timeout, proxy).await;
    }
    let (private, public) = generate_keypair()?;
    let client = client(timeout, proxy)?;
    let url = format!("{REG_BASE_URL}/{}", existing.id);
    let body = request_json(
        &client,
        reqwest::Method::PATCH,
        &url,
        Some(&existing.token),
        json!({ "key": public }),
    )
    .await;
    match body {
        Ok(body) => {
            let mut account = account_from_response(&body, private)?;
            account.id = existing.id.clone();
            account.token = existing.token.clone();
            enable_warp(&client, &account).await?;
            Ok(account)
        }
        Err(err) => {
            tracing::warn!("WARP key rotation failed ({err}); registering a fresh account");
            register(timeout, proxy).await
        }
    }
}

/// Registers new or rotates existing account depending on what is available.
pub async fn register_or_rotate(
    existing: Option<&WarpAccount>,
    timeout: Duration,
    proxy: Option<&str>,
) -> Result<WarpAccount, WarpError> {
    match existing {
        Some(account) => rotate(account, timeout, proxy).await,
        None => register(timeout, proxy).await,
    }
}

pub fn load_account(path: impl AsRef<Path>) -> Result<WarpAccount, WarpError> {
    let data = std::fs::read_to_string(path)?;
    let account: WarpAccount = serde_json::from_str(&data)?;
    if !account.is_complete() {
        return Err(WarpError::InvalidAccount(
            "account file is missing private_key or peer_public_key".into(),
        ));
    }
    Ok(account)
}

#[cfg(unix)]
pub fn save_account(path: impl AsRef<Path>, account: &WarpAccount) -> Result<(), WarpError> {
    use std::os::unix::fs::OpenOptionsExt;
    let data = serde_json::to_string_pretty(account)?;
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)?;
    use std::io::Write;
    file.write_all(data.as_bytes())?;
    Ok(())
}

#[cfg(not(unix))]
pub fn save_account(path: impl AsRef<Path>, account: &WarpAccount) -> Result<(), WarpError> {
    let data = serde_json::to_string_pretty(account)?;
    std::fs::write(path, data)?;
    Ok(())
}

/// Expands a small, representative set of endpoint candidates. WARP endpoints
/// are NAT-ed at the edge, so sampling a few addresses per prefix is enough to
/// find a working node; exhaustive scans belong to a dedicated scanner.
pub fn endpoint_candidates(ipv6: bool, limit: usize) -> Vec<WarpEndpoint> {
    let mut out = Vec::new();
    if ipv6 {
        for prefix in IPV6_PREFIXES {
            let base = prefix.trim_end_matches("/48");
            for last in 1..=4u32 {
                for port in PRIMARY_PORTS {
                    out.push(WarpEndpoint {
                        host: format!("{base}{last:x}"),
                        port,
                        network: "ipv6".into(),
                    });
                }
            }
        }
    } else {
        for prefix in IPV4_PREFIXES {
            // `162.159.192.0/24` -> host base `162.159.192`, then `.1` .. `.4`.
            let base = prefix.trim_end_matches("/24").trim_end_matches(".0");
            for last in 1..=4u8 {
                for port in PRIMARY_PORTS {
                    out.push(WarpEndpoint {
                        host: format!("{base}.{last}"),
                        port,
                        network: "ipv4".into(),
                    });
                }
            }
        }
    }
    if limit > 0 {
        out.truncate(limit);
    }
    out
}

/// Converts a registered account plus a chosen endpoint into the WireGuard
/// options consumed by the existing data plane.
pub fn wireguard_options(
    account: &WarpAccount,
    endpoint: &WarpEndpoint,
    mtu: Option<u32>,
    detour: Option<String>,
) -> Result<WireGuardOutboundOptions, WarpError> {
    // Validate keys early so a bad account file fails at config build, not at
    // the first connection attempt.
    crate::wireguard::parse_key(&account.private_key)
        .map_err(|e| WarpError::InvalidKey(format!("private key: {e}")))?;
    crate::wireguard::parse_key(&account.peer_public_key)
        .map_err(|e| WarpError::InvalidKey(format!("peer public key: {e}")))?;
    Ok(WireGuardOutboundOptions {
        private_key: account.private_key.clone(),
        peer_public_key: account.peer_public_key.clone(),
        peer_endpoint: endpoint.address(),
        peer_preshared_key: None,
        local_address: vec![account.local_address()],
        mtu: Some(mtu.unwrap_or(DEFAULT_MTU)),
        server_port: None,
        detour,
        connect_timeout: Some(10),
    })
}

/// Renders a WARP account as an ANOVEX `[[outbounds]]` TOML block. Secrets
/// other than the WireGuard private key (account token) are never emitted.
pub fn render_toml(
    tag: &str,
    account: &WarpAccount,
    endpoint: &WarpEndpoint,
    mtu: Option<u32>,
) -> String {
    format!(
        "[[outbounds]]\n\
         tag = \"{tag}\"\n\
         type = \"wireguard\"\n\
         private_key = \"{}\"\n\
         peer_public_key = \"{}\"\n\
         peer_endpoint = \"{}\"\n\
         local_address = [\"{}\"]\n\
         mtu = {}\n",
        account.private_key,
        account.peer_public_key,
        endpoint.address(),
        account.local_address(),
        mtu.unwrap_or(DEFAULT_MTU),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fake_account() -> WarpAccount {
        WarpAccount {
            id: "test-id".into(),
            token: "low-entropy-test-token".into(),
            private_key: BASE64.encode([7u8; 32]),
            peer_public_key: BASE64.encode([9u8; 32]),
            ipv4: "172.16.0.9".into(),
            ipv6: String::new(),
        }
    }

    #[test]
    fn keypair_is_valid_base64_x25519() {
        let (private_b64, public_b64) = generate_keypair().unwrap();
        let private = BASE64.decode(private_b64).unwrap();
        let public = BASE64.decode(public_b64).unwrap();
        assert_eq!(private.len(), 32);
        assert_eq!(public.len(), 32);
        let mut scalar = [0u8; 32];
        scalar.copy_from_slice(&private);
        let mut expected = [0u8; 32];
        expected.copy_from_slice(&public);
        assert_eq!(expected, x25519(scalar, X25519_BASEPOINT_BYTES));
    }

    #[test]
    fn account_from_response_reads_peer_and_addresses() {
        let response = json!({
            "id": "device-1",
            "token": "low-entropy-test-token",
            "config": {
                "peers": [{"public_key": BASE64.encode([9u8; 32])}],
                "interface": {"addresses": {"v4": "172.16.0.7", "v6": "2606:4700::7"}}
            }
        });
        let account = account_from_response(&response, BASE64.encode([7u8; 32])).unwrap();
        assert_eq!(account.id, "device-1");
        assert_eq!(account.peer_public_key, BASE64.encode([9u8; 32]));
        assert_eq!(account.ipv4, "172.16.0.7");
        assert_eq!(account.local_address(), "172.16.0.7/32");
    }

    #[test]
    fn registration_response_without_peer_is_rejected() {
        let response = json!({"id": "x", "token": "y", "config": {"peers": []}});
        assert!(account_from_response(&response, String::new()).is_err());
    }

    #[test]
    fn account_roundtrip_is_mode_0600() {
        let account = fake_account();
        let path =
            std::env::temp_dir().join(format!("anovex-warp-test-{}.json", std::process::id()));
        save_account(&path, &account).unwrap();
        let loaded = load_account(&path).unwrap();
        assert_eq!(loaded, account);
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            assert_eq!(std::fs::metadata(&path).unwrap().mode() & 0o777, 0o600);
        }
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn endpoint_candidates_cover_prefixes_ports_and_limit() {
        let v4 = endpoint_candidates(false, 0);
        assert!(v4.len() >= IPV4_PREFIXES.len() * 4 * PRIMARY_PORTS.len());
        assert!(v4.iter().all(|e| PRIMARY_PORTS.contains(&e.port)));
        assert!(v4.iter().all(|e| e.network == "ipv4"));
        assert!(v4
            .iter()
            .all(|e| e.host.parse::<std::net::Ipv4Addr>().is_ok()));
        let limited = endpoint_candidates(false, 3);
        assert_eq!(limited.len(), 3);
        assert!(endpoint_candidates(true, 8)
            .iter()
            .all(|e| e.network == "ipv6"));
    }

    #[test]
    fn render_toml_omits_account_token() {
        let account = fake_account();
        let endpoint = WarpEndpoint {
            host: "162.159.192.1".into(),
            port: 2408,
            network: "ipv4".into(),
        };
        let toml = render_toml("warp", &account, &endpoint, None);
        assert!(toml.contains("type = \"wireguard\""));
        assert!(toml.contains("162.159.192.1:2408"));
        assert!(toml.contains("mtu = 1280"));
        assert!(!toml.contains(&account.token));
    }

    #[test]
    fn wireguard_options_validate_keys() {
        let mut account = fake_account();
        let endpoint = WarpEndpoint {
            host: "188.114.96.1".into(),
            port: 2408,
            network: "ipv4".into(),
        };
        let opts = wireguard_options(&account, &endpoint, None, None).unwrap();
        assert_eq!(opts.peer_endpoint, "188.114.96.1:2408");
        account.private_key = "not-base64".into();
        assert!(wireguard_options(&account, &endpoint, None, None).is_err());
    }

    #[test]
    fn redacted_hides_secrets() {
        let account = fake_account();
        let view = account.redacted();
        assert!(!view.to_string().contains(&account.token));
        assert!(!view.to_string().contains(&account.private_key));
    }
}
