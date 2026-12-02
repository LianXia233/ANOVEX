//! TLS option schema shared by outbound transports and inbound listeners.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

/// Outbound (client side) TLS options.
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct OutboundTlsOptions {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub server_name: Option<String>,
    #[serde(default)]
    pub insecure: bool,
    #[serde(default)]
    pub alpn: Option<Vec<String>>,
    #[serde(default)]
    pub min_version: Option<String>,
    #[serde(default)]
    pub max_version: Option<String>,
    /// Inline PEM certificate(s) used as extra trust anchors.
    #[serde(default)]
    pub certificate: Option<Vec<String>>,
    #[serde(default)]
    pub certificate_path: Option<String>,
    #[serde(default)]
    pub client_certificate: Option<Vec<String>>,
    #[serde(default)]
    pub client_certificate_path: Option<String>,
    #[serde(default)]
    pub client_key: Option<Vec<String>>,
    #[serde(default)]
    pub client_key_path: Option<String>,
    #[serde(default)]
    pub utls: Option<UtlsOptions>,
    #[serde(default)]
    pub reality: Option<RealityOptions>,
    #[serde(default)]
    pub ech: Option<EchOptions>,
    /// TLS record fragmentation (anti-DPI). Parsed and validated; applied when enabled.
    #[serde(default)]
    pub fragment: Option<FragmentOptions>,
}

impl OutboundTlsOptions {
    pub fn is_enabled(&self) -> bool {
        self.enabled
            || self.server_name.is_some()
            || self.reality.as_ref().is_some_and(|r| r.enabled)
    }
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct UtlsOptions {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub fingerprint: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RealityOptions {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub public_key: Option<String>,
    #[serde(default)]
    pub short_id: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct EchOptions {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub config: Option<Vec<String>>,
    #[serde(default)]
    pub config_path: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct FragmentOptions {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub size: Option<String>,
    #[serde(default)]
    pub delay: Option<String>,
}

/// Inbound (server side) TLS options.
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct InboundTlsOptions {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub server_name: Option<String>,
    #[serde(default)]
    pub certificate_path: Option<String>,
    #[serde(default)]
    pub key_path: Option<String>,
    #[serde(default)]
    pub certificate: Option<Vec<String>>,
    #[serde(default)]
    pub key: Option<Vec<String>>,
    #[serde(default)]
    pub alpn: Option<Vec<String>>,
    #[serde(default)]
    pub min_version: Option<String>,
    #[serde(default)]
    pub max_version: Option<String>,
    /// Custom response headers are not part of TLS; kept out on purpose.
    #[serde(default)]
    pub headers: Option<BTreeMap<String, String>>,
}
