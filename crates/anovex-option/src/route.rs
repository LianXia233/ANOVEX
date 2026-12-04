//! Routing section: rules, rule sets, defaults.

use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::duration::DurationValue;
use crate::rule::Rule;

pub const RULESET_INLINE: &str = "inline";
pub const RULESET_LOCAL: &str = "local";
pub const RULESET_REMOTE: &str = "remote";

pub const FORMAT_SOURCE: &str = "source";
pub const FORMAT_BINARY: &str = "binary";
pub const FORMAT_YAML: &str = "yaml";
pub const FORMAT_TEXT: &str = "text";

pub const BEHAVIOR_DOMAIN: &str = "domain";
pub const BEHAVIOR_IPCIDR: &str = "ipcidr";
pub const BEHAVIOR_CLASSICAL: &str = "classical";

/// Ordered fallback sources for the core-managed GeoIP/GeoSite databases.
/// A reverse-proxy mirror of the upstream raw file is tried first: it is the
/// only source measured to serve the full ~11 MB database quickly from CN
/// networks. jsDelivr / raw / upstream releases are kept as fallbacks because
/// their reachability varies by region and ISP.
pub const DEFAULT_GEOIP_DOWNLOAD_URLS: &[&str] = &[
    "https://gh-proxy.com/https://raw.githubusercontent.com/Loyalsoldier/v2ray-rules-dat/release/geoip.dat",
    "https://ghfast.top/https://raw.githubusercontent.com/Loyalsoldier/v2ray-rules-dat/release/geoip.dat",
    "https://cdn.jsdelivr.net/gh/Loyalsoldier/v2ray-rules-dat@release/geoip.dat",
    "https://raw.githubusercontent.com/Loyalsoldier/v2ray-rules-dat/release/geoip.dat",
    "https://github.com/v2fly/geoip/releases/latest/download/geoip.dat",
];
pub const DEFAULT_GEOSITE_DOWNLOAD_URLS: &[&str] = &[
    "https://gh-proxy.com/https://raw.githubusercontent.com/Loyalsoldier/v2ray-rules-dat/release/geosite.dat",
    "https://ghfast.top/https://raw.githubusercontent.com/Loyalsoldier/v2ray-rules-dat/release/geosite.dat",
    "https://cdn.jsdelivr.net/gh/Loyalsoldier/v2ray-rules-dat@release/geosite.dat",
    "https://raw.githubusercontent.com/Loyalsoldier/v2ray-rules-dat/release/geosite.dat",
    "https://github.com/v2fly/domain-list-community/releases/latest/download/dlc.dat",
];
pub const DEFAULT_GEO_UPDATE_INTERVAL_SECS: u64 = 86_400;

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RouteOptions {
    #[serde(default)]
    pub rules: Vec<Rule>,
    #[serde(default)]
    pub rule_set: Vec<RuleSetOptions>,
    #[serde(default, rename = "final", alias = "default_outbound")]
    pub final_outbound: Option<String>,
    #[serde(default)]
    pub auto_detect_interface: bool,
    #[serde(default)]
    pub default_interface: Option<String>,
    #[serde(default)]
    pub default_mark: Option<u32>,
    #[serde(default)]
    pub find_process: bool,
    #[serde(default)]
    pub override_android_vpn: bool,

    /// Legacy GeoIP database configuration; unsupported databases must be converted to rule sets.
    #[serde(default)]
    pub geoip: Option<GeoDatabaseOptions>,
    #[serde(default)]
    pub geosite: Option<GeoDatabaseOptions>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct GeoDatabaseOptions {
    #[serde(default)]
    pub path: Option<String>,
    /// Legacy single source; kept for compatibility, tried before `download_urls`.
    #[serde(default)]
    pub download_url: Option<String>,
    /// Ordered fallback sources. User-supplied mirrors come first, built-in sources last.
    #[serde(default)]
    pub download_urls: Vec<String>,
    /// Accepted for config compatibility; downloads always use the direct network path.
    #[serde(default)]
    pub download_detour: Option<String>,
    #[serde(default)]
    pub update_interval: Option<DurationValue>,
}

impl GeoDatabaseOptions {
    /// Configured sources in priority order, deduplicated, with built-in fallbacks appended.
    pub fn source_urls(&self, defaults: &[&str]) -> Vec<String> {
        let mut urls: Vec<String> = Vec::new();
        let mut push = |value: &str| {
            let value = value.trim();
            if !value.is_empty() && !urls.iter().any(|u| u == value) {
                urls.push(value.to_string());
            }
        };
        if let Some(url) = &self.download_url {
            push(url);
        }
        for url in &self.download_urls {
            push(url);
        }
        for url in defaults {
            push(url);
        }
        urls
    }

    pub fn effective_update_interval(&self) -> Duration {
        self.update_interval
            .map(DurationValue::get)
            .unwrap_or_else(|| Duration::from_secs(DEFAULT_GEO_UPDATE_INTERVAL_SECS))
    }
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RuleSetOptions {
    pub tag: String,
    #[serde(rename = "type", default)]
    pub set_type: String,
    #[serde(default)]
    pub format: Option<String>,
    /// Mihomo rule-provider behavior (`domain`, `ipcidr`, `classical`) for `yaml`/`text` formats.
    #[serde(default)]
    pub behavior: Option<String>,
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub download_detour: Option<String>,
    #[serde(default)]
    pub update_interval: Option<DurationValue>,
    #[serde(default)]
    pub rules: Option<Vec<Rule>>,
    #[serde(default)]
    pub http_client: Option<String>,
}

impl RuleSetOptions {
    pub fn effective_format(&self) -> &str {
        self.format.as_deref().unwrap_or(FORMAT_SOURCE)
    }
}
