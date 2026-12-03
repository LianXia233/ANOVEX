//! Routing section: rules, rule sets, defaults.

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
    #[serde(default)]
    pub download_url: Option<String>,
    #[serde(default)]
    pub download_detour: Option<String>,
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
