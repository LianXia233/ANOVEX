//! Rule schema: one typed struct covering routing rules and DNS rules.
//!
//! Fields that cannot be honoured on the current platform are still parsed, then rejected
//! during validation with an explicit message rather than silently ignored.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    #[serde(rename = "type", default)]
    pub rule_type: String,
    #[serde(default)]
    pub mode: Option<String>,
    #[serde(default)]
    pub rules: Option<Vec<Rule>>,
    #[serde(default)]
    pub invert: bool,

    // ---- matching ----
    #[serde(default)]
    pub inbound: Option<Vec<String>>,
    #[serde(default)]
    pub ip_version: Option<i32>,
    #[serde(default)]
    pub query_type: Option<Vec<String>>,
    #[serde(default)]
    pub query_dnssec: bool,
    #[serde(default)]
    pub network: Option<Vec<String>>,
    #[serde(default)]
    pub auth_user: Option<Vec<String>>,
    #[serde(default)]
    pub protocol: Option<Vec<String>>,
    #[serde(default)]
    pub client: Option<Vec<String>>,
    #[serde(default)]
    pub domain: Option<Vec<String>>,
    #[serde(default)]
    pub domain_suffix: Option<Vec<String>>,
    #[serde(default)]
    pub domain_keyword: Option<Vec<String>>,
    #[serde(default)]
    pub domain_regex: Option<Vec<String>>,
    #[serde(default)]
    pub geosite: Option<Vec<String>>,
    #[serde(default)]
    pub source_geoip: Option<Vec<String>>,
    #[serde(default)]
    pub geoip: Option<Vec<String>>,
    #[serde(default)]
    pub source_ip_cidr: Option<Vec<String>>,
    #[serde(default)]
    pub source_ip_is_private: bool,
    #[serde(default)]
    pub ip_cidr: Option<Vec<String>>,
    #[serde(default)]
    pub ip_is_private: bool,
    #[serde(default)]
    pub source_port: Option<Vec<u16>>,
    #[serde(default)]
    pub source_port_range: Option<Vec<String>>,
    #[serde(default)]
    pub port: Option<Vec<u16>>,
    #[serde(default)]
    pub port_range: Option<Vec<String>>,
    #[serde(default)]
    pub process_name: Option<Vec<String>>,
    #[serde(default)]
    pub process_path: Option<Vec<String>>,
    #[serde(default)]
    pub process_path_regex: Option<Vec<String>>,
    #[serde(default)]
    pub package_name: Option<Vec<String>>,
    #[serde(default)]
    pub package_name_regex: Option<Vec<String>>,
    #[serde(default)]
    pub user: Option<Vec<String>>,
    #[serde(default)]
    pub user_id: Option<Vec<i32>>,
    #[serde(default)]
    pub clash_mode: Option<String>,
    #[serde(default)]
    pub network_type: Option<Vec<String>>,
    #[serde(default)]
    pub network_is_expensive: bool,
    #[serde(default)]
    pub network_is_constrained: bool,
    #[serde(default)]
    pub wifi_ssid: Option<Vec<String>>,
    #[serde(default)]
    pub wifi_bssid: Option<Vec<String>>,
    #[serde(default)]
    pub rule_set: Option<Vec<String>>,
    #[serde(default)]
    pub rule_set_ip_cidr_match_source: bool,

    // ---- actions ----
    #[serde(default)]
    pub action: Option<String>,
    #[serde(default)]
    pub outbound: Option<String>,
    #[serde(default)]
    pub override_address: Option<String>,
    #[serde(default)]
    pub override_port: Option<u16>,
    #[serde(default)]
    pub reject_method: Option<String>,
    #[serde(default)]
    pub server: Option<String>,
    #[serde(default)]
    pub disable_cache: bool,
    #[serde(default)]
    pub rewrite_ttl: Option<u32>,
}

impl Rule {
    pub fn is_logical(&self) -> bool {
        self.rule_type == "logical"
    }

    /// True when the rule declares at least one match condition.
    pub fn has_matcher(&self) -> bool {
        self.domain.is_some()
            || self.domain_suffix.is_some()
            || self.domain_keyword.is_some()
            || self.domain_regex.is_some()
            || self.ip_cidr.is_some()
            || self.source_ip_cidr.is_some()
            || self.port.is_some()
            || self.port_range.is_some()
            || self.source_port.is_some()
            || self.inbound.is_some()
            || self.rule_set.is_some()
            || self.process_name.is_some()
            || self.process_path.is_some()
            || self.network.is_some()
            || self.protocol.is_some()
            || self.query_type.is_some()
            || self.rules.is_some()
            || self.ip_is_private
            || self.source_ip_is_private
            || self.network_type.is_some()
            || self.wifi_ssid.is_some()
            || self.wifi_bssid.is_some()
            || self.user.is_some()
            || self.user_id.is_some()
            || self.package_name.is_some()
            || self.package_name_regex.is_some()
            || self.process_path_regex.is_some()
            || self.domain_regex.is_some()
            || self.geoip.is_some()
            || self.geosite.is_some()
            || self.source_geoip.is_some()
            || self.clash_mode.is_some()
            || self.auth_user.is_some()
            || self.client.is_some()
            || self.ip_version.is_some()
            || self.network_is_expensive
            || self.network_is_constrained
    }
}
