//! DNS section: servers (with address-derived transport type), rules and cache policy.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use toml::Table;

use crate::duration::DurationValue;
use crate::rule::Rule;
use crate::ConfigError;

/// A named group of upstreams with its own cache; rules may target the group tag directly.
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DnsGroupOptions {
    pub tag: String,
    pub servers: Vec<String>,
    #[serde(default)]
    pub cache_capacity: Option<u32>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DnsOptions {
    #[serde(default)]
    pub servers: Vec<DnsServer>,
    #[serde(default)]
    pub groups: Vec<DnsGroupOptions>,
    #[serde(default)]
    pub rules: Vec<Rule>,
    #[serde(default, rename = "final")]
    pub final_server: Option<String>,
    #[serde(default)]
    pub strategy: Option<String>,
    #[serde(default)]
    pub timeout: Option<DurationValue>,
    #[serde(default)]
    pub disable_cache: bool,
    #[serde(default)]
    pub disable_expire: bool,
    #[serde(default)]
    pub cache_capacity: Option<u32>,
    #[serde(default)]
    pub reverse_mapping: bool,
    #[serde(default)]
    pub client_subnet: Option<String>,
    #[serde(default)]
    pub optimistic: Option<OptimisticOptions>,
    #[serde(default)]
    pub independent_cache: bool,

    /// Optional built-in DNS server. When `listen_port` is set the engine binds UDP/TCP.
    #[serde(default)]
    pub listen: Option<String>,
    #[serde(default)]
    pub listen_port: Option<u16>,
    #[serde(default = "default_true_dns")]
    pub udp: bool,
    #[serde(default = "default_true_dns")]
    pub tcp: bool,
    /// Optional DNS-over-TLS: enabling this turns the TCP listener into DoT.
    #[serde(default)]
    pub tls: Option<crate::tls::InboundTlsOptions>,
    /// Optional DNS-over-HTTPS listener (RFC 8484).
    #[serde(default)]
    pub doh_listen: Option<String>,
    #[serde(default)]
    pub doh_listen_port: Option<u16>,
    #[serde(default)]
    pub doh_path: Option<String>,
}

fn default_true_dns() -> bool {
    true
}

impl DnsOptions {
    pub fn server_tags(&self) -> Vec<&str> {
        self.servers.iter().map(|s| s.tag.as_str()).collect()
    }

    pub fn find_server(&self, tag: &str) -> Option<&DnsServer> {
        self.servers.iter().find(|s| s.tag == tag)
    }
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct OptimisticOptions {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub interval: Option<DurationValue>,
}

/// A DNS upstream. `server_type` is either explicit (`type = "tls"`) or derived from the
/// address scheme, matching the reference project's behaviour.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DnsServer {
    pub tag: String,
    #[serde(rename = "type", default)]
    pub server_type: Option<String>,
    #[serde(default)]
    pub server: Option<String>,
    #[serde(default)]
    pub server_port: Option<u16>,
    #[serde(default)]
    pub detour: Option<String>,
    #[serde(default)]
    pub bind_interface: Option<String>,
    #[serde(default)]
    pub inet4_bind_address: Option<String>,
    #[serde(default)]
    pub inet6_bind_address: Option<String>,
    #[serde(default)]
    pub strategy: Option<String>,
    #[serde(default)]
    pub timeout: Option<DurationValue>,
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub predefined: Option<BTreeMap<String, Vec<String>>>,
    #[serde(default)]
    pub inet4_range: Option<String>,
    #[serde(default)]
    pub inet6_range: Option<String>,
    #[serde(default)]
    pub interface: Option<String>,
    #[serde(default)]
    pub headers: Option<BTreeMap<String, String>>,
    #[serde(default)]
    pub method: Option<String>,
    #[serde(default)]
    pub idle_timeout: Option<DurationValue>,
    #[serde(default)]
    pub tls: Option<Table>,
    /// Legacy `address` key (sing-box pre-1.12 used `address` for the upstream string).
    #[serde(default)]
    pub address: Option<String>,
}

pub const SUPPORTED_DNS_TYPES: &[&str] =
    &["udp", "tcp", "tls", "https", "hosts", "local", "fakeip"];

impl DnsServer {
    pub fn upstream(&self) -> Option<&str> {
        self.server.as_deref().or(self.address.as_deref())
    }

    /// Resolves the transport type from the explicit `type` field or the address scheme.
    pub fn resolve_type(&self) -> Result<String, ConfigError> {
        if let Some(t) = &self.server_type {
            let t = t.trim().to_ascii_lowercase();
            return match t.as_str() {
                "udp" | "tcp" | "tls" | "https" | "hosts" | "local" | "fakeip" => Ok(t),
                "quic" | "h3" | "dhcp" | "mdns" => Err(ConfigError::unsupported(
                    format!("dns.servers[{}]", self.tag),
                    format!("DNS transport `{t}` requires QUIC/DHCP support which is not available in this build"),
                )),
                other => Err(ConfigError::unsupported(
                    format!("dns.servers[{}]", self.tag),
                    format!("unknown DNS transport `{other}`"),
                )),
            };
        }
        let upstream = self.upstream().unwrap_or("");
        let (scheme, rest) = match upstream.split_once("://") {
            Some((s, r)) => (s.to_ascii_lowercase(), r),
            None => (String::new(), upstream),
        };
        match scheme.as_str() {
            "udp" => Ok("udp".into()),
            "tcp" => Ok("tcp".into()),
            "tls" => Ok("tls".into()),
            "https" => Ok("https".into()),
            "quic" => Err(ConfigError::unsupported(
                format!("dns.servers[{}]", self.tag),
                "DNS over QUIC (DoQ) is not available in this build",
            )),
            "h3" => Err(ConfigError::unsupported(
                format!("dns.servers[{}]", self.tag),
                "DNS over HTTP/3 is not available in this build",
            )),
            "" => {
                if rest == "local" || rest == "hosts" || rest == "fakeip" {
                    Ok(rest.to_string())
                } else if rest.is_empty() {
                    Err(ConfigError::invalid(
                        format!("dns.servers[{}]", self.tag),
                        "missing upstream address",
                    ))
                } else {
                    // Plain host/IP means classic UDP DNS.
                    Ok("udp".into())
                }
            }
            other => Err(ConfigError::unsupported(
                format!("dns.servers[{}]", self.tag),
                format!("unknown DNS address scheme `{other}://`"),
            )),
        }
    }

    /// Host part of the upstream (scheme and path stripped).
    pub fn upstream_host(&self) -> Option<String> {
        let upstream = self.upstream()?;
        let rest = upstream
            .split_once("://")
            .map(|(_, r)| r)
            .unwrap_or(upstream);
        let rest = rest.split('/').next().unwrap_or(rest);
        if rest.starts_with('[') {
            return rest
                .split(']')
                .next()
                .map(|h| h.trim_start_matches('[').to_string());
        }
        let host = rest.rsplit_once(':').map(|(h, _)| h).unwrap_or(rest);
        Some(host.to_string())
    }

    pub fn upstream_port(&self) -> Option<u16> {
        if let Some(p) = self.server_port {
            return Some(p);
        }
        let upstream = self.upstream()?;
        let rest = upstream
            .split_once("://")
            .map(|(_, r)| r)
            .unwrap_or(upstream);
        let rest = rest.split('/').next().unwrap_or(rest);
        if rest.starts_with('[') {
            let tail = rest.split_once(']')?.1;
            return tail.strip_prefix(':').and_then(|p| p.parse().ok());
        }
        rest.rsplit_once(':').and_then(|(_, p)| p.parse().ok())
    }

    pub fn upstream_path(&self) -> Option<String> {
        let upstream = self.upstream()?;
        let rest = upstream
            .split_once("://")
            .map(|(_, r)| r)
            .unwrap_or(upstream);
        rest.find('/').map(|idx| rest[idx..].to_string())
    }
}
