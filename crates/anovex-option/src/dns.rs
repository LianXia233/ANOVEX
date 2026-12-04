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
    /// Per-group address-family strategy applied to member responses (prefer_ipv4,
    /// prefer_ipv6, ipv4_only, ipv6_only). Falls back to the global `dns.strategy`.
    #[serde(default)]
    pub strategy: Option<String>,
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
    /// Proxy-server nameserver (Mihomo `proxy-server-nameserver` semantics): upstreams used
    /// EXCLUSIVELY to resolve outbound proxy server domains. Accepts either Mihomo-style URL
    /// strings (`"https://223.5.5.5/dns-query"`, `"tls://8.8.8.8:853"`, `"223.5.5.5"`) or full
    /// `[[dns.proxy_server_nameserver]]` tables (same shape as `dns.servers`, minus `detour`).
    /// Queries from these upstreams always go DIRECT (detour is rejected at validation), so
    /// node-domain resolution can never loop through a proxy.
    #[serde(default, deserialize_with = "deserialize_proxy_server_nameserver")]
    pub proxy_server_nameserver: Vec<DnsServer>,
    /// When neither the config nor a subscription delivers proxy-server nameservers, resolve
    /// node domains through the built-in domestic DoH resolvers. Set `false` to keep the
    /// legacy system-resolver behaviour instead.
    #[serde(default = "default_true_dns")]
    pub proxy_server_nameserver_fallback: bool,
    /// Built-in mainstream public DNS servers (domestic + international) injected into
    /// `servers` when neither config nor subscription supplies any. Set `false` to run with
    /// no built-in resolvers and rely entirely on configured upstreams.
    #[serde(default = "default_true_dns")]
    pub public_dns_fallback: bool,
    #[serde(default)]
    pub optimistic: Option<OptimisticOptions>,
    /// Periodic cache requery for hot domains (`[dns.prewarm]`, AtomDNS `requery` alignment).
    #[serde(default)]
    pub prewarm: Option<PrewarmOptions>,
    #[serde(default)]
    pub independent_cache: bool,

    /// Bind the built-in DNS server on `127.0.0.1:1053` when `listen_port` is not set.
    ///
    /// Without a server the engine only resolves what the core itself asks for, so LAN
    /// clients (dnsmasq → upstream) never reach it and the query log stays empty. Auto-listen
    /// keeps a loopback listener available out of the box; `listen_port`/`listen` still win.
    #[serde(default = "default_true_dns")]
    pub auto_listen: bool,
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

/// Built-in domestic DoH fallbacks used when no `proxy_server_nameserver` is configured.
/// IP-form URLs keep the resolvers bootstrap-free (no chicken-and-egg on their own domains).
pub const DEFAULT_PROXY_SERVER_NAMESERVER: &[&str] = &[
    "https://223.5.5.5/dns-query",
    "https://120.53.53.53/dns-query",
];

/// Builds the fallback resolver list (public well-known domestic DoH endpoints).
pub fn default_proxy_server_nameserver() -> Vec<DnsServer> {
    DEFAULT_PROXY_SERVER_NAMESERVER
        .iter()
        .enumerate()
        .filter_map(|(idx, url)| proxy_server_nameserver_from_url(idx, url).ok())
        .collect()
}

/// Mainstream public DNS servers (domestic + international) used as the built-in default
/// `dns.servers` when neither the config nor a subscription supplies any. IP-form DoH/DoT
/// URLs are bootstrap-free, so general-purpose resolution works out of the box without
/// depending on the system resolver. Domestic endpoints are listed first so the default
/// upstream (first server) stays fast/resilient inside mainland China.
///
/// This is the GENERAL resolver pool, deliberately separate from
/// [`DEFAULT_PROXY_SERVER_NAMESERVER`] which resolves only node domains (direct-only,
/// scoped to the active profile).
pub const DEFAULT_PUBLIC_DNS_SERVERS: &[(&str, &str)] = &[
    ("public-cn-ali", "https://223.5.5.5/dns-query"),
    ("public-cn-tencent", "https://120.53.53.53/dns-query"),
    ("public-global-cloudflare", "https://1.1.1.1/dns-query"),
    ("public-global-google", "https://8.8.8.8/dns-query"),
    ("public-global-quad9", "https://9.9.9.9/dns-query"),
];

/// Builds the mainstream public DNS server list (domestic + international).
pub fn default_public_dns_servers() -> Vec<DnsServer> {
    DEFAULT_PUBLIC_DNS_SERVERS
        .iter()
        .map(|(tag, address)| DnsServer {
            tag: (*tag).to_string(),
            address: Some((*address).to_string()),
            ..DnsServer::default()
        })
        .collect()
}

/// Injects the built-in public DNS servers into a config when `dns.servers` is empty and
/// `dns.public_dns_fallback` is enabled. Both the typed options and the raw TOML table are
/// updated so every consumer (DNS engine, WebUI `/dns/config`, config export) sees the same
/// real values — no empty or hardcoded placeholders in the UI.
pub fn ensure_default_public_dns(dns: &mut DnsOptions, raw: &mut Table) {
    // Resolve the flag from the raw TOML: an explicit `public_dns_fallback = false` opts out,
    // while an absent `[dns]` section (whose derived Default is false) still means "enabled"
    // because serde's `default_true_dns` is the real config default.
    let dns_section = raw.get("dns").and_then(|v| v.as_table());
    let explicitly_off = match dns_section {
        // A real [dns] section: trust the parsed typed flag (serde applied default_true_dns).
        Some(_) => !dns.public_dns_fallback,
        // No [dns] section at all: derived Default is false but that is NOT an explicit opt-out.
        None => false,
    };
    if explicitly_off || !dns.servers.is_empty() {
        return;
    }
    let servers = default_public_dns_servers();
    dns.servers = servers.clone();

    let Some(dns_table) = raw
        .entry("dns")
        .or_insert_with(|| toml::Value::Table(Table::new()))
        .as_table_mut()
    else {
        return;
    };
    let entries: Vec<toml::Value> = servers
        .iter()
        .map(|s| {
            let mut t = Table::new();
            t.insert("tag".into(), toml::Value::String(s.tag.clone()));
            t.insert(
                "address".into(),
                toml::Value::String(s.address.clone().unwrap_or_default()),
            );
            toml::Value::Table(t)
        })
        .collect();
    // Replace only an empty/missing list; never clobber a user/subscription-provided one.
    let empty = dns_table
        .get("servers")
        .and_then(|v| v.as_array())
        .map(|a| a.is_empty())
        .unwrap_or(true);
    if empty {
        dns_table.insert("servers".into(), toml::Value::Array(entries));
    }
}

/// Parses one Mihomo-style nameserver URL into a typed DNS upstream. Only direct-capable
/// transport types are accepted; the result never carries a `detour`.
pub fn proxy_server_nameserver_from_url(idx: usize, url: &str) -> Result<DnsServer, ConfigError> {
    let url = url.trim();
    if url.is_empty() {
        return Err(ConfigError::invalid(
            "dns.proxy_server_nameserver",
            "empty nameserver entry",
        ));
    }
    let server = DnsServer {
        tag: format!("psn-{idx}"),
        server_type: None,
        server: None,
        server_port: None,
        detour: None,
        bind_interface: None,
        inet4_bind_address: None,
        inet6_bind_address: None,
        strategy: None,
        timeout: None,
        path: None,
        predefined: None,
        inet4_range: None,
        inet6_range: None,
        interface: None,
        headers: None,
        method: None,
        idle_timeout: None,
        tls: None,
        address: Some(url.to_string()),
    };
    let kind = server.resolve_type()?;
    match kind.as_str() {
        "udp" | "tcp" | "tls" | "https" | "quic" | "h3" => Ok(server),
        other => Err(ConfigError::unsupported(
            "dns.proxy_server_nameserver",
            format!(
                "nameserver `{url}` resolves to transport `{other}`, which is not usable for proxy-server resolution"
            ),
        )),
    }
}

/// Accepts both Mihomo-style URL strings and full `DnsServer` tables inside the same array.
fn deserialize_proxy_server_nameserver<'de, D>(deserializer: D) -> Result<Vec<DnsServer>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let values = Vec::<toml::Value>::deserialize(deserializer)?;
    let mut servers = Vec::with_capacity(values.len());
    for (idx, value) in values.into_iter().enumerate() {
        let server = match value {
            toml::Value::String(url) => {
                proxy_server_nameserver_from_url(idx, &url).map_err(serde::de::Error::custom)?
            }
            toml::Value::Table(table) => {
                let mut server = DnsServer::deserialize(toml::Value::Table(table))
                    .map_err(serde::de::Error::custom)?;
                if server.tag.is_empty() {
                    server.tag = format!("psn-{idx}");
                }
                server
            }
            other => {
                return Err(serde::de::Error::custom(format!(
                "dns.proxy_server_nameserver entries must be URL strings or tables, got {other:?}"
            )))
            }
        };
        servers.push(server);
    }
    Ok(servers)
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

/// Periodic cache requery (AtomDNS/MosDNS `requery` semantics, `[dns.prewarm]`): keeps hot
/// domains warm by re-resolving them on a fixed interval. Domains must be non-empty; queries
/// follow the normal DNS rules (and therefore never bypass the routing pipeline).
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PrewarmOptions {
    #[serde(default)]
    pub domains: Vec<String>,
    #[serde(default)]
    pub interval: Option<DurationValue>,
}

/// A DNS upstream. `server_type` is either explicit (`type = "tls"`) or derived from the
/// address scheme, matching the reference project's behaviour.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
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

pub const SUPPORTED_DNS_TYPES: &[&str] = &[
    "udp", "tcp", "tls", "https", "quic", "h3", "hosts", "local", "fakeip",
];

impl DnsServer {
    pub fn upstream(&self) -> Option<&str> {
        self.server.as_deref().or(self.address.as_deref())
    }

    /// Resolves the transport type from the explicit `type` field or the address scheme.
    pub fn resolve_type(&self) -> Result<String, ConfigError> {
        if let Some(t) = &self.server_type {
            let t = t.trim().to_ascii_lowercase();
            return match t.as_str() {
                "udp" | "tcp" | "tls" | "https" | "quic" | "h3" | "hosts" | "local" | "fakeip" => {
                    Ok(t)
                }
                "dhcp" | "mdns" => Err(ConfigError::unsupported(
                    format!("dns.servers[{}]", self.tag),
                    format!("DNS transport `{t}` is platform specific and not implemented yet"),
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
            "quic" => Ok("quic".into()),
            "h3" => Ok("h3".into()),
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_public_dns_covers_domestic_and_international() {
        let servers = default_public_dns_servers();
        assert!(
            servers.len() >= 4,
            "default public DNS must include multiple providers"
        );
        assert!(
            servers.iter().any(|s| s.tag.contains("-cn-")),
            "must include a domestic endpoint"
        );
        assert!(
            servers.iter().any(|s| s.tag.contains("-global-")),
            "must include an international endpoint"
        );
        for s in &servers {
            let upstream = s.upstream().unwrap_or_default();
            assert!(
                upstream.starts_with("https://") || upstream.starts_with("tls://"),
                "default resolver `{upstream}` must use encrypted transport"
            );
            // IP-form URLs are bootstrap-free: no chicken-and-egg on a DNS hostname.
            let host = s.upstream_host().unwrap_or_default();
            assert!(
                host.parse::<std::net::IpAddr>().is_ok(),
                "default resolver host `{host}` must be an IP literal (bootstrap-free)"
            );
            assert_eq!(
                s.resolve_type().unwrap(),
                if upstream.starts_with("tls://") {
                    "tls"
                } else {
                    "https"
                }
            );
        }
    }

    #[test]
    fn ensure_default_public_dns_injects_into_options_and_raw() {
        // Real parsing uses serde `default_true_dns`; derive Default yields false, so opt in.
        let mut dns = DnsOptions {
            public_dns_fallback: true,
            ..DnsOptions::default()
        };
        assert!(dns.servers.is_empty());
        let mut raw = Table::new();
        ensure_default_public_dns(&mut dns, &mut raw);
        assert!(!dns.servers.is_empty());
        let raw_servers = raw
            .get("dns")
            .and_then(|v| v.as_table())
            .and_then(|t| t.get("servers"))
            .and_then(|v| v.as_array())
            .expect("raw dns.servers injected");
        assert_eq!(raw_servers.len(), dns.servers.len());
    }

    #[test]
    fn ensure_default_public_dns_respects_opt_out() {
        let mut dns = DnsOptions {
            public_dns_fallback: false,
            ..DnsOptions::default()
        };
        // Real parsing of `[dns] public_dns_fallback = false` produces this raw shape.
        let mut dns_table = Table::new();
        dns_table.insert("public_dns_fallback".into(), toml::Value::Boolean(false));
        let mut raw = Table::new();
        raw.insert("dns".into(), toml::Value::Table(dns_table));
        ensure_default_public_dns(&mut dns, &mut raw);
        assert!(dns.servers.is_empty());
        assert!(raw
            .get("dns")
            .and_then(|v| v.as_table())
            .and_then(|t| t.get("servers"))
            .is_none());
    }

    #[test]
    fn ensure_default_public_dns_never_clobbers_configured_servers() {
        let mut dns = DnsOptions::default();
        dns.servers
            .push(proxy_server_nameserver_from_url(0, "https://example.test/dns-query").unwrap());
        let original = dns.servers.len();
        let mut raw = Table::new();
        ensure_default_public_dns(&mut dns, &mut raw);
        assert_eq!(dns.servers.len(), original);
        assert!(raw.get("dns").is_none());
    }
}
