//! Top-level configuration object and typed parsing pipeline.

use std::collections::BTreeSet;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use toml::{Table, Value};

use crate::dns::DnsOptions;
use crate::duration::DurationValue;
use crate::inbound::Inbound;
use crate::outbound::Outbound;
use crate::route::RouteOptions;
use crate::ConfigError;

pub const LOG_LEVELS: &[&str] = &["trace", "debug", "info", "warn", "error", "fatal", "panic"];
pub const LOG_FORMATS: &[&str] = &["text", "json"];
pub const BACKOFF_MODES: &[&str] = &["exponential", "fixed", "linear"];

/// Designated WebUI / Clash API listener used when `[experimental.clash_api]` is present but
/// `external_controller` is omitted. A high port keeps it clear of privileged listeners.
pub const DEFAULT_WEBUI_CONTROLLER: &str = "127.0.0.1:9090";
/// Path under which the built-in WebUI is served on the Clash API listener.
pub const WEBUI_PATH: &str = "/anovex/";

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct LogOptions {
    #[serde(default)]
    pub disabled: bool,
    #[serde(default = "default_log_level")]
    pub level: String,
    #[serde(default = "default_log_format")]
    pub format: String,
    #[serde(default)]
    pub output: Option<PathBuf>,
    #[serde(default = "default_true")]
    pub timestamp: bool,
}

fn default_log_level() -> String {
    "info".into()
}
fn default_log_format() -> String {
    "text".into()
}
fn default_true() -> bool {
    true
}

impl Default for LogOptions {
    fn default() -> Self {
        Self {
            disabled: false,
            level: default_log_level(),
            format: default_log_format(),
            output: None,
            timestamp: true,
        }
    }
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ExperimentalOptions {
    #[serde(default)]
    pub api: ApiOptions,
    #[serde(default)]
    pub cache_file: CacheFileOptions,
    #[serde(default)]
    pub clash_api: Option<ClashApiOptions>,
    #[serde(default)]
    pub v2ray_api: Option<V2rayApiOptions>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ApiOptions {
    #[serde(default = "default_api_listen")]
    pub listen: String,
    #[serde(default)]
    pub secret: String,
    #[serde(default)]
    pub enabled: bool,
}

fn default_api_listen() -> String {
    "127.0.0.1:9090".into()
}

impl Default for ApiOptions {
    fn default() -> Self {
        Self {
            listen: default_api_listen(),
            secret: String::new(),
            enabled: false,
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CacheFileOptions {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub path: Option<PathBuf>,
    /// Opaque cache identifier. When the on-disk cache was written with a different id it is
    /// discarded on load, so changing routing rules can invalidate stale entries.
    #[serde(default)]
    pub cache_id: Option<String>,
    /// Persist the FakeIP allocation table across restarts.
    #[serde(default)]
    pub store_fakeip: bool,
    /// Persist the DNS response cache across restarts.
    #[serde(default)]
    pub store_dns: bool,
    /// Interval between background flushes. `None` falls back to the default (5 minutes).
    #[serde(default)]
    pub flush_interval: Option<DurationValue>,
}

impl Default for CacheFileOptions {
    fn default() -> Self {
        Self {
            enabled: false,
            path: None,
            cache_id: None,
            store_fakeip: false,
            store_dns: true,
            flush_interval: None,
        }
    }
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ClashApiOptions {
    #[serde(default)]
    pub external_controller: Option<String>,
    #[serde(default)]
    pub external_ui: Option<String>,
    #[serde(default)]
    pub secret: Option<String>,
    #[serde(default)]
    pub transparent_hook: Option<String>,
}

/// v2ray StatsService gRPC API options (`experimental.v2ray_api`).
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct V2rayApiOptions {
    /// gRPC listen address, e.g. `127.0.0.1:9091`.
    #[serde(default)]
    pub listen: String,
    /// Optional shared secret. When non-empty every RPC must send `authorization: Bearer <secret>`
    /// or `x-anovex-secret: <secret>`. Required when `listen` is not a loopback address.
    #[serde(default)]
    pub secret: Option<String>,
    /// StatsService configuration. When absent or disabled, no stats are collected.
    #[serde(default)]
    pub stats: Option<V2rayStatsOptions>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct V2rayStatsOptions {
    #[serde(default)]
    pub enabled: bool,
    /// Optional tag filters; when non-empty, only these inbound/outbound tags are registered.
    #[serde(default)]
    pub inbounds: Vec<String>,
    #[serde(default)]
    pub outbounds: Vec<String>,
    #[serde(default)]
    pub users: Vec<String>,
}

// ---------------------------------------------------------------------------
// Native network testing / recovery sections (anovex-specific extensions).
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TestingOptions {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_test_interval")]
    pub interval: DurationValue,
    #[serde(default = "default_test_timeout")]
    pub timeout: DurationValue,
    #[serde(default = "default_test_parallelism")]
    pub parallelism: usize,
    #[serde(default = "default_test_url")]
    pub test_url: String,
    #[serde(default = "default_true")]
    pub test_dns: bool,
    #[serde(default = "default_true")]
    pub test_tcp: bool,
    #[serde(default = "default_true")]
    pub test_tls: bool,
    #[serde(default = "default_true")]
    pub test_http: bool,
    #[serde(default)]
    pub test_quic: bool,
    #[serde(default)]
    pub test_udp: bool,
    #[serde(default)]
    pub test_icmp: bool,
    #[serde(default)]
    pub test_download: bool,
    #[serde(default = "default_history_capacity")]
    pub history_capacity: usize,
    #[serde(default = "default_degraded_rtt")]
    pub degraded_rtt_ms: u64,
    #[serde(default = "default_unhealthy_loss")]
    pub unhealthy_loss_ratio: f64,
}

fn default_test_interval() -> DurationValue {
    DurationValue::from_secs(60)
}
fn default_test_timeout() -> DurationValue {
    DurationValue::from_secs(5)
}
fn default_test_parallelism() -> usize {
    16
}
fn default_test_url() -> String {
    "https://www.gstatic.com/generate_204".into()
}
fn default_history_capacity() -> usize {
    128
}
fn default_degraded_rtt() -> u64 {
    500
}
fn default_unhealthy_loss() -> f64 {
    0.2
}

impl Default for TestingOptions {
    fn default() -> Self {
        Self {
            enabled: false,
            interval: default_test_interval(),
            timeout: default_test_timeout(),
            parallelism: default_test_parallelism(),
            test_url: default_test_url(),
            test_dns: true,
            test_tcp: true,
            test_tls: true,
            test_http: true,
            test_quic: false,
            test_udp: false,
            test_icmp: false,
            test_download: false,
            history_capacity: default_history_capacity(),
            degraded_rtt_ms: default_degraded_rtt(),
            unhealthy_loss_ratio: default_unhealthy_loss(),
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RecoveryOptions {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_max_retries")]
    pub max_retries: u32,
    #[serde(default = "default_retry_interval")]
    pub retry_interval: DurationValue,
    #[serde(default = "default_backoff")]
    pub backoff: String,
    #[serde(default = "default_max_backoff")]
    pub max_backoff: DurationValue,
    #[serde(default = "default_true")]
    pub restore_dns: bool,
    #[serde(default = "default_true")]
    pub restore_routes: bool,
    #[serde(default = "default_true")]
    pub restore_interfaces: bool,
    #[serde(default = "default_cooldown")]
    pub cooldown: DurationValue,
    #[serde(default = "default_breaker_threshold")]
    pub breaker_threshold: u32,
}

fn default_max_retries() -> u32 {
    5
}
fn default_retry_interval() -> DurationValue {
    DurationValue::from_secs(3)
}
fn default_backoff() -> String {
    "exponential".into()
}
fn default_max_backoff() -> DurationValue {
    DurationValue::from_secs(60)
}
fn default_cooldown() -> DurationValue {
    DurationValue::from_secs(10)
}
fn default_breaker_threshold() -> u32 {
    3
}

impl Default for RecoveryOptions {
    fn default() -> Self {
        Self {
            enabled: true,
            max_retries: default_max_retries(),
            retry_interval: default_retry_interval(),
            backoff: default_backoff(),
            max_backoff: default_max_backoff(),
            restore_dns: true,
            restore_routes: true,
            restore_interfaces: true,
            cooldown: default_cooldown(),
            breaker_threshold: default_breaker_threshold(),
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawConfig {
    #[serde(default)]
    log: LogOptions,
    #[serde(default)]
    dns: DnsOptions,
    #[serde(default)]
    inbounds: Vec<Table>,
    #[serde(default)]
    outbounds: Vec<Table>,
    #[serde(default, alias = "routing")]
    route: RouteOptions,
    #[serde(default)]
    experimental: ExperimentalOptions,
    #[serde(default)]
    testing: TestingOptions,
    #[serde(default)]
    recovery: RecoveryOptions,
}

#[derive(Debug, Clone)]
pub struct Config {
    pub log: LogOptions,
    pub dns: DnsOptions,
    pub inbounds: Vec<Inbound>,
    pub outbounds: Vec<Outbound>,
    pub route: RouteOptions,
    pub experimental: ExperimentalOptions,
    pub testing: TestingOptions,
    pub recovery: RecoveryOptions,
    pub raw: Table,
    pub source_path: Option<PathBuf>,
}

impl Config {
    pub fn parse_str(text: &str) -> Result<Self, ConfigError> {
        Self::parse_with_path(text, None)
    }

    /// Parse configuration text that did **not** come from the operator's own file — a converted
    /// subscription, an imported share link, or anything else fetched over the network.
    ///
    /// `${VAR}` expansion is deliberately skipped. A node name, password or URL is attacker
    /// chosen, and expanding it would either leak this process's environment into the profile
    /// file (and then into the WebUI, `/diagnostics` and error strings) or abort the whole
    /// import when the variable happens to be unset.
    pub fn parse_untrusted(text: &str) -> Result<Self, ConfigError> {
        Self::parse_impl(text, None, false)
    }

    pub fn parse_with_path(text: &str, path: Option<PathBuf>) -> Result<Self, ConfigError> {
        Self::parse_impl(text, path, true)
    }

    fn parse_impl(
        text: &str,
        path: Option<PathBuf>,
        expand_env: bool,
    ) -> Result<Self, ConfigError> {
        let mut table: Table = toml::from_str(text).map_err(|e| match &path {
            Some(p) => ConfigError::Parse {
                path: p.clone(),
                message: format_error(e),
            },
            None => ConfigError::Parse {
                path: PathBuf::from("<inline>"),
                message: format_error(e),
            },
        })?;

        if expand_env {
            for (_, v) in table.iter_mut() {
                expand_env_refs(v)?;
            }
            apply_env_overrides(&mut table)?;
        }
        let text_after_env = toml::to_string(&table).map_err(|e| {
            ConfigError::invalid("config", format!("failed to re-encode config: {e}"))
        })?;

        let raw: RawConfig = toml::from_str(&text_after_env).map_err(|e| match &path {
            Some(p) => ConfigError::Parse {
                path: p.clone(),
                message: format_error(e),
            },
            None => ConfigError::Parse {
                path: PathBuf::from("<inline>"),
                message: format_error(e),
            },
        })?;

        let mut inbounds = Vec::with_capacity(raw.inbounds.len());
        for table in raw.inbounds {
            inbounds.push(Inbound::parse(table)?);
        }
        let mut outbounds = Vec::with_capacity(raw.outbounds.len());
        for table in raw.outbounds {
            outbounds.push(Outbound::parse(table)?);
        }

        let mut config = Config {
            log: raw.log,
            dns: raw.dns,
            inbounds,
            outbounds,
            route: raw.route,
            experimental: raw.experimental,
            testing: raw.testing,
            recovery: raw.recovery,
            raw: table,
            source_path: path,
        };
        // Built-in mainstream public DNS (domestic + international) when the config and
        // subscription both leave dns.servers empty. Inject into typed options AND raw TOML
        // so the DNS engine, WebUI and config export all see identical real values.
        crate::dns::ensure_default_public_dns(&mut config.dns, &mut config.raw);
        config.validate()?;
        Ok(config)
    }

    pub fn to_toml_string(&self) -> String {
        toml::to_string_pretty(&self.raw).unwrap_or_else(|e| format!("# serialization failed: {e}"))
    }

    pub fn outbound_tags(&self) -> BTreeSet<&str> {
        self.outbounds.iter().map(|o| o.tag.as_str()).collect()
    }

    pub fn dns_server_tags(&self) -> BTreeSet<&str> {
        self.dns.servers.iter().map(|s| s.tag.as_str()).collect()
    }

    pub fn find_outbound(&self, tag: &str) -> Option<&Outbound> {
        self.outbounds.iter().find(|o| o.tag == tag)
    }
}

fn format_error(e: toml::de::Error) -> String {
    // toml errors already carry line/column information; keep it verbatim.
    e.to_string()
}

/// Applies `ANOVEX_<SECTION>__<FIELD>` environment overrides, e.g. `ANOVEX_log__level=debug`.
/// Section and field names are case-sensitive and must match the TOML keys (lowercase).
///
/// Values are parsed as TOML scalars (bool/int/float) and fall back to strings.
pub fn apply_env_overrides(table: &mut Table) -> Result<(), ConfigError> {
    const PREFIX: &str = "ANOVEX_";
    let mut overrides = Vec::new();
    for (key, value) in std::env::vars() {
        if let Some(path) = key.strip_prefix(PREFIX) {
            if path.is_empty() {
                continue;
            }
            overrides.push((path.to_string(), value));
        }
    }
    overrides.sort_by(|a, b| a.0.cmp(&b.0));
    for (path, value) in overrides {
        let segments: Vec<&str> = path.split("__").collect();
        if segments.len() < 2 {
            // Internal process variables (ANOVEX_CONFIG_PATH / ANOVEX_SUPERVISED /
            // ANOVEX_PROFILE_DIR) share the prefix but are not config overrides.
            continue;
        }
        let parsed = parse_scalar(&value);
        set_path(table, &segments, parsed)
            .map_err(|e| ConfigError::invalid(format!("env {PREFIX}{path}"), e))?;
    }
    Ok(())
}

fn parse_scalar(value: &str) -> Value {
    if let Ok(v) = value.parse::<bool>() {
        return Value::Boolean(v);
    }
    if let Ok(v) = value.parse::<i64>() {
        return Value::Integer(v);
    }
    if let Ok(v) = value.parse::<f64>() {
        return Value::Float(v);
    }
    Value::String(value.to_string())
}

/// Expands `${VAR}` references inside string values (secrets stay out of the config file).
fn expand_env_refs(value: &mut Value) -> Result<(), ConfigError> {
    match value {
        Value::String(s) => {
            if let Some(name) = s.strip_prefix("${").and_then(|r| r.strip_suffix('}')) {
                let resolved = std::env::var(name).map_err(|_| {
                    ConfigError::invalid(
                        "config",
                        format!("environment variable `{name}` is not set"),
                    )
                })?;
                *s = resolved;
            } else if s.contains("${") {
                let mut out = String::with_capacity(s.len());
                let mut rest = s.as_str();
                while let Some(start) = rest.find("${") {
                    out.push_str(&rest[..start]);
                    let after = &rest[start + 2..];
                    let Some(end) = after.find('}') else {
                        return Err(ConfigError::invalid(
                            "config",
                            format!("unterminated env reference in `{s}`"),
                        ));
                    };
                    let name = &after[..end];
                    let resolved = std::env::var(name).map_err(|_| {
                        ConfigError::invalid(
                            "config",
                            format!("environment variable `{name}` is not set"),
                        )
                    })?;
                    out.push_str(&resolved);
                    rest = &after[end + 1..];
                }
                out.push_str(rest);
                *s = out;
            }
            Ok(())
        }
        Value::Table(t) => {
            for (_, v) in t.iter_mut() {
                expand_env_refs(v)?;
            }
            Ok(())
        }
        Value::Array(a) => {
            for v in a.iter_mut() {
                expand_env_refs(v)?;
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

fn set_path(table: &mut Table, segments: &[&str], value: Value) -> Result<(), String> {
    if segments.len() == 1 {
        table.insert(segments[0].to_string(), value);
        return Ok(());
    }
    let key = segments[0];
    let entry = table
        .entry(key.to_string())
        .or_insert_with(|| Value::Table(Table::new()));
    match entry {
        Value::Table(t) => set_path(t, &segments[1..], value),
        other => Err(format!(
            "cannot apply override into `{key}` because it is a {}",
            other.type_str()
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns::default_public_dns_servers;

    #[test]
    fn minimal_config_gets_default_public_dns_everywhere() {
        // A config with no [dns] section at all must still resolve domains out of the box,
        // and the injected servers must be visible in the raw table the WebUI reads.
        let text = r#"
[log]
level = "info"

[[inbounds]]
tag = "mixed-in"
type = "mixed"
listen = "127.0.0.1"
listen_port = 7890

[[outbounds]]
tag = "direct"
type = "direct"
"#;
        let cfg = Config::parse_str(text).unwrap();
        let expected = default_public_dns_servers();
        assert_eq!(cfg.dns.servers.len(), expected.len());
        assert_eq!(cfg.dns.servers[0].tag, expected[0].tag);

        // WebUI / export path: raw TOML carries the same real servers.
        let raw_servers = cfg
            .raw
            .get("dns")
            .and_then(|v| v.as_table())
            .and_then(|t| t.get("servers"))
            .and_then(|v| v.as_array())
            .expect("raw dns.servers");
        assert_eq!(raw_servers.len(), expected.len());
        let raw_tags: Vec<&str> = raw_servers
            .iter()
            .filter_map(|v| v.as_table()?.get("tag")?.as_str())
            .collect();
        assert_eq!(raw_tags[0], expected[0].tag);
        assert!(raw_tags.iter().any(|t| t.contains("-cn-")));
        assert!(raw_tags.iter().any(|t| t.contains("-global-")));
    }

    #[test]
    fn config_with_dns_servers_keeps_own_resolvers_and_gains_defaults() {
        // A configured DNS list must NOT suppress the built-in public resolvers: they are
        // force-injected by tag while the user's own server is preserved verbatim.
        let text = r#"
[dns]
final = "my-dns"

[[dns.servers]]
tag = "my-dns"
address = "https://example.test/dns-query"

[[inbounds]]
tag = "mixed-in"
type = "mixed"
listen = "127.0.0.1"
listen_port = 7890

[[outbounds]]
tag = "direct"
type = "direct"
"#;
        let cfg = Config::parse_str(text).unwrap();
        let my = cfg
            .dns
            .servers
            .iter()
            .find(|s| s.tag == "my-dns")
            .expect("user server kept");
        assert_eq!(
            my.address.as_deref(),
            Some("https://example.test/dns-query")
        );
        for (tag, _) in crate::dns::DEFAULT_PUBLIC_DNS_SERVERS {
            assert!(cfg.dns.servers.iter().any(|s| s.tag == *tag));
        }
        assert!(cfg.dns.servers.iter().any(|s| s.tag.contains("-global-")));
    }

    #[test]
    fn opt_out_keeps_dns_empty() {
        let text = r#"
[dns]
public_dns_fallback = false

[[inbounds]]
tag = "mixed-in"
type = "mixed"
listen = "127.0.0.1"
listen_port = 7890

[[outbounds]]
tag = "direct"
type = "direct"
"#;
        let cfg = Config::parse_str(text).unwrap();
        assert!(cfg.dns.servers.is_empty());
    }
}
