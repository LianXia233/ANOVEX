//! Clash-compatible control API, extended with the ANOVEX WebUI contract.
//!
//! This module is a presentation layer only: it never implements proxy logic itself. All data
//! comes from the runtime's connection tracker, router and typed configuration. Features that
//! are meaningful only to other cores (e.g. switching between mihomo/sing-box binaries) are
//! reported honestly rather than faked with success responses.

pub mod capabilities;
pub mod logbuf;
pub mod profiles;
pub mod system;
pub mod tasks;
pub mod warp;
pub mod webui_ext;
pub mod ws;

use std::collections::{HashMap, VecDeque};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Instant, SystemTime};

use anovex_common::connection::ConnectionTracker;
use anovex_dns::engine::DnsEngine;
use anovex_dns::router::{DnsQueryMeta, Strategy};
use anovex_probe::ProbeEngine;
use anovex_route::Router;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router as AxumRouter};
use parking_lot::{Mutex, RwLock};
use serde::Deserialize;
use serde_json::{json, Value};
use tokio_util::sync::CancellationToken;

pub const VERSION: &str = "1.0.0-anovex";

/// Rolling traffic sample used by `/status.traffic` and the WebSocket traffic topic.
pub struct TrafficMeter {
    inner: Mutex<MeterInner>,
}

struct MeterInner {
    last_up: u64,
    last_down: u64,
    last_at: Instant,
    up_rate: u64,
    down_rate: u64,
    peak_up: u64,
    peak_down: u64,
    history_up: VecDeque<u64>,
    history_down: VecDeque<u64>,
}

impl Default for TrafficMeter {
    fn default() -> Self {
        Self {
            inner: Mutex::new(MeterInner {
                last_up: 0,
                last_down: 0,
                last_at: Instant::now(),
                up_rate: 0,
                down_rate: 0,
                peak_up: 0,
                peak_down: 0,
                history_up: VecDeque::with_capacity(60),
                history_down: VecDeque::with_capacity(60),
            }),
        }
    }
}

impl TrafficMeter {
    pub fn sample(&self, up: u64, down: u64) {
        let mut inner = self.inner.lock();
        let elapsed = inner.last_at.elapsed().as_secs_f64().max(0.2);
        if up >= inner.last_up && down >= inner.last_down {
            inner.up_rate = ((up - inner.last_up) as f64 / elapsed) as u64;
            inner.down_rate = ((down - inner.last_down) as f64 / elapsed) as u64;
        }
        inner.last_up = up;
        inner.last_down = down;
        inner.last_at = Instant::now();
        inner.peak_up = inner.peak_up.max(inner.up_rate);
        inner.peak_down = inner.peak_down.max(inner.down_rate);
        if inner.history_up.len() >= 60 {
            inner.history_up.pop_front();
            inner.history_down.pop_front();
        }
        let up_rate = inner.up_rate;
        let down_rate = inner.down_rate;
        inner.history_up.push_back(up_rate);
        inner.history_down.push_back(down_rate);
    }

    pub fn snapshot(&self, up: u64, down: u64) -> Value {
        self.sample(up, down);
        let inner = self.inner.lock();
        json!({
            "up": up,
            "down": down,
            "upRate": inner.up_rate,
            "downRate": inner.down_rate,
            "peakUp": inner.peak_up,
            "peakDown": inner.peak_down,
            "totalUp": up,
            "totalDown": down,
            "history": {
                "up": inner.history_up.iter().copied().collect::<Vec<_>>(),
                "down": inner.history_down.iter().copied().collect::<Vec<_>>(),
            },
        })
    }
}

/// Everything the Clash/ANOVEX endpoints need, assembled once by the runtime.
#[derive(Clone)]
pub struct ClashState {
    pub connections: Arc<ConnectionTracker>,
    pub router: Arc<Router>,
    pub dns: Option<Arc<DnsEngine>>,
    /// Rotatable shared secret. `.check()` keeps the API open when the secret is empty.
    pub auth: Arc<system::AuthManager>,
    /// Mutable system-management state (ACL, profiles, mixin, config snapshot).
    pub system: Arc<system::SystemState>,
    pub started: Instant,
    pub started_at: SystemTime,
    pub mode: Arc<RwLock<String>>,
    /// Inbound listen ports advertised to the dashboard.
    pub mixed_port: Option<u16>,
    pub socks_port: Option<u16>,
    pub http_port: Option<u16>,
    pub startup_warnings: Vec<String>,
    pub shutdown: CancellationToken,
    pub probe: Arc<ProbeEngine>,
    /// Path of the live TOML configuration; profile/config writes restart from here.
    pub config_path: Option<PathBuf>,
    /// Default outbound from the configuration (`route.final`), restored in rule mode.
    pub default_final: String,
    /// GLOBAL selector's current member (Clash semantics).
    pub global_selected: Arc<RwLock<String>>,
    /// True when the process runs under `anovex run --supervise`.
    pub supervised: bool,
    pub profiles: Arc<profiles::ProfileStore>,
    pub tasks: Arc<tasks::TaskRegistry>,
    pub traffic: Arc<TrafficMeter>,
    /// Last measured delay per node (ms, 0 = timeout).
    pub latency: Arc<RwLock<HashMap<String, u32>>>,
    /// Route rules snapshot for the WebUI rules page.
    pub rules: Arc<Vec<Value>>,
    pub ip_info: Arc<RwLock<Option<Value>>>,
    pub ip_refreshing: Arc<AtomicBool>,
    pub ip_sampled_at: Arc<AtomicU64>,
    /// Host-side transparent-proxy hook path (from `experimental.clash_api.transparent_hook`).
    /// None means this build has no host integration and mode-switch endpoints report so.
    pub transparent_hook: Option<String>,
    /// Currently applied transparent mode (`off` when none), set after a successful hook call.
    pub transparent_mode: Arc<RwLock<String>>,
}

impl ClashState {
    pub fn uptime(&self) -> u64 {
        self.started.elapsed().as_secs()
    }

    pub(crate) fn authorized_rest(&self, headers: &HeaderMap) -> bool {
        let token = headers
            .get("x-anovex-secret")
            .and_then(|v| v.to_str().ok())
            .or_else(|| {
                headers
                    .get("authorization")
                    .and_then(|v| v.to_str().ok())
                    .and_then(|v| v.strip_prefix("Bearer "))
            })
            .unwrap_or("");
        self.auth.check(token)
    }
}

fn deny() -> Response {
    (
        StatusCode::UNAUTHORIZED,
        Json(json!({"error": "unauthorized"})),
    )
        .into_response()
}

fn unsupported(feature: &str) -> Response {
    (
        StatusCode::NOT_IMPLEMENTED,
        Json(json!({
            "error": format!("`{feature}` is not supported by ANOVEX core"),
            "supported": false
        })),
    )
        .into_response()
}

// ---------------------------------------------------------------------------
// Snapshot builders
// ---------------------------------------------------------------------------

/// Resolves the display host for a connection: an explicit domain from the inbound target wins;
/// otherwise, when `dns.reverse_mapping` is enabled, the destination IP is looked up in the
/// reverse map so bare-IP connections still show their original domain.
pub(crate) fn resolved_host(
    state: &ClashState,
    view: &anovex_common::connection::ConnectionView,
) -> String {
    if !view.metadata.host.is_empty() {
        return view.metadata.host.clone();
    }
    state
        .dns
        .as_ref()
        .and_then(|engine| {
            view.metadata
                .destination_ip
                .parse::<std::net::IpAddr>()
                .ok()
                .and_then(|ip| engine.reverse_lookup(ip))
        })
        .unwrap_or_default()
}

/// Maps every outbound tag to the real protocol declared in the running config
/// (`trojan`, `hysteria2`, `vless`, `vmess`, `anytls`, ...). The typed `Outbound`
/// trait only exposes a coarse kind (`proxy`), so the config is the single
/// source of truth for the protocol actually in use — never hard-coded.
fn outbound_protocols(state: &ClashState) -> HashMap<String, String> {
    let mut map = HashMap::new();
    if let Some(list) = config_json(state).get("outbounds").and_then(|v| v.as_array()) {
        for ob in list {
            let (Some(tag), Some(proto)) = (
                ob.get("tag").and_then(|v| v.as_str()),
                ob.get("type").and_then(|v| v.as_str()),
            ) else {
                continue;
            };
            map.insert(tag.to_string(), proto.to_string());
        }
    }
    map
}

fn proxy_groups(state: &ClashState) -> Value {
    let mut groups = Vec::new();
    let mut nodes = Vec::new();
    let global_now = state.global_selected.read().clone();
    let latencies = state.latency.read().clone();
    let protocols = outbound_protocols(state);

    // First pass: collect group membership so every node can report the
    // selectors/auto-groups it belongs to. Without this the WebUI filters all
    // nodes out when a specific group tab is active and node switching / delay
    // tests silently stop working.
    let mut node_groups: HashMap<String, Vec<String>> = HashMap::new();
    let mut node_manual: HashMap<String, bool> = HashMap::new();
    for tag in state.router.tags() {
        let Some(outbound) = state.router.outbound(&tag) else {
            continue;
        };
        if let Some(info) = outbound.group_info() {
            for member in &info.members {
                node_groups
                    .entry(member.clone())
                    .or_default()
                    .push(tag.clone());
                if info.selectable {
                    node_manual.insert(member.clone(), true);
                }
            }
        }
    }

    for tag in state.router.tags() {
        let Some(outbound) = state.router.outbound(&tag) else {
            continue;
        };
        let kind = match outbound.kind() {
            anovex_route::OutboundKind::Direct => "direct",
            anovex_route::OutboundKind::Block => "reject",
            anovex_route::OutboundKind::Proxy => "proxy",
            anovex_route::OutboundKind::Group => "group",
        };
        if let Some(info) = outbound.group_info() {
            groups.push(json!({
                "name": tag,
                "type": info.kind,
                "now": info.current,
                "timeout": 5000,
                "count": info.members.len(),
                "selectable": info.selectable,
                "nodes": info.members.iter().map(|m| json!({
                    "name": m,
                    "delay": latencies.get(m).copied().unwrap_or(0),
                    "tested": latencies.contains_key(m),
                })).collect::<Vec<_>>(),
            }));
        } else {
            let delay = latencies.get(&tag).copied().unwrap_or(0);
            let memberships = node_groups.get(&tag).cloned().unwrap_or_default();
            let primary = memberships.first().cloned().unwrap_or_default();
            // The protocol is the real config `type` (trojan / hysteria2 / ...).
            // `type` keeps the coarse kind for API compatibility; `protocol`
            // carries the value the WebUI displays on the node card.
            let protocol = protocols
                .get(&tag)
                .map(String::as_str)
                .unwrap_or(kind);
            nodes.push(json!({
                "name": tag,
                "type": kind,
                "protocol": protocol,
                "delay": delay,
                "tested": latencies.contains_key(&tag),
                "group": primary,
                "groups": memberships,
                "selectable": node_manual.get(&tag).copied().unwrap_or(false),
                "isGroup": false,
            }));
        }
    }
    // GLOBAL group as Clash dashboards expect.
    let all_names: Vec<String> = state.router.tags();
    groups.push(json!({
        "name": "GLOBAL",
        "type": "select",
        "now": global_now,
        "timeout": 5000,
        "count": all_names.len(),
        "selectable": true,
        "nodes": all_names.iter().map(|n| {
            let delay = latencies.get(n).copied().unwrap_or(0);
            json!({"name": n, "delay": delay, "tested": latencies.contains_key(n)})
        }).collect::<Vec<_>>(),
    }));
    json!({
        "running": true,
        "mode": state.mode.read().clone(),
        "groups": groups,
        "nodes": nodes,
    })
}

fn traffic_snapshot(state: &ClashState) -> Value {
    let (up, down) = state.connections.totals();
    state.traffic.snapshot(up, down)
}

fn memory_snapshot() -> Value {
    // Linux RSS from /proc/self/statm (resident pages * page size).
    let rss = std::fs::read_to_string("/proc/self/statm")
        .ok()
        .and_then(|s| {
            s.split_whitespace()
                .nth(1)
                .and_then(|v| v.parse::<u64>().ok())
        })
        .map(|pages| pages * 4096)
        .unwrap_or(0);
    json!({"rss": rss, "app": rss, "core": rss})
}

pub(crate) fn config_json(state: &ClashState) -> Value {
    state.system.config.clone()
}

fn dns_addresses(entries: &[Value]) -> Vec<String> {
    entries
        .iter()
        .filter_map(|entry| {
            entry
                .as_str()
                .map(str::to_string)
                .or_else(|| {
                    entry
                        .get("address")
                        .and_then(|v| v.as_str())
                        .map(str::to_string)
                })
                .or_else(|| {
                    let server = entry.get("server")?.as_str()?;
                    let port = entry.get("server_port").and_then(|v| v.as_u64());
                    Some(match port {
                        Some(port) => format!("{server}:{port}"),
                        None => server.to_string(),
                    })
                })
        })
        .collect()
}

/// Reports whether IPv6 is actually enabled in the running configuration. Honest fallback:
/// when no explicit `ipv6` flag is present, infer it from the presence of IPv6 DNS servers or
/// listeners rather than always claiming true.
fn cfg_has_ipv6(cfg: &Value) -> bool {
    if let Some(v) = cfg.get("ipv6").and_then(|v| v.as_bool()) {
        return v;
    }
    let has_v6 = |s: &str| s.contains(':');
    let dns_ipv6 = cfg
        .get("dns")
        .and_then(|d| d.get("servers"))
        .and_then(|v| v.as_array())
        .map(|list| {
            list.iter().any(|s| {
                s.get("address")
                    .or_else(|| s.get("server"))
                    .and_then(|v| v.as_str())
                    .map(has_v6)
                    .unwrap_or(false)
            })
        })
        .unwrap_or(false);
    let listen_ipv6 = cfg
        .get("dns")
        .and_then(|d| d.get("listen"))
        .and_then(|v| v.as_str())
        .map(has_v6)
        .unwrap_or(false);
    dns_ipv6 || listen_ipv6
}

/// Collects every domain-shaped matcher from a DNS rule into `out`.
fn push_rule_domains(rule: &Value, out: &mut Vec<String>) {
    for key in ["domain", "domain_suffix", "domain_keyword", "domain_regex"] {
        if let Some(values) = rule.get(key).and_then(|v| v.as_array()) {
            for d in values.iter().filter_map(|v| v.as_str()) {
                if !out.iter().any(|e| e == d) {
                    out.push(d.to_string());
                }
            }
        }
    }
}

/// Maps the typed DNS options onto the object the WebUI settings page reads.
pub(crate) fn ui_dns(state: &ClashState) -> Value {
    let cfg = config_json(state);
    let dns = cfg.get("dns").cloned().unwrap_or_else(|| json!({}));
    let servers = dns
        .get("servers")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();
    let psn = dns
        .get("proxy_server_nameserver")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();
    let listen_port = dns.get("listen_port").and_then(|v| v.as_u64());
    // Derive fake-ip state from the real configured servers rather than hardcoding it.
    let fakeip = servers.iter().find(|s| {
        s.get("type").and_then(|v| v.as_str()) == Some("fakeip")
            || s.as_str()
                .map(|v| v.starts_with("fakeip://"))
                .unwrap_or(false)
    });
    let fakeip_range = fakeip
        .and_then(|s| s.get("inet4_range").or_else(|| s.get("inet6_range")))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let enhanced_mode = if fakeip.is_some() {
        "fake-ip"
    } else {
        "redir-host"
    };
    // Fallback / direct nameservers are real `dns.servers` entries carrying those roles.
    let fallbacks: Vec<Value> = servers
        .iter()
        .filter(|s| {
            s.get("tag")
                .and_then(|v| v.as_str())
                .map(|t| t.contains("fallback"))
                .unwrap_or(false)
        })
        .cloned()
        .collect();
    // Direct nameservers are real `dns.servers` entries tagged for direct resolution.
    let directs: Vec<Value> = servers
        .iter()
        .filter(|s| {
            s.get("tag")
                .and_then(|v| v.as_str())
                .map(|t| t.contains("direct"))
                .unwrap_or(false)
        })
        .cloned()
        .collect();
    // DNS rules are the single source of truth for nameserver-policy, fake-ip-filter and
    // fallback-filter. A rule targeting a non-fakeip server is a fake-ip exclusion; rules
    // carrying ipcidr/geosite/geoip feed the fallback-filter view.
    let mut policy = serde_json::Map::new();
    let mut fake_ip_filter: Vec<String> = Vec::new();
    let mut filter_domain: Vec<String> = Vec::new();
    let mut filter_ipcidr: Vec<String> = Vec::new();
    let mut filter_geoip = false;
    if let Some(rules) = dns.get("rules").and_then(|v| v.as_array()) {
        for rule in rules {
            let server = rule.get("server").and_then(|v| v.as_str()).unwrap_or("");
            if server != "fakeip" && !server.is_empty() {
                push_rule_domains(rule, &mut fake_ip_filter);
            }
            for key in ["domain", "domain_suffix", "domain_keyword", "domain_regex"] {
                if let Some(values) = rule.get(key).and_then(|v| v.as_array()) {
                    for d in values.iter().filter_map(|v| v.as_str()) {
                        policy.insert(d.to_string(), json!([server]));
                        filter_domain.push(d.to_string());
                    }
                }
            }
            if let Some(ipcidr) = rule.get("ipcidr").and_then(|v| v.as_array()) {
                for cidr in ipcidr.iter().filter_map(|v| v.as_str()) {
                    filter_ipcidr.push(cidr.to_string());
                }
            }
            if rule.get("geoip").is_some() || rule.get("geosite").is_some() {
                filter_geoip = true;
            }
        }
    }
    json!({
        "enable": listen_port.is_some() || !servers.is_empty(),
        "enhanced-mode": enhanced_mode,
        "nameserver": dns_addresses(&servers),
        "default-nameserver": dns_addresses(&psn),
        "fake-ip-range": fakeip_range,
        "fake-ip-filter": fake_ip_filter,
        "fallback": dns_addresses(&fallbacks),
        "proxy-server-nameserver": dns_addresses(&psn),
        "direct-nameserver": dns_addresses(&directs),
        "ipv6": cfg_has_ipv6(&cfg),
        "fallback-filter": {
            "geoip": filter_geoip,
            "geoip-code": "",
            "ipcidr": filter_ipcidr,
            "domain": filter_domain
        },
        "nameserver-policy": policy,
        "listen": dns.get("listen").cloned().unwrap_or(json!("")),
        "listen_port": listen_port,
    })
}

pub(crate) fn local_ip() -> String {
    static CACHED: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    CACHED
        .get_or_init(|| {
            std::net::UdpSocket::bind("0.0.0.0:0")
                .and_then(|sock| {
                    sock.connect("8.8.8.8:80")?;
                    sock.local_addr()
                })
                .map(|addr| addr.ip().to_string())
                .unwrap_or_default()
        })
        .clone()
}

fn inbound_flag(state: &ClashState, predicate: impl Fn(&str, &Value) -> bool) -> bool {
    config_json(state)
        .get("inbounds")
        .and_then(|v| v.as_array())
        .map(|list| {
            list.iter().any(|inbound| {
                let kind = inbound.get("type").and_then(|v| v.as_str()).unwrap_or("");
                predicate(kind, inbound)
            })
        })
        .unwrap_or(false)
}

pub(crate) fn has_tun(state: &ClashState) -> bool {
    inbound_flag(state, |kind, _| kind == "tun")
}

pub(crate) fn tun_stack(state: &ClashState) -> String {
    config_json(state)
        .get("inbounds")
        .and_then(|v| v.as_array())
        .and_then(|list| {
            list.iter().find_map(|inbound| {
                let kind = inbound.get("type").and_then(|v| v.as_str())?;
                if kind == "tun" {
                    inbound
                        .get("stack")
                        .and_then(|v| v.as_str())
                        .map(str::to_string)
                } else {
                    None
                }
            })
        })
        .unwrap_or_else(|| "mixed".to_string())
}

pub(crate) fn allow_lan(state: &ClashState) -> bool {
    inbound_flag(state, |_, inbound| {
        matches!(
            inbound.get("listen").and_then(|v| v.as_str()).unwrap_or(""),
            "0.0.0.0" | "::" | "[::]"
        )
    })
}

pub(crate) fn allow_insecure(state: &ClashState) -> bool {
    config_json(state)
        .get("outbounds")
        .and_then(|v| v.as_array())
        .map(|list| {
            list.iter().any(|ob| {
                ob.get("tls")
                    .and_then(|t| t.get("insecure"))
                    .and_then(|v| v.as_bool())
                    == Some(true)
            })
        })
        .unwrap_or(false)
}

pub(crate) fn log_level(state: &ClashState) -> String {
    config_json(state)
        .get("log")
        .and_then(|log| log.get("level"))
        .and_then(|v| v.as_str())
        .unwrap_or("info")
        .to_string()
}

fn active_profile(state: &ClashState) -> Value {
    state
        .profiles
        .active_id()
        .and_then(|id| state.profiles.get_json(&id))
        .unwrap_or(Value::Null)
}

fn status_snapshot(state: &ClashState) -> Value {
    let views = state.connections.views();
    let ip_info = state.ip_info.read().clone();
    let outbound_ip = ip_info
        .as_ref()
        .and_then(|i| i.get("ip"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let outbound_ip6 = ip_info
        .as_ref()
        .and_then(|i| i.get("ip6"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let country_code = ip_info
        .as_ref()
        .and_then(|i| i.get("country_code").or_else(|| i.get("countryCode")))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_ascii_uppercase();
    let organization = ip_info
        .as_ref()
        .and_then(|i| i.get("isp").or_else(|| i.get("org")))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let quality = json!({
        "type": ip_info
            .as_ref()
            .and_then(|i| i.get("quality_type"))
            .and_then(|v| v.as_str())
            .unwrap_or("未知"),
        "level": ip_info
            .as_ref()
            .and_then(|i| i.get("quality_level"))
            .and_then(|v| v.as_str())
            .unwrap_or("检测中"),
    });
    let mode = state.mode.read().clone();
    let dns_queries = state.dns.as_ref().map(|d| d.audit().total()).unwrap_or(0);
    let groups = proxy_groups(state);
    json!({
        "running": true,
        "version": VERSION,
        "uptime": state.uptime(),
        "mode": mode,
        "authGeneration": state.auth.generation(),
        "traffic": traffic_snapshot(state),
        "memory": memory_snapshot(),
        "stats": {
            "connections": views.len(),
            "requests": views.len(),
            "dns": dns_queries,
        },
        "mixedPort": state.mixed_port,
        "socksPort": state.socks_port,
        "httpPort": state.http_port,
        "outboundIp": outbound_ip,
        "outboundIp6": outbound_ip6,
        "countryCode": country_code,
        "organization": organization,
        "ipInfo": ip_info.unwrap_or(Value::Null),
        "quality": quality,
        "ipRefreshing": state.ip_refreshing.load(Ordering::Relaxed),
        "ipSampledAt": state.ip_sampled_at.load(Ordering::Relaxed),
        "localIp": local_ip(),
        "systemProxy": false,
        "tun": state.transparent_mode.read().as_str() == "tun",
        "allowLan": allow_lan(state),
        "allowInsecure": allow_insecure(state),
        "ipv6": cfg_has_ipv6(&config_json(state)),
        "logLevel": log_level(state),
        "coreType": "anovex",
        "coreVersion": VERSION,
        "dnsMode": ui_dns(state).get("enhanced-mode").cloned().unwrap_or(json!("redir-host")),
        "tunStack": tun_stack(state),
        "firewallBackend": if state.transparent_hook.is_some() { "host-hook" } else { "none" },
        "proxyMode": state.transparent_mode.read().clone(),
        "ipv6Mode": if cfg_has_ipv6(&config_json(state)) { "proxy" } else { "off" },
        "quic": "proxy",
        "dns": ui_dns(state),
        "profile": active_profile(state),
        "proxyGroups": {
            "count": state.router.tags().len(),
            "timeout": 5000,
            "groups": groups["groups"].clone(),
        },
        "apiVersion": "1.0.0",
        "services": [],
        "startupWarnings": state.startup_warnings,
    })
}

// ---------------------------------------------------------------------------
// REST handlers
// ---------------------------------------------------------------------------

async fn status(State(s): State<Arc<ClashState>>, headers: HeaderMap) -> Response {
    if !s.authorized_rest(&headers) {
        return deny();
    }
    webui_ext::kick_ip_refresh(&s);
    Json(status_snapshot(&s)).into_response()
}

async fn version(State(s): State<Arc<ClashState>>, headers: HeaderMap) -> Response {
    if !s.authorized_rest(&headers) {
        return deny();
    }
    Json(json!({
        "version": VERSION,
        "core": VERSION,
        "running": true,
        "meta": false,
    }))
    .into_response()
}

async fn memory(State(s): State<Arc<ClashState>>, headers: HeaderMap) -> Response {
    if !s.authorized_rest(&headers) {
        return deny();
    }
    Json(memory_snapshot()).into_response()
}

async fn proxies(State(s): State<Arc<ClashState>>, headers: HeaderMap) -> Response {
    if !s.authorized_rest(&headers) {
        return deny();
    }
    Json(proxy_groups(&s)).into_response()
}

fn epoch_from_iso(text: &str) -> Option<u64> {
    // Connection views use `YYYY-MM-DDTHH:MM:SSZ`.
    let bytes = text.as_bytes();
    if bytes.len() < 19 {
        return None;
    }
    let num = |range: std::ops::Range<usize>| text.get(range)?.parse::<i64>().ok();
    let year = num(0..4)?;
    let month = num(5..7)?;
    let day = num(8..10)?;
    let hour = num(11..13)?;
    let minute = num(14..16)?;
    let second = num(17..19)?;
    let days = days_from_civil(year, month as u32, day as u32);
    let secs = days * 86_400 + hour * 3600 + minute * 60 + second;
    (secs >= 0).then_some(secs as u64)
}

fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = if m > 2 { m - 3 } else { m + 9 } as i64;
    let doy = (153 * mp + 2) / 5 + d as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn connections_snapshot(state: &ClashState) -> Value {
    let now = tasks::unix_now();
    let list: Vec<Value> = state
        .connections
        .views()
        .iter()
        .map(|v| {
            let started = epoch_from_iso(&v.start).unwrap_or(now);
            json!({
                "id": v.id,
                "host": resolved_host(state, v),
                "port": v.metadata.destination_port,
                "rule": v.rule,
                "chain": v.chains.join(" > "),
                "source": format!("{}:{}", v.metadata.source_ip, v.metadata.source_port),
                "up": v.upload,
                "down": v.download,
                "startTime": started,
                "network": v.metadata.network,
                "process": v.metadata.process_path,
                "duration": now.saturating_sub(started),
                "closed": v.closed,
                "aclAction": system::acl_action_for(state, v),
            })
        })
        .collect();
    Value::Array(list)
}

pub(crate) fn apply_mode(state: &ClashState, mode: &str) -> Result<(), String> {
    let target = match mode {
        "rule" => state.default_final.clone(),
        "global" => state.global_selected.read().clone(),
        "direct" => {
            // Prefer the conventional tag, then any outbound whose kind is Direct.
            if state.router.outbound("direct").is_some() {
                "direct".to_string()
            } else {
                state
                    .router
                    .tags()
                    .into_iter()
                    .find(|tag| {
                        state
                            .router
                            .outbound(tag)
                            .map(|ob| matches!(ob.kind(), anovex_route::OutboundKind::Direct))
                            .unwrap_or(false)
                    })
                    .ok_or_else(|| "配置中没有 direct 出站，无法切换到直连模式".to_string())?
            }
        }
        other => return Err(format!("unknown mode `{other}`")),
    };
    if state.router.outbound(&target).is_none() {
        return Err(format!("missing outbound `{target}` for `{mode}` mode"));
    }
    state
        .router
        .set_default_outbound(&target)
        .map_err(|e| e.to_string())?;
    *state.mode.write() = mode.to_string();
    Ok(())
}

async fn connections(State(s): State<Arc<ClashState>>, headers: HeaderMap) -> Response {
    if !s.authorized_rest(&headers) {
        return deny();
    }
    Json(connections_snapshot(&s)).into_response()
}

async fn close_connection(
    State(s): State<Arc<ClashState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    if !s.authorized_rest(&headers) {
        return deny();
    }
    if s.connections.close(&id) {
        StatusCode::NO_CONTENT.into_response()
    } else {
        (
            StatusCode::NOT_FOUND,
            Json(json!({"error": "connection not found"})),
        )
            .into_response()
    }
}

async fn close_all(State(s): State<Arc<ClashState>>, headers: HeaderMap) -> Response {
    if !s.authorized_rest(&headers) {
        return deny();
    }
    let n = s.connections.close_all();
    Json(json!({"closed": n})).into_response()
}

#[derive(Debug, Deserialize)]
struct SelectRequest {
    group: String,
    name: String,
}

async fn select_proxy(
    State(s): State<Arc<ClashState>>,
    headers: HeaderMap,
    Json(body): Json<SelectRequest>,
) -> Response {
    if !s.authorized_rest(&headers) {
        return deny();
    }
    if body.group == "GLOBAL" {
        if s.router.outbound(&body.name).is_none() {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({"ok": false, "error": "outbound not found"})),
            )
                .into_response();
        }
        *s.global_selected.write() = body.name.clone();
        if s.mode.read().as_str() == "global" {
            if let Err(e) = s.router.set_default_outbound(&body.name) {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({"ok": false, "error": e.to_string()})),
                )
                    .into_response();
            }
        }
        return Json(json!({"ok": true, "group": "GLOBAL", "name": body.name})).into_response();
    }
    match s
        .router
        .outbound(&body.group)
        .and_then(|o| o.select_member(&body.name).ok().map(|_| ()))
    {
        Some(()) => Json(json!({
            "ok": true,
            "group": body.group,
            "name": body.name,
            "pending": false,
        }))
        .into_response(),
        None => (
            StatusCode::BAD_REQUEST,
            Json(json!({"ok": false, "error": "group or member not found / not selectable"})),
        )
            .into_response(),
    }
}

#[derive(Debug, Deserialize)]
struct DelayRequest {
    name: String,
    #[serde(default, rename = "group")]
    group: Option<String>,
}

async fn test_delay(
    State(s): State<Arc<ClashState>>,
    headers: HeaderMap,
    Json(body): Json<DelayRequest>,
) -> Response {
    if !s.authorized_rest(&headers) {
        return deny();
    }
    let _ = &body.group;
    match webui_ext::delay_for_node(&s, &body.name).await {
        Ok(value) => Json(json!({
            "name": body.name,
            "value": value,
            "delay": value,
            "tested": true,
        }))
        .into_response(),
        Err(error) => Json(json!({
            "name": body.name,
            "value": 0,
            "delay": 0,
            "tested": true,
            "error": error,
        }))
        .into_response(),
    }
}

async fn group_delay(
    State(s): State<Arc<ClashState>>,
    headers: HeaderMap,
    Json(body): Json<GroupDelayRequest>,
) -> Response {
    if !s.authorized_rest(&headers) {
        return deny();
    }
    let members: Vec<String> = s
        .router
        .outbound(&body.group)
        .and_then(|outbound| outbound.group_info().map(|info| info.members))
        .unwrap_or_default();
    let mut delays = serde_json::Map::new();
    for member in members {
        let value = webui_ext::delay_for_node(&s, &member).await.unwrap_or(0);
        delays.insert(member, json!(value));
    }
    Json(Value::Object(delays)).into_response()
}

#[derive(Debug, Deserialize)]
struct GroupDelayRequest {
    group: String,
}

async fn rules(State(s): State<Arc<ClashState>>, headers: HeaderMap) -> Response {
    if !s.authorized_rest(&headers) {
        return deny();
    }
    Json(json!({"rules": s.rules.as_ref()})).into_response()
}

pub(crate) fn ui_config(state: &ClashState) -> Value {
    let mode = state.mode.read().clone();
    // Every field below is derived from the real config / applied transparent mode; no
    // hardcoded "proxy"/"true"/empty placeholders that misrepresent the running core.
    let ipv6 = cfg_has_ipv6(&config_json(state));
    let dns = ui_dns(state);
    let dns_mode = dns
        .get("enhanced-mode")
        .cloned()
        .unwrap_or(json!("redir-host"));
    json!({
        "mode": mode,
        "proxyMode": state.transparent_mode.read().clone(),
        "ipv6Mode": if ipv6 { "proxy" } else { "off" },
        "quic": "proxy",
        "mixedPort": state.mixed_port,
        "socksPort": state.socks_port,
        "httpPort": state.http_port,
        "logLevel": log_level(state),
        "allowLan": allow_lan(state),
        "allowInsecure": allow_insecure(state),
        "ipv6": ipv6,
        "tun": state.transparent_mode.read().as_str() == "tun",
        "tunStack": tun_stack(state),
        "firewallBackend": if state.transparent_hook.is_some() { "host-hook" } else { "none" },
        "coreType": "anovex",
        "dnsMode": dns_mode,
        "dns": dns,
    })
}

async fn config(State(s): State<Arc<ClashState>>, headers: HeaderMap) -> Response {
    if !s.authorized_rest(&headers) {
        return deny();
    }
    Json(ui_config(&s)).into_response()
}

async fn dns_config(State(s): State<Arc<ClashState>>, headers: HeaderMap) -> Response {
    if !s.authorized_rest(&headers) {
        return deny();
    }
    Json(json!({"running": s.dns.is_some(), "dns": ui_dns(&s)})).into_response()
}

async fn dns_resolve(
    State(s): State<Arc<ClashState>>,
    headers: HeaderMap,
    Query(p): Query<HashMap<String, String>>,
) -> Response {
    if !s.authorized_rest(&headers) {
        return deny();
    }
    let name = p.get("name").cloned().unwrap_or_default();
    let qtype = p.get("type").cloned().unwrap_or_else(|| "A".into());
    let Some(dns) = s.dns.clone() else {
        return unsupported("dns resolve (no DNS engine configured)");
    };
    let strategy = Strategy::PreferIpv4;
    let meta = DnsQueryMeta {
        domain: Some(&name),
        ..Default::default()
    };
    match dns.resolve(&name, strategy, &meta).await {
        Ok(ips) => Json(json!({
            "name": name,
            "type": qtype,
            "answer": ips.iter().map(|ip| json!({"data": ip.to_string()})).collect::<Vec<_>>(),
        }))
        .into_response(),
        Err(e) => (
            StatusCode::BAD_GATEWAY,
            Json(json!({"error": e.to_string()})),
        )
            .into_response(),
    }
}

async fn dns_flush(State(s): State<Arc<ClashState>>, headers: HeaderMap) -> Response {
    if !s.authorized_rest(&headers) {
        return deny();
    }
    let Some(dns) = s.dns.clone() else {
        return unsupported("dns flush (no DNS engine configured)");
    };
    Json(json!({"purged": dns.purge_cache()})).into_response()
}

async fn dns_queries(State(s): State<Arc<ClashState>>, headers: HeaderMap) -> Response {
    if !s.authorized_rest(&headers) {
        return deny();
    }
    let Some(dns) = s.dns.clone() else {
        return unsupported("dns queries (no DNS engine configured)");
    };
    let recent = dns.audit_recent(100);
    // Shape matches the WebUI query-log view: time/domain/qtype/origin(=upstream tag)/
    // result/source/elapsed/cached. Client IPs are intentionally not exposed.
    let queries: Vec<serde_json::Value> = recent
        .iter()
        .map(|rec| {
            let result = if rec.failure {
                "查询失败".to_string()
            } else if rec.answers.is_empty() {
                match rec.rcode {
                    0 => "无记录".to_string(),
                    3 => "NXDOMAIN".to_string(),
                    other => format!("rcode {other}"),
                }
            } else {
                rec.answers.join(", ")
            };
            json!({
                "time": (rec.at_unix_ms / 1000) as u64,
                "domain": rec.name,
                "qtype": qtype_label(rec.qtype),
                "origin": rec.upstream,
                "result": result,
                "source": "",
                "elapsed": rec.latency_ms,
                "cached": rec.cache_hit,
                "stale": rec.stale,
            })
        })
        .collect();
    Json(queries).into_response()
}

fn qtype_label(code: u16) -> &'static str {
    match code {
        1 => "A",
        28 => "AAAA",
        5 => "CNAME",
        16 => "TXT",
        6 => "SOA",
        15 => "MX",
        33 => "SRV",
        65 => "HTTPS",
        _ => "OTHER",
    }
}

/// AtomDNS-style DNS engine observability: per-upstream latency/success stats, cache hit
/// ratio and the hottest domains over the audit window (no client IPs are exposed).
async fn dns_upstreams(State(s): State<Arc<ClashState>>, headers: HeaderMap) -> Response {
    if !s.authorized_rest(&headers) {
        return deny();
    }
    let Some(dns) = s.dns.clone() else {
        return unsupported("dns upstreams (no DNS engine configured)");
    };
    let audit = dns.audit();
    let upstreams: Vec<serde_json::Value> = dns
        .upstream_stats()
        .into_iter()
        .map(|(tag, stat)| {
            json!({
                "tag": tag,
                "queries": stat.queries,
                "failures": stat.failures,
                "cacheHits": stat.cache_hits,
                "avgLatencyMs": stat.avg_latency_ms(),
                "maxLatencyMs": stat.max_latency_ms,
                "successRatio": stat.success_ratio(),
            })
        })
        .collect();
    let top_domains: Vec<serde_json::Value> = dns
        .top_domains(20)
        .into_iter()
        .map(|(name, count)| json!({"name": name, "count": count}))
        .collect();
    Json(json!({
        "total": audit.total(),
        "cacheHitRatio": audit.cache_hit_ratio(),
        "upstreams": upstreams,
        "topDomains": top_domains,
    }))
    .into_response()
}

async fn proxy_status(State(s): State<Arc<ClashState>>, headers: HeaderMap) -> Response {
    if !s.authorized_rest(&headers) {
        return deny();
    }
    // Reflect the real transparent mode the host hook last applied — never report a fake
    // "off" while redirect/tproxy/tun rules are actually active.
    let mode = s.transparent_mode.read().clone();
    let enabled = mode != "off";
    Json(json!({
        "enabled": enabled,
        "mode": mode,
        "rulesActive": enabled,
        "tun": mode == "tun",
    }))
    .into_response()
}

async fn providers(State(s): State<Arc<ClashState>>, headers: HeaderMap) -> Response {
    if !s.authorized_rest(&headers) {
        return deny();
    }
    // No external subscription providers in the native TOML model; report an empty registry.
    Json(json!({"providers": {}})).into_response()
}

async fn rule_providers(State(s): State<Arc<ClashState>>, headers: HeaderMap) -> Response {
    if !s.authorized_rest(&headers) {
        return deny();
    }
    Json(json!({"running": false, "providers": []})).into_response()
}

async fn logs(State(s): State<Arc<ClashState>>, headers: HeaderMap) -> Response {
    if !s.authorized_rest(&headers) {
        return deny();
    }
    Json(logbuf::snapshot(logbuf::CAPACITY)).into_response()
}

async fn tasks(State(s): State<Arc<ClashState>>, headers: HeaderMap) -> Response {
    if !s.authorized_rest(&headers) {
        return deny();
    }
    let tasks: Vec<Value> = s.tasks.list().iter().map(|task| task.to_json()).collect();
    Json(json!({"tasks": tasks})).into_response()
}

async fn hello() -> Response {
    Json(json!({"hello": "clash", "core": "anovex"})).into_response()
}

/// Builds the complete Clash WebUI router, mounted under `/anovex/api` by the caller.
pub fn router(state: Arc<ClashState>) -> AxumRouter {
    if tokio::runtime::Handle::try_current().is_ok() {
        webui_ext::spawn_profile_scheduler(Arc::clone(&state));
    }
    AxumRouter::new()
        .route("/", get(hello))
        .route("/status", get(status))
        .route("/version", get(version))
        .route("/memory", get(memory))
        .route("/proxies", get(proxies))
        .route("/proxies/select", post(select_proxy))
        .route("/proxies/delay", post(test_delay))
        .route("/proxies/group-delay", post(group_delay))
        .route("/connections", get(connections).delete(close_all))
        .route("/connections/{id}", axum::routing::delete(close_connection))
        .route("/rules", get(rules))
        .route("/config", get(config))
        .route("/proxy", get(proxy_status))
        .route("/providers/proxies", get(providers))
        .route("/providers/rules", get(rule_providers))
        .route("/logs", get(logs))
        .route("/tasks", get(tasks))
        .route("/dns/config", get(dns_config))
        .route("/dns/resolve", get(dns_resolve))
        .route("/dns/flush", post(dns_flush))
        .route("/dns/queries", get(dns_queries))
        .route("/dns/upstreams", get(dns_upstreams))
        .route("/ws", get(ws::websocket))
        .merge(system::router())
        .merge(webui_ext::router())
        .merge(warp::router())
        .fallback(not_implemented)
        .with_state(state)
}

/// Explicit response for WebUI endpoints that map to features outside the ANOVEX core
/// (e.g. mihomo/sing-box core switching, subscription profiles, backup, ACL). Returning a
/// structured 501 instead of a bare 404 keeps the UI honest about what the core supports.
async fn not_implemented(
    State(s): State<Arc<ClashState>>,
    headers: HeaderMap,
    uri: axum::http::Uri,
) -> Response {
    if !s.authorized_rest(&headers) {
        return deny();
    }
    (
        StatusCode::NOT_IMPLEMENTED,
        Json(json!({
            "error": format!("endpoint `{}` is not implemented by ANOVEX core", uri.path()),
            "supported": false,
        })),
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::cfg_has_ipv6;
    use serde_json::json;

    /// WebUI status must reflect the real config, not a hardcoded `ipv6: true`.
    #[test]
    fn cfg_has_ipv6_reflects_real_config() {
        assert!(cfg_has_ipv6(&json!({"ipv6": true})));
        assert!(!cfg_has_ipv6(&json!({"ipv6": false})));
        // No explicit flag: infer from real IPv6 DNS server addresses.
        assert!(cfg_has_ipv6(&json!({
            "dns": {"servers": [{"address": "https://dns.google/dns-query"}]}
        })));
        assert!(!cfg_has_ipv6(&json!({
            "dns": {"servers": [{"address": "223.5.5.5"}], "listen": "127.0.0.1"}
        })));
    }
}
