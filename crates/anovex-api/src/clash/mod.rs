//! Clash-compatible control API, extended with the ANOVEX WebUI contract.
//!
//! This module is a presentation layer only: it never implements proxy logic itself. All data
//! comes from the runtime's connection tracker, router and typed configuration. Features that
//! are meaningful only to other cores (e.g. switching between mihomo/sing-box binaries) are
//! reported honestly rather than faked with success responses.

pub mod capabilities;
pub mod lan_dns;
pub mod logbuf;
pub mod net_guard;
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
use std::time::{Duration, Instant, SystemTime};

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
///
/// Sampling is owned by the kernel (one 1s task per process), not by readers: when the rate
/// was derived inside every status/traffic read, the WebSocket tick and REST polls sampled
/// the counters back to back, each seeing a tiny window that was often zero. That aliased the
/// displayed rate to 0.0 B/s and made the history a sawtooth of spikes and flat lines.
pub struct TrafficMeter {
    inner: Mutex<MeterInner>,
    sampler_running: AtomicBool,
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
            sampler_running: AtomicBool::new(false),
        }
    }
}

impl TrafficMeter {
    /// Starts the kernel-side sampler. Idempotent: later calls (or extra routers in tests)
    /// find the flag set and return, so counters are never sampled by two tickers.
    pub fn spawn_sampler(
        self: Arc<Self>,
        connections: Arc<ConnectionTracker>,
        shutdown: CancellationToken,
    ) {
        if self.sampler_running.swap(true, Ordering::SeqCst) {
            return;
        }
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_secs(1));
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tokio::select! {
                    _ = shutdown.cancelled() => break,
                    _ = ticker.tick() => {
                        let (up, down) = connections.totals();
                        self.sample(up, down);
                    }
                }
            }
        });
    }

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

    /// Read-only view; the sampler task is the only writer.
    pub fn snapshot(&self) -> Value {
        let inner = self.inner.lock();
        json!({
            "up": inner.last_up,
            "down": inner.last_down,
            "upRate": inner.up_rate,
            "downRate": inner.down_rate,
            "peakUp": inner.peak_up,
            "peakDown": inner.peak_down,
            "totalUp": inner.last_up,
            "totalDown": inner.last_down,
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
    /// `host:port` of the built-in DNS server (`None` when it is not listening).
    pub dns_listen: Option<String>,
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
    /// Optional host script for transparent proxy rules (`proxy-rules.sh`).
    pub transparent_hook: Option<PathBuf>,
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
    let reverse = state
        .dns
        .as_ref()
        .and_then(|engine| {
            view.metadata
                .destination_ip
                .parse::<std::net::IpAddr>()
                .ok()
                .and_then(|ip| engine.reverse_lookup(ip))
        })
        .unwrap_or_default();
    if !reverse.is_empty() {
        return reverse;
    }
    // No sniffed host and no reverse record: show the destination address
    // instead of an empty label (the table used to render a bare ":443").
    let ip = view.metadata.destination_ip.trim();
    if ip.is_empty() {
        "未知目标".to_string()
    } else {
        ip.to_string()
    }
}

fn outbound_proto_map(state: &ClashState) -> HashMap<String, String> {
    let mut map = HashMap::new();
    if let Some(list) = config_json(state)
        .get("outbounds")
        .and_then(|v| v.as_array())
    {
        for ob in list {
            if let (Some(tag), Some(kind)) = (
                ob.get("tag").and_then(|v| v.as_str()),
                ob.get("type").and_then(|v| v.as_str()),
            ) {
                map.insert(tag.to_string(), kind.to_string());
            }
        }
    }
    map
}

fn proxy_groups(state: &ClashState) -> Value {
    let mut groups = Vec::new();
    let mut nodes = Vec::new();
    let global_now = state.global_selected.read().clone();
    let latencies = state.latency.read().clone();
    let proto_map = outbound_proto_map(state);
    let mut node_groups: HashMap<String, Vec<String>> = HashMap::new();
    let mut node_manual: HashMap<String, bool> = HashMap::new();
    for tag in state.router.tags() {
        if let Some(outbound) = state.router.outbound(&tag) {
            if let Some(info) = outbound.group_info() {
                for m in &info.members {
                    node_groups.entry(m.clone()).or_default().push(tag.clone());
                    if info.selectable {
                        node_manual.insert(m.clone(), true);
                    }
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
            anovex_route::OutboundKind::Proxy => {
                proto_map.get(&tag).map(String::as_str).unwrap_or("proxy")
            }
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
                    "type": proto_map.get(m).map(String::as_str).unwrap_or("proxy"),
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
            let protocol = proto_map.get(&tag).map(String::as_str).unwrap_or(kind);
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
            json!({
                "name": n,
                "type": proto_map.get(n).map(String::as_str).unwrap_or("proxy"),
                "delay": delay,
                "tested": latencies.contains_key(n),
            })
        }).collect::<Vec<_>>(),
    }));

    // Populate each node's `groups`, primary `group`, and `selectable` flag from the
    // groups built above so group tabs filter accurately and clicks target selectors.
    let mut member_groups: HashMap<String, Vec<(String, bool)>> = HashMap::new();
    for g in &groups {
        let gname = g
            .get("name")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let gsel = g
            .get("selectable")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        if let Some(members) = g.get("nodes").and_then(|v| v.as_array()) {
            for m in members {
                if let Some(mname) = m.get("name").and_then(|v| v.as_str()) {
                    member_groups
                        .entry(mname.to_string())
                        .or_default()
                        .push((gname.clone(), gsel));
                }
            }
        }
    }
    for node in &mut nodes {
        let Some(obj) = node.as_object_mut() else {
            continue;
        };
        let nname = obj.get("name").and_then(|v| v.as_str()).unwrap_or("");
        if let Some(gs) = member_groups.get(nname) {
            let group_names: Vec<String> = gs.iter().map(|(g, _)| g.clone()).collect();
            let primary = gs
                .iter()
                .find(|(g, sel)| *sel && g != "GLOBAL")
                .or_else(|| gs.iter().find(|(g, _)| g != "GLOBAL"))
                .or_else(|| gs.first());
            if let Some((pname, psel)) = primary {
                obj.insert("group".into(), json!(pname));
                obj.insert("selectable".into(), json!(*psel));
            }
            obj.insert("groups".into(), json!(group_names));
        }
    }

    json!({
        "running": true,
        "mode": state.mode.read().clone(),
        "groups": groups,
        "nodes": nodes,
    })
}

fn traffic_snapshot(state: &ClashState) -> Value {
    state.traffic.snapshot()
}

fn meminfo_bytes(field: &str) -> Option<u64> {
    let text = std::fs::read_to_string("/proc/meminfo").ok()?;
    let line = text
        .lines()
        .find(|line| line.split(':').next() == Some(field))?;
    let kb: u64 = line.split_whitespace().nth(1)?.parse().ok()?;
    Some(kb * 1024)
}

/// Process memory + machine memory in one snapshot.
///
/// ANOVEX is a single process (the "core" is a task inside it), so the old
/// `app`/`core` split always reported the same RSS twice. The card now shows
/// what actually matters on a router — system pressure — and keeps the process
/// RSS as a secondary figure.
fn memory_snapshot() -> Value {
    let (rss, vsz) = std::fs::read_to_string("/proc/self/statm")
        .ok()
        .map(|s| {
            let mut it = s.split_whitespace();
            let size = it.next().and_then(|v| v.parse::<u64>().ok()).unwrap_or(0);
            let resident = it.next().and_then(|v| v.parse::<u64>().ok()).unwrap_or(0);
            (resident * 4096, size * 4096)
        })
        .unwrap_or((0, 0));
    let threads = std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| {
            s.lines().find(|l| l.starts_with("Threads:")).and_then(|l| {
                l.split_whitespace()
                    .nth(1)
                    .and_then(|v| v.parse::<u64>().ok())
            })
        })
        .unwrap_or(1);

    let total = meminfo_bytes("MemTotal").unwrap_or(0);
    let free = meminfo_bytes("MemFree").unwrap_or(0);
    let buffers = meminfo_bytes("Buffers").unwrap_or(0);
    let cached = meminfo_bytes("Cached").unwrap_or(0);
    let available = meminfo_bytes("MemAvailable")
        .unwrap_or_else(|| free.saturating_add(buffers).saturating_add(cached));
    let swap_total = meminfo_bytes("SwapTotal").unwrap_or(0);
    let swap_free = meminfo_bytes("SwapFree").unwrap_or(0);
    let used = total.saturating_sub(available);
    let used_percent = if total > 0 {
        ((used as f64) * 1000.0 / (total as f64)).round() / 10.0
    } else {
        0.0
    };

    json!({
        "rss": rss,
        // Kept for older clients that still read the split; the core lives in
        // this process, so attributing memory to it would double count.
        "app": rss,
        "core": 0,
        "process": {"rss": rss, "vsz": vsz, "threads": threads},
        "system": {
            "total": total,
            "used": used,
            "available": available,
            "free": free,
            "buffers": buffers,
            "cached": cached,
            "swapTotal": swap_total,
            "swapUsed": swap_total.saturating_sub(swap_free),
            "usedPercent": used_percent,
        },
    })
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
#[allow(dead_code)]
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
#[allow(dead_code)]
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
    let psn_list = dns_addresses(&psn);
    let psn_source = if psn_list.is_empty() {
        "default"
    } else {
        "subscription"
    };
    let effective_psn: Vec<String> = if psn_list.is_empty() {
        anovex_option::dns::DEFAULT_PROXY_SERVER_NAMESERVER
            .iter()
            .map(|s| (*s).to_string())
            .collect()
    } else {
        psn_list.clone()
    };

    let mut tag_addr: HashMap<String, String> = HashMap::new();
    let mut fallback_list: Vec<String> = Vec::new();
    let mut direct_list: Vec<String> = Vec::new();
    for s in &servers {
        let tag = s.get("tag").and_then(|v| v.as_str()).unwrap_or("");
        let addr = s.get("address").and_then(|v| v.as_str()).unwrap_or("");
        if !tag.is_empty() && !addr.is_empty() {
            tag_addr.insert(tag.to_string(), addr.to_string());
            if (tag.starts_with("fb") || tag.contains("fallback"))
                && !fallback_list.iter().any(|a| a == addr)
            {
                fallback_list.push(addr.to_string());
            } else if (tag.starts_with("direct") || tag.contains("cn"))
                && !direct_list.iter().any(|a| a == addr)
            {
                direct_list.push(addr.to_string());
            }
        }
    }
    let mut policy_map = serde_json::Map::new();
    if let Some(rules) = dns.get("rules").and_then(|v| v.as_array()) {
        for r in rules {
            let srv = r.get("server").and_then(|v| v.as_str()).unwrap_or("");
            if srv.is_empty() || srv == "fakeip" {
                continue;
            }
            let addr = tag_addr
                .get(srv)
                .cloned()
                .unwrap_or_else(|| srv.to_string());
            if let Some(geosite) = r.get("geosite").and_then(|v| v.as_array()) {
                for g in geosite {
                    if let Some(gs) = g.as_str() {
                        if gs == "geosite:cn"
                            && !direct_list.contains(&addr)
                            && addr != "anovex-cn-dns"
                        {
                            direct_list.push(addr.clone());
                        }
                        policy_map.insert(gs.to_string(), json!([addr]));
                    }
                }
            }
            for field in ["domain", "domain_suffix", "domain_keyword"] {
                if let Some(items) = r.get(field).and_then(|v| v.as_array()) {
                    for item in items {
                        if let Some(pat) = item.as_str() {
                            let key = if field == "domain_suffix" && !pat.starts_with("+.") {
                                format!("+.{pat}")
                            } else {
                                pat.to_string()
                            };
                            policy_map.insert(key, json!([addr]));
                        }
                    }
                }
            }
        }
    }

    // Effective listener: the runtime records where the built-in server actually bound.
    // `listen_port` in the file may be absent (auto-listen) while the server is up, and a
    // configured port says nothing about whether the bind succeeded — report the truth.
    let configured_port = dns.get("listen_port").and_then(|v| v.as_u64());
    let configured_listen = dns.get("listen").and_then(|v| v.as_str());
    let (listen_host, listen_port, listening) = match state
        .dns_listen
        .as_deref()
        .and_then(|addr| addr.rsplit_once(':'))
    {
        Some((host, port)) => (host.to_string(), port.parse::<u64>().ok(), true),
        None => (
            configured_listen.unwrap_or("").to_string(),
            configured_port,
            false,
        ),
    };
    let fakeip_range = servers
        .iter()
        .find(|s| s.get("type").and_then(|v| v.as_str()) == Some("fakeip"))
        .and_then(|s| s.get("inet4_range").and_then(|v| v.as_str()))
        .unwrap_or("");
    let enhanced_mode = if fakeip_range.is_empty() {
        "redir-host"
    } else {
        "fake-ip"
    };
    let disable_ipv6 = dns
        .get("disable_ipv6")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let auto_listen = dns
        .get("auto_listen")
        .and_then(|v| v.as_bool())
        .unwrap_or(true);
    // Main upstreams shown in the WebUI "nameserver" box: everything that is not a
    // dedicated direct/fallback entry, de-duplicated by address so saving the page does not
    // multiply the same DoH URL into several tags.
    let mut nameserver_list: Vec<String> = Vec::new();
    for s in &servers {
        let tag = s.get("tag").and_then(|v| v.as_str()).unwrap_or("");
        let addr = s.get("address").and_then(|v| v.as_str()).unwrap_or("");
        if addr.is_empty() {
            continue;
        }
        if tag.starts_with("direct") || tag.starts_with("fb") || tag.contains("fallback") {
            continue;
        }
        if !nameserver_list.iter().any(|a| a == addr) {
            nameserver_list.push(addr.to_string());
        }
    }
    json!({
        // "Enabled" means the engine will serve queries: either the built-in listener is on
        // (auto_listen / explicit port) or a DoH listener is configured. Keeping the server
        // list alone must not read as "enabled" — that is what made the on/off switch lie.
        "enable": auto_listen || listen_port.is_some() || dns.get("doh_listen_port").is_some(),
        "enhanced-mode": enhanced_mode,
        "nameserver": nameserver_list,
        "default-nameserver": [],
        "fake-ip-range": fakeip_range,
        "fake-ip-filter": [],
        "fallback": fallback_list,
        "proxy-server-nameserver": psn_list,
        "effective-proxy-server-nameserver": effective_psn,
        "proxy-server-nameserver-source": psn_source,
        "direct-nameserver": direct_list,
        "ipv6": !disable_ipv6,
        "fallback-filter": {"geoip": false, "geoip-code": "", "ipcidr": [], "domain": []},
        "nameserver-policy": Value::Object(policy_map),
        "listen": listen_host,
        "listen_port": listen_port,
        "listening": listening,
        "auto_listen": auto_listen,
    })
}

/// How long a probed local address stays cached. The address changes when the WAN interface
/// comes up with a new lease (the very `InterfaceChanged` condition the recovery engine handles),
/// so a process-lifetime `OnceLock` kept reporting a stale IP forever.
const LOCAL_IP_TTL: Duration = Duration::from_secs(30);

fn probe_local_ip() -> String {
    std::net::UdpSocket::bind("0.0.0.0:0")
        .and_then(|sock| {
            sock.connect("8.8.8.8:80")?;
            sock.local_addr()
        })
        .map(|addr| addr.ip().to_string())
        .unwrap_or_default()
}

/// Returns the cached local address, re-probing once the TTL has elapsed. A failed probe is not
/// cached (an empty string would otherwise stick around for the whole TTL after the interface
/// is still coming up).
fn cached_local_ip(
    cache: &parking_lot::Mutex<Option<(Instant, String)>>,
    now: Instant,
    ttl: Duration,
    probe: impl FnOnce() -> String,
) -> String {
    let mut guard = cache.lock();
    if let Some((at, ip)) = guard.as_ref() {
        if !ip.is_empty() && now.saturating_duration_since(*at) < ttl {
            return ip.clone();
        }
    }
    let ip = probe();
    if ip.is_empty() {
        *guard = None;
    } else {
        *guard = Some((now, ip.clone()));
    }
    ip
}

pub(crate) fn local_ip() -> String {
    static CACHE: std::sync::OnceLock<parking_lot::Mutex<Option<(Instant, String)>>> =
        std::sync::OnceLock::new();
    let cache = CACHE.get_or_init(|| parking_lot::Mutex::new(None));
    cached_local_ip(cache, Instant::now(), LOCAL_IP_TTL, probe_local_ip)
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
        .unwrap_or_else(|| "userspace".to_string())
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

pub(crate) fn dns_mode(state: &ClashState) -> String {
    let cfg = config_json(state);
    let has_fakeip = cfg
        .get("dns")
        .and_then(|d| d.get("servers"))
        .and_then(|v| v.as_array())
        .map(|list| {
            list.iter()
                .any(|s| s.get("type").and_then(|v| v.as_str()) == Some("fakeip"))
        })
        .unwrap_or(false);
    if has_fakeip {
        "fake-ip".to_string()
    } else {
        "redir-host".to_string()
    }
}

pub(crate) fn ipv6_enabled(state: &ClashState) -> bool {
    let cfg = config_json(state);
    !cfg.get("dns")
        .and_then(|d| d.get("disable_ipv6"))
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
}

pub(crate) fn ipv6_mode(state: &ClashState) -> &'static str {
    let cfg = config_json(state);
    if let Some(rules) = cfg
        .get("route")
        .and_then(|r| r.get("rules"))
        .and_then(|v| v.as_array())
    {
        for rule in rules {
            let is_v6_all = rule
                .get("ip_cidr")
                .and_then(|v| v.as_array())
                .is_some_and(|arr| arr.len() == 1 && arr[0].as_str() == Some("::/0"));
            if is_v6_all {
                return match rule.get("outbound").and_then(|v| v.as_str()) {
                    Some("reject") => "off",
                    Some("direct") => "direct",
                    _ => "proxy",
                };
            }
        }
    }
    if ipv6_enabled(state) {
        "proxy"
    } else {
        "off"
    }
}

pub(crate) fn quic_mode(state: &ClashState) -> &'static str {
    let cfg = config_json(state);
    if let Some(rules) = cfg
        .get("route")
        .and_then(|r| r.get("rules"))
        .and_then(|v| v.as_array())
    {
        for rule in rules {
            let is_quic = rule
                .get("protocol")
                .and_then(|v| v.as_array())
                .is_some_and(|arr| arr.len() == 1 && arr[0].as_str() == Some("quic"));
            if is_quic {
                return match rule.get("outbound").and_then(|v| v.as_str()) {
                    Some("reject") => "reject",
                    Some("direct") => "bypass",
                    _ => "proxy",
                };
            }
        }
    }
    "proxy"
}

pub(crate) fn firewall_backend() -> &'static str {
    if std::path::Path::new("/sbin/fw4").exists() {
        "fw4"
    } else if std::path::Path::new("/usr/sbin/nft").exists()
        || std::path::Path::new("/sbin/nft").exists()
    {
        "nftables"
    } else {
        ""
    }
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
        "dnsListen": state.dns_listen.clone().unwrap_or_default(),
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
        "systemProxy": state.transparent_mode.read().as_str() != "off",
        "proxyEnabled": state.transparent_mode.read().as_str() != "off",
        "transparentMode": state.transparent_mode.read().clone(),
        "tun": has_tun(state),
        "allowLan": allow_lan(state),
        "allowInsecure": allow_insecure(state),
        "ipv6": ipv6_enabled(state),
        "logLevel": log_level(state),
        "coreType": "anovex",
        "coreVersion": VERSION,
        "dnsMode": dns_mode(state),
        "tunStack": tun_stack(state),
        "firewallBackend": firewall_backend(),
        "proxyMode": mode,
        "ipv6Mode": ipv6_mode(state),
        "quic": quic_mode(state),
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
                "dest": v.metadata.destination_ip,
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
    let ipv6 = ipv6_enabled(state);
    json!({
        "mode": mode,
        "proxyMode": state.transparent_mode.read().clone(),
        "ipv6Mode": ipv6_mode(state),
        "quic": quic_mode(state),
        "mixedPort": state.mixed_port,
        "socksPort": state.socks_port,
        "dnsListen": state.dns_listen.clone().unwrap_or_default(),
        "httpPort": state.http_port,
        "logLevel": log_level(state),
        "allowLan": allow_lan(state),
        "allowInsecure": allow_insecure(state),
        "ipv6": ipv6,
        "tun": has_tun(state) || state.transparent_mode.read().as_str() == "tun",
        "tunStack": tun_stack(state),
        "firewallBackend": firewall_backend(),
        "coreType": "anovex",
        "dnsMode": dns_mode(state),
        "dns": ui_dns(state),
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

async fn dns_lan(State(s): State<Arc<ClashState>>, headers: HeaderMap) -> Response {
    if !s.authorized_rest(&headers) {
        return deny();
    }
    Json(lan_dns::status(s.dns_listen.as_deref()).await).into_response()
}

async fn dns_lan_set(
    State(s): State<Arc<ClashState>>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    if !s.authorized_rest(&headers) {
        return deny();
    }
    let enable = body
        .get("enabled")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    match lan_dns::apply(s.dns_listen.as_deref(), enable).await {
        Ok(state) => Json(state).into_response(),
        Err(error) => (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": error, "supported": lan_dns::status(s.dns_listen.as_deref()).await})),
        )
            .into_response(),
    }
}

async fn dns_queries(State(s): State<Arc<ClashState>>, headers: HeaderMap) -> Response {
    if !s.authorized_rest(&headers) {
        return deny();
    }
    let Some(dns) = s.dns.clone() else {
        return unsupported("dns queries (no DNS engine configured)");
    };
    let recent = dns.audit_recent(100);
    // The audit ring only knows the upstream *tag*; the query log wants the address too, so
    // resolve tags against the live config once per request.
    let cfg = config_json(&s);
    let mut upstream_addr: HashMap<String, String> = HashMap::new();
    if let Some(servers) = cfg
        .get("dns")
        .and_then(|d| d.get("servers"))
        .and_then(|v| v.as_array())
    {
        for server in servers {
            if let (Some(tag), Some(address)) = (
                server.get("tag").and_then(|v| v.as_str()),
                server.get("address").and_then(|v| v.as_str()),
            ) {
                upstream_addr.insert(tag.to_string(), address.to_string());
            }
        }
    }
    // Shape matches the WebUI query-log view: time/domain/qtype/origin(=upstream tag)/
    // result/source/elapsed/cached. Client IPs are intentionally not exposed.
    let queries: Vec<serde_json::Value> = recent
        .iter()
        .map(|rec| {
            let result = if rec.failure {
                "查询失败".to_string()
            } else if rec.answers.is_empty() {
                match (rec.rcode, rec.answer_count) {
                    // Non-address answers (MX/TXT/NS/SRV…) have no IP summary, but the reply
                    // is not empty — say so instead of reporting NODATA.
                    (0, n) if n > 0 => format!("{n} 条记录"),
                    (0, _) => "无记录".to_string(),
                    (3, _) => "NXDOMAIN".to_string(),
                    (other, _) => format!("rcode {other}"),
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
                "source": upstream_addr.get(&rec.upstream).cloned().unwrap_or_default(),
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
    Json(webui_ext::current_proxy_status(&s).await).into_response()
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

async fn logs_raw(State(s): State<Arc<ClashState>>, headers: HeaderMap) -> Response {
    if !s.authorized_rest(&headers) {
        return deny();
    }
    (
        [
            (
                axum::http::header::CONTENT_TYPE,
                "text/plain; charset=utf-8",
            ),
            (
                axum::http::header::CONTENT_DISPOSITION,
                "attachment; filename=\"anovex.log\"",
            ),
        ],
        logbuf::raw_text(),
    )
        .into_response()
}

async fn logs_clear(State(s): State<Arc<ClashState>>, headers: HeaderMap) -> Response {
    if !s.authorized_rest(&headers) {
        return deny();
    }
    logbuf::clear();
    Json(json!({"ok": true})).into_response()
}

async fn tasks(State(s): State<Arc<ClashState>>, headers: HeaderMap) -> Response {
    if !s.authorized_rest(&headers) {
        return deny();
    }
    let tasks: Vec<Value> = s.tasks.list().iter().map(|task| task.to_json()).collect();
    Json(json!({"tasks": tasks})).into_response()
}

async fn task_get(
    State(s): State<Arc<ClashState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    if !s.authorized_rest(&headers) {
        return deny();
    }
    match s.tasks.get(&id) {
        Some(task) => Json(task.to_json()).into_response(),
        None => (StatusCode::NOT_FOUND, Json(json!({"error": "任务不存在"}))).into_response(),
    }
}

async fn ws_stats(State(s): State<Arc<ClashState>>, headers: HeaderMap) -> Response {
    if !s.authorized_rest(&headers) {
        return deny();
    }
    Json(ws::stats()).into_response()
}

async fn hello() -> Response {
    Json(json!({"hello": "clash", "core": "anovex"})).into_response()
}

/// Builds the complete Clash WebUI router, mounted under `/anovex/api` by the caller.
pub fn router(state: Arc<ClashState>) -> AxumRouter {
    if tokio::runtime::Handle::try_current().is_ok() {
        Arc::clone(&state.traffic)
            .spawn_sampler(Arc::clone(&state.connections), state.shutdown.clone());
        webui_ext::spawn_profile_scheduler(Arc::clone(&state));
        webui_ext::spawn_restore_transparent_mode(&state);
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
        .route("/logs/raw", get(logs_raw))
        .route("/logs/clear", post(logs_clear))
        .route("/tasks", get(tasks))
        .route("/tasks/{id}", get(task_get))
        .route("/ws/stats", get(ws_stats))
        .route("/dns/config", get(dns_config))
        .route("/dns/resolve", get(dns_resolve))
        .route("/dns/flush", post(dns_flush))
        .route("/dns/lan", get(dns_lan).post(dns_lan_set))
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
    use super::{ConnectionTracker, TrafficMeter};
    use serde_json::json;
    use std::sync::Arc;
    use std::time::Duration;

    /// The kernel sampler is the only writer: a read must never re-sample the counters.
    /// Without the background task the rate would stay 0 between reader-driven samples,
    /// which is what made the dashboard show `0.0 B/s` while traffic was flowing.
    #[tokio::test]
    async fn background_sampler_computes_rate_without_status_reads() {
        let tracker = Arc::new(ConnectionTracker::default());
        let meter = Arc::new(TrafficMeter::default());
        let shutdown = tokio_util::sync::CancellationToken::new();
        Arc::clone(&meter).spawn_sampler(Arc::clone(&tracker), shutdown.clone());

        // First tick samples immediately, the next one lands after one second.
        tracker.add_down(2_000);
        tokio::time::sleep(Duration::from_millis(1_500)).await;
        let snap = meter.snapshot();
        assert!(
            snap["peakDown"].as_u64().unwrap_or(0) > 0,
            "background sampler must observe traffic without status reads: {snap}"
        );
        assert!(
            snap["totalDown"].as_u64().unwrap_or(0) >= 2_000,
            "totals must come from the sampler: {snap}"
        );

        // Reads are pure: they neither change the rate nor append history.
        let before = meter.snapshot();
        let again = meter.snapshot();
        assert_eq!(before, again);
        shutdown.cancel();
    }

    /// A secret rotated through `/auth/refresh` must be written to disk with owner-only
    /// permissions so a supervisor restart does not drop the key the operator is now using.
    #[test]
    fn auth_rotate_persists_secret_with_owner_only_permissions() {
        let dir = std::env::temp_dir().join(format!(
            "anovex-auth-secret-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("anovex-api.secret");
        let auth = crate::clash::system::AuthManager::new("initial-secret".into())
            .with_persist_path(Some(path.clone()));
        assert!(auth.check("initial-secret"));
        let rotated = auth.rotate();
        assert!(auth.check(&rotated));
        assert!(!auth.check("initial-secret"));
        assert_eq!(rotated.len(), 32);
        let stored = std::fs::read_to_string(&path).expect("secret file written");
        assert_eq!(stored.trim(), rotated);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "secret file must not be group/world readable");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A WAN address change must be visible without restarting the process: the cached local
    /// IP expires after its TTL instead of staying pinned in a `OnceLock` for the process lifetime.
    #[test]
    fn local_ip_cache_refreshes_after_ttl_and_does_not_cache_failures() {
        let cache = parking_lot::Mutex::new(None);
        let t0 = std::time::Instant::now();
        let ttl = std::time::Duration::from_secs(30);
        let probes = std::cell::Cell::new(0usize);
        let probe = |ip: &'static str| {
            probes.set(probes.get() + 1);
            ip.to_string()
        };
        let first = super::cached_local_ip(&cache, t0, ttl, || probe("10.0.0.1"));
        assert_eq!(first, "10.0.0.1");
        // Within the TTL the cached value is returned without probing again.
        let second =
            super::cached_local_ip(&cache, t0 + std::time::Duration::from_secs(10), ttl, || {
                probe("10.0.0.2")
            });
        assert_eq!(second, "10.0.0.1");
        assert_eq!(probes.get(), 1);
        // After the TTL the probe runs again and the new address is reported.
        let third =
            super::cached_local_ip(&cache, t0 + std::time::Duration::from_secs(31), ttl, || {
                probe("10.0.0.2")
            });
        assert_eq!(third, "10.0.0.2");
        assert_eq!(probes.get(), 2);
        // A failed probe (empty address) is not cached, so the next call retries immediately.
        // Advance past the TTL of the previous cached entry first.
        let t_fail = t0 + std::time::Duration::from_secs(62);
        let failed = super::cached_local_ip(&cache, t_fail, ttl, || probe(""));
        assert_eq!(failed, "");
        let retried = super::cached_local_ip(&cache, t_fail, ttl, || probe("10.0.0.3"));
        assert_eq!(retried, "10.0.0.3");
        assert_eq!(probes.get(), 4);
    }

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
