//! Clash-compatible control API, extended with the FlClash WebUI contract.
//!
//! This module is a presentation layer only: it never implements proxy logic itself. All data
//! comes from the runtime's connection tracker, router and typed configuration. Features that
//! are meaningful only to other cores (e.g. switching between mihomo/sing-box binaries) are
//! reported honestly rather than faked with success responses.

pub mod system;
pub mod warp;
pub mod ws;

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Instant, SystemTime};

use anovex_common::connection::ConnectionTracker;
use anovex_dns::engine::DnsEngine;
use anovex_dns::router::{DnsQueryMeta, Strategy};
use anovex_route::Router;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router as AxumRouter};
use parking_lot::RwLock;
use serde::Deserialize;
use serde_json::{json, Value};
use tokio_util::sync::CancellationToken;

pub const VERSION: &str = "1.0.0-anovex";

/// Everything the Clash/FlClash endpoints need, assembled once by the runtime.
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
}

impl ClashState {
    pub fn uptime(&self) -> u64 {
        self.started.elapsed().as_secs()
    }

    fn authorized_rest(&self, headers: &HeaderMap) -> bool {
        let token = headers
            .get("x-flclash-secret")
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

fn proxy_groups(state: &ClashState) -> Value {
    let mut groups = Vec::new();
    let mut nodes = Vec::new();
    let default_tag = state.router.default_outbound_tag().unwrap_or_default();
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
                "nodes": info.members.iter().map(|m| json!({"name": m, "delay": 0})).collect::<Vec<_>>(),
            }));
        } else {
            nodes.push(json!({"name": tag, "type": kind, "group": "", "groups": []}));
        }
    }
    // GLOBAL group as Clash dashboards expect.
    let all_names: Vec<String> = state.router.tags();
    groups.push(json!({
        "name": "GLOBAL",
        "type": "select",
        "now": default_tag,
        "timeout": 5000,
        "count": all_names.len(),
        "nodes": all_names.iter().map(|n| json!({"name": n, "delay": 0})).collect::<Vec<_>>(),
    }));
    json!({"groups": groups, "nodes": nodes})
}

fn traffic_snapshot(state: &ClashState) -> Value {
    let (up, down) = state.connections.totals();
    json!({
        "up": up,
        "down": down,
        "upRate": 0,
        "downRate": 0,
        "peakUp": 0,
        "peakDown": 0,
        "totalUp": up,
        "totalDown": down,
        "history": {"up": [], "down": []},
    })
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

fn status_snapshot(state: &ClashState) -> Value {
    let views = state.connections.views();
    json!({
        "running": true,
        "version": VERSION,
        "uptime": state.uptime(),
        "mode": state.mode.read().clone(),
        "authGeneration": state.auth.generation(),
        "traffic": traffic_snapshot(state),
        "memory": memory_snapshot(),
        "stats": {
            "connections": views.len(),
            "requests": 0,
            "dns": 0,
        },
        "mixedPort": state.mixed_port,
        "socksPort": state.socks_port,
        "httpPort": state.http_port,
        "proxyGroups": {
            "count": state.router.tags().len(),
            "groups": proxy_groups(state)["groups"].clone(),
        },
        "apiVersion": 1,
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

async fn connections(State(s): State<Arc<ClashState>>, headers: HeaderMap) -> Response {
    if !s.authorized_rest(&headers) {
        return deny();
    }
    let views = s.connections.views();
    let list: Vec<Value> = views
        .iter()
        .map(|v| {
            json!({
                "id": v.id,
                "host": resolved_host(&s, v),
                "port": v.metadata.destination_port,
                "rule": v.rule,
                "chain": v.chains,
                "source": format!("{}:{}", v.metadata.source_ip, v.metadata.source_port),
                "up": v.upload,
                "down": v.download,
                "startTime": 0,
                "network": v.metadata.network,
                "process": v.metadata.process_path,
                "duration": 0,
                "closed": v.closed,
                "aclAction": system::acl_action_for(&s, v),
            })
        })
        .collect();
    Json(json!({
        "downloadTotal": s.connections.totals().1,
        "uploadTotal": s.connections.totals().0,
        "connections": list,
        "memory": memory_snapshot(),
    }))
    .into_response()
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
        return match s.router.set_default_outbound(&body.name) {
            Ok(()) => Json(json!({"ok": true})).into_response(),
            Err(e) => (
                StatusCode::BAD_REQUEST,
                Json(json!({"ok": false, "error": e.to_string()})),
            )
                .into_response(),
        };
    }
    match s
        .router
        .outbound(&body.group)
        .and_then(|o| o.select_member(&body.name).ok().map(|_| ()))
    {
        Some(()) => Json(json!({"ok": true})).into_response(),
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
    _group: Option<String>,
}

async fn test_delay(
    State(s): State<Arc<ClashState>>,
    headers: HeaderMap,
    Json(body): Json<DelayRequest>,
) -> Response {
    if !s.authorized_rest(&headers) {
        return deny();
    }
    // Delay testing through the proxy requires the real probe engine against the node's own
    // endpoint; that binding lives in the runtime, not in this presentation layer. Report an
    // explicit unsupported status rather than returning a fabricated latency.
    unsupported(&format!("proxy delay test for `{}`", body.name))
}

async fn rules(State(s): State<Arc<ClashState>>, headers: HeaderMap) -> Response {
    if !s.authorized_rest(&headers) {
        return deny();
    }
    // Rule introspection is not exposed by Router yet; report empty with a clear marker rather
    // than inventing rule payloads.
    Json(json!({"rules": [], "supported": false})).into_response()
}

async fn config(State(s): State<Arc<ClashState>>, headers: HeaderMap) -> Response {
    if !s.authorized_rest(&headers) {
        return deny();
    }
    Json(json!({
        "mode": s.mode.read().clone(),
        "mixedPort": s.mixed_port,
        "socksPort": s.socks_port,
        "httpPort": s.http_port,
        "logLevel": "info",
    }))
    .into_response()
}

async fn dns_config(State(s): State<Arc<ClashState>>, headers: HeaderMap) -> Response {
    if !s.authorized_rest(&headers) {
        return deny();
    }
    Json(json!({"running": true, "dns": {"enable": true, "nameserver": []}})).into_response()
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
    Json(json!({
        "enabled": true,
        "rulesActive": true,
        "tun": false,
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
    // Log streaming is not wired into the Clash presentation layer yet; return an empty feed
    // with an explicit marker instead of fabricating log lines.
    Json(json!({"logs": [], "supported": false})).into_response()
}

async fn tasks(State(s): State<Arc<ClashState>>, headers: HeaderMap) -> Response {
    if !s.authorized_rest(&headers) {
        return deny();
    }
    // Background tasks (e.g. subscription updates) are not part of the native TOML model.
    Json(json!({"tasks": []})).into_response()
}

async fn hello() -> Response {
    Json(json!({"hello": "clash", "core": "anovex"})).into_response()
}

/// Builds the complete Clash WebUI router, mounted under `/flclash/api` by the caller.
pub fn router(state: Arc<ClashState>) -> AxumRouter {
    AxumRouter::new()
        .route("/", get(hello))
        .route("/status", get(status))
        .route("/version", get(version))
        .route("/memory", get(memory))
        .route("/proxies", get(proxies))
        .route("/proxies/select", post(select_proxy))
        .route("/proxies/delay", post(test_delay))
        .route("/proxies/group-delay", post(test_delay))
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
