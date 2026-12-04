//! ANOVEX-native extensions required by the embedded WebUI contract.
//!
//! Every handler here is backed by real core state (router, probe engine, profile store, task
//! registry). Features that genuinely do not exist in a single-process core (binary swapping,
//! system-proxy toggling) answer with a structured, non-2xx explanation instead of faking
//! success.

use std::io::{Read, Write};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::process::Command as TokioCommand;

use anovex_dns::tls_client::{client_config, server_name, TlsClientOptions};
use anovex_probe::{ProbeRequest, Target};
use anovex_route::OutboundTarget;
use axum::body::{Body, Bytes};
use axum::extract::{Path, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::{Json, Router as AxumRouter};
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use flate2::Compression;
use serde::Deserialize;
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::{apply_mode, config_json, deny, profiles, tasks, ClashState, VERSION};

const TEST_HOST: &str = "www.gstatic.com";
const TEST_PATH: &str = "/generate_204";
const DEFAULT_UA: &str = "clash-verge/v2.4.2";

fn bad(error: impl Into<String>) -> Response {
    (
        StatusCode::BAD_REQUEST,
        Json(json!({"ok": false, "error": error.into()})),
    )
        .into_response()
}

fn not_supported(feature: &str) -> Response {
    (
        StatusCode::NOT_IMPLEMENTED,
        Json(json!({
            "ok": false,
            "supported": false,
            "error": format!("{feature} 在单进程 ANOVEX 内核中不可用"),
        })),
    )
        .into_response()
}

// ---------------------------------------------------------------------------
// Real node latency through the outbound itself
// ---------------------------------------------------------------------------

fn resolve_probe_target(state: &ClashState, name: &str) -> Option<Arc<dyn anovex_route::Outbound>> {
    let outbound = state.router.outbound(name)?;
    if let Some(info) = outbound.group_info() {
        return state.router.outbound(&info.current);
    }
    Some(outbound)
}

async fn tls_over_outbound(
    outbound: Arc<dyn anovex_route::Outbound>,
    host: &str,
    port: u16,
) -> Result<impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin, String> {
    let target = OutboundTarget::domain(host, port);
    let stream = outbound
        .connect(&target)
        .await
        .map_err(|e| format!("连接失败: {e}"))?;
    let config = client_config(&TlsClientOptions {
        alpn: vec!["http/1.1".into()],
        insecure: false,
        ..Default::default()
    })
    .map_err(|e| format!("TLS 配置失败: {e}"))?;
    let connector = tokio_rustls::TlsConnector::from(config);
    let sni = server_name(host).map_err(|e| format!("SNI 失败: {e}"))?;
    connector
        .connect(sni, stream)
        .await
        .map_err(|e| format!("TLS 握手失败: {e}"))
}

pub async fn delay_for_node(state: &ClashState, name: &str) -> Result<u32, String> {
    let outbound =
        resolve_probe_target(state, name).ok_or_else(|| format!("节点 `{name}` 不存在"))?;
    let start = Instant::now();
    let attempt = async {
        let mut tls = tls_over_outbound(outbound, TEST_HOST, 443).await?;
        tls.write_all(
            format!(
                "GET {TEST_PATH} HTTP/1.1\r\nHost: {TEST_HOST}\r\nUser-Agent: ANOVEX\r\nConnection: close\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .map_err(|e| format!("写入失败: {e}"))?;
        let mut buf = [0u8; 128];
        let n = tls
            .read(&mut buf)
            .await
            .map_err(|e| format!("读取失败: {e}"))?;
        if n == 0 || !buf[..n].starts_with(b"HTTP/") {
            return Err("未收到有效 HTTP 响应".into());
        }
        Ok::<(), String>(())
    };
    let outcome = tokio::time::timeout(Duration::from_secs(6), attempt).await;
    let value = match outcome {
        Ok(Ok(())) => start.elapsed().as_millis().min(u32::MAX as u128) as u32,
        _ => 0,
    };
    state.latency.write().insert(name.to_string(), value);
    if value == 0 {
        Err("测速失败".into())
    } else {
        Ok(value)
    }
}

// ---------------------------------------------------------------------------
// IP info
// ---------------------------------------------------------------------------

async fn ipinfo_refresh(State(s): State<Arc<ClashState>>, headers: HeaderMap) -> Response {
    if !s.authorized_rest(&headers) {
        return deny();
    }
    if s.ip_refreshing
        .swap(true, std::sync::atomic::Ordering::Relaxed)
    {
        return Json(json!({"ok": true, "refreshing": true})).into_response();
    }
    tokio::spawn(refresh_ip_info(s.clone()));
    Json(json!({"ok": true, "refreshing": true})).into_response()
}

/// Fetches the current egress IP profile. Mirrors the reference LuCI backend:
/// Cloudflare `cdn-cgi/trace` first (reports exactly what the egress path sees), then a
/// keyless geo enrichment source, then the plain JSON APIs as fallbacks.
pub async fn refresh_ip_info(state: Arc<ClashState>) {
    use std::sync::atomic::Ordering;

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(8))
        .user_agent("ANOVEX/1.0")
        .build();

    let mut ip4 = String::new();
    let mut ip6 = String::new();
    let mut country = String::new();
    let mut country_code = String::new();
    let mut city = String::new();
    let mut colo = String::new();
    let mut isp = String::new();
    let mut org = String::new();
    let mut asn = String::new();
    let mut proxy = false;
    let mut trace: Vec<Value> = Vec::new();

    if let Ok(client) = &client {
        // 0. Cloudflare trace: fetched through the current default outbound so the dashboard
        // reports the *proxy exit* IP (matching the LuCI takeover semantics), falling back to
        // a direct request when the proxy path fails.
        let trace_text = match trace_via_outbound(state.as_ref()).await {
            Some(text) => Some(text),
            None => fetch_text(client, "https://www.cloudflare.com/cdn-cgi/trace").await,
        };
        if let Some(text) = trace_text {
            for line in text.lines() {
                let mut kv = line.splitn(2, '=');
                let key = kv.next().unwrap_or("").trim();
                let value = kv.next().unwrap_or("").trim();
                if key.is_empty() || value.is_empty() {
                    continue;
                }
                trace.push(json!({"key": key, "value": value}));
                match key {
                    "ip" => {
                        if value.contains(':') {
                            ip6 = value.to_string();
                        } else {
                            ip4 = value.to_string();
                        }
                    }
                    "loc" => country_code = value.to_string(),
                    "colo" => colo = value.to_string(),
                    "warp" => proxy = value != "off",
                    _ => {}
                }
            }
            if !country_code.is_empty() && country.is_empty() {
                country = country_code.clone();
            }
        }

        // 1. IPv4 geo/owner enrichment.
        let geo = if !ip4.is_empty() && ip4 != "0.0.0.0" {
            fetch_json(client, "https://api.ip.sb/geoip").await
        } else {
            fetch_json(client, "https://api-ipv4.ip.sb/geoip").await
        };
        if let Some(geo) = geo {
            fill_geo(
                &geo,
                &mut ip4,
                &mut country,
                &mut country_code,
                &mut city,
                &mut isp,
                &mut org,
                &mut asn,
            );
        }
        if isp.is_empty() && org.is_empty() {
            if let Some(geo) = fetch_json(client, "https://ip.api.skk.moe/cf-geoip").await {
                fill_geo(
                    &geo,
                    &mut ip4,
                    &mut country,
                    &mut country_code,
                    &mut city,
                    &mut isp,
                    &mut org,
                    &mut asn,
                );
            }
        }

        // 2. Last-resort IPv4 JSON APIs.
        if ip4.is_empty() {
            for url in ["https://ipapi.co/json/", "http://ip-api.com/json/"] {
                if let Some(value) = fetch_json(client, url).await {
                    fill_geo(
                        &value,
                        &mut ip4,
                        &mut country,
                        &mut country_code,
                        &mut city,
                        &mut isp,
                        &mut org,
                        &mut asn,
                    );
                    if !ip4.is_empty() {
                        break;
                    }
                }
            }
        }
    }

    let owner = if !org.is_empty() {
        org.as_str()
    } else {
        isp.as_str()
    };
    let hosting = is_hosting(owner);
    let quality_type = if hosting {
        "机房/IDC"
    } else if !owner.is_empty() {
        "住宅"
    } else {
        "未知"
    };
    let quality_level = if proxy { "风险:代理" } else { "干净" };

    if !ip4.is_empty() || !ip6.is_empty() {
        // Field names mirror the flclash Rust backend (`countryCode`, `cfTrace`,
        // `mobile`) so the WebUI consumes one canonical shape. The snake_case
        // aliases are kept for older dashboards. Every value comes from the
        // real multi-source probe above — none of it is hard-coded.
        let country_code = country_code.to_ascii_uppercase();
        let info = json!({
            "ip": ip4,
            "ip6": ip6,
            "country": country,
            "countryCode": country_code,
            "country_code": country_code,
            "city": city,
            "colo": colo,
            "isp": isp,
            "org": org,
            "asn": asn,
            "proxy": proxy,
            "hosting": hosting,
            "mobile": !hosting,
            "cfTrace": trace.clone(),
            "cf_trace": trace,
            "quality_type": quality_type,
            "quality_level": quality_level,
        });
        *state.ip_info.write() = Some(info);
        state
            .ip_sampled_at
            .store(tasks::unix_now(), Ordering::Relaxed);
    } else if state.ip_sampled_at.load(Ordering::Relaxed) == 0 {
        // Record the failed attempt so the automatic kick backs off for ten minutes instead
        // of retrying on every status tick; the explicit refresh button still retries now.
        state
            .ip_sampled_at
            .store(tasks::unix_now(), Ordering::Relaxed);
    }
    state.ip_refreshing.store(false, Ordering::Relaxed);
}

/// Fetch `cdn-cgi/trace` through the current default outbound so the reported IP is the proxy
/// exit rather than this machine's WAN address.
async fn trace_via_outbound(state: &ClashState) -> Option<String> {
    let tag = state.router.default_outbound_tag()?;
    let outbound = state.router.outbound(&tag)?;
    let attempt = async {
        let mut tls = tls_over_outbound(outbound, "www.cloudflare.com", 443)
            .await
            .ok()?;
        tls.write_all(
            b"GET /cdn-cgi/trace HTTP/1.1\r\nHost: www.cloudflare.com\r\nUser-Agent: ANOVEX/1.0\r\nConnection: close\r\n\r\n",
        )
        .await
        .ok()?;
        let mut buf = Vec::new();
        let _ = tls.take(64 * 1024).read_to_end(&mut buf).await;
        let text = String::from_utf8_lossy(&buf);
        let body = text.split("\r\n\r\n").nth(1).unwrap_or("").to_string();
        if body.contains("ip=") {
            Some(body)
        } else {
            None
        }
    };
    tokio::time::timeout(Duration::from_secs(7), attempt)
        .await
        .ok()
        .flatten()
}

async fn fetch_text(client: &reqwest::Client, url: &str) -> Option<String> {
    let resp = client.get(url).send().await.ok()?;
    if !resp.status().is_success() {
        return None;
    }
    resp.text().await.ok()
}

async fn fetch_json(client: &reqwest::Client, url: &str) -> Option<Value> {
    serde_json::from_str(&fetch_text(client, url).await?).ok()
}

fn str_field(value: &Value, keys: &[&str]) -> String {
    for key in keys {
        if let Some(found) = value.get(*key) {
            if let Some(text) = found.as_str() {
                if !text.is_empty() {
                    return text.to_string();
                }
            }
            if let Some(number) = found.as_u64() {
                return number.to_string();
            }
        }
    }
    String::new()
}

#[allow(clippy::too_many_arguments)]
fn fill_geo(
    value: &Value,
    ip4: &mut String,
    country: &mut String,
    country_code: &mut String,
    city: &mut String,
    isp: &mut String,
    org: &mut String,
    asn: &mut String,
) {
    if ip4.is_empty() {
        *ip4 = str_field(value, &["ip", "query"]);
    }
    if country.is_empty() {
        *country = str_field(value, &["country", "country_name"]);
    }
    if country_code.is_empty() {
        let code = str_field(value, &["country_code", "countryCode", "country"]);
        if code.len() <= 3 {
            *country_code = code;
        }
    }
    if city.is_empty() {
        *city = str_field(value, &["city", "region"]);
    }
    if isp.is_empty() {
        *isp = str_field(value, &["isp", "organization", "asOrg", "org"]);
    }
    if org.is_empty() {
        *org = str_field(
            value,
            &["asn_organization", "asOrg", "org", "organization", "isp"],
        );
    }
    if asn.is_empty() {
        let raw = str_field(value, &["asn"]);
        if !raw.is_empty() {
            *asn = if raw.to_ascii_lowercase().starts_with("as") {
                raw
            } else {
                format!("AS{raw}")
            };
        }
    }
}

fn is_hosting(owner: &str) -> bool {
    let owner = owner.to_ascii_lowercase();
    const HOSTING: [&str; 14] = [
        "amazon",
        "google",
        "microsoft",
        "digitalocean",
        "ovh",
        "hetzner",
        "vultr",
        "linode",
        "cloud",
        "idc",
        "hosting",
        "server",
        "alibaba",
        "tencent",
    ];
    HOSTING.iter().any(|needle| owner.contains(needle))
}

/// Called from status/WS snapshots: fills IP info on first use and refreshes it when stale.
pub fn kick_ip_refresh(state: &Arc<ClashState>) {
    use std::sync::atomic::Ordering;
    if state.ip_refreshing.load(Ordering::Relaxed) {
        return;
    }
    let sampled = state.ip_sampled_at.load(Ordering::Relaxed);
    let stale = sampled == 0 || tasks::unix_now().saturating_sub(sampled) > 600;
    if !stale {
        return;
    }
    if state.ip_refreshing.swap(true, Ordering::Relaxed) {
        return;
    }
    tokio::spawn(refresh_ip_info(state.clone()));
}

// ---------------------------------------------------------------------------
// Transparent proxy / service control
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct ModeBody {
    mode: String,
}

/// Applies a transparent-proxy mode through the configured host hook. The core itself never
/// touches netfilter/routing; `transparent_hook` is an operator-provided executable invoked as
/// `HOOK <mode>`. This keeps WebUI mode switching real without hardcoding any system behavior.
async fn apply_transparent_hook(s: &ClashState, mode: &str) -> Result<(), String> {
    let hook = s.transparent_hook.as_ref().ok_or_else(|| {
        "未配置 experimental.clash_api.transparent_hook，无法切换透明代理模式".to_string()
    })?;
    if hook.is_empty() {
        return Err("transparent_hook 为空".to_string());
    }
    let output = TokioCommand::new(hook)
        .arg(mode)
        .output()
        .await
        .map_err(|e| format!("执行透明代理钩子 `{hook}` 失败: {e}"))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stdout = String::from_utf8_lossy(&output.stdout);
        return Err(format!(
            "透明代理钩子 `{hook} {mode}` 返回 {}: {} {}",
            output.status,
            stdout.trim(),
            stderr.trim()
        ));
    }
    *s.transparent_mode.write() = mode.to_string();
    Ok(())
}

async fn proxy_mode(
    State(s): State<Arc<ClashState>>,
    headers: HeaderMap,
    Json(body): Json<ModeBody>,
) -> Response {
    if !s.authorized_rest(&headers) {
        return deny();
    }
    let mode = body.mode.as_str();
    if !matches!(mode, "off" | "redirect" | "tproxy" | "tun" | "both") {
        return bad(format!("未知透明代理模式 `{mode}`"));
    }
    if s.transparent_hook.is_none() {
        return (
            StatusCode::NOT_IMPLEMENTED,
            Json(json!({
                "ok": false,
                "supported": false,
                "mode": mode,
                "error": "透明代理需要宿主机钩子：请配置 experimental.clash_api.transparent_hook 指向代理规则脚本",
            })),
        )
            .into_response();
    }
    match apply_transparent_hook(&s, mode).await {
        Ok(()) => Json(json!({
            "ok": true, "supported": true, "mode": mode,
            "applied": true, "current": s.transparent_mode.read().clone(),
        }))
        .into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"ok": false, "supported": true, "mode": mode, "error": e})),
        )
            .into_response(),
    }
}

async fn proxy_action(
    State(s): State<Arc<ClashState>>,
    headers: HeaderMap,
    Path(action): Path<String>,
) -> Response {
    if !s.authorized_rest(&headers) {
        return deny();
    }
    // Map legacy start/stop/restart actions onto the transparent mode hook so the WebUI's
    // existing controls work against the real host integration.
    let current = s.transparent_mode.read().clone();
    let fallback = if current == "off" {
        "redirect".to_string()
    } else {
        current
    };
    let mode: &str = match action.as_str() {
        "stop" => "off",
        "start" | "restart" => &fallback,
        other => return bad(format!("未知透明代理操作 `{other}`")),
    };
    if s.transparent_hook.is_none() {
        return (
            StatusCode::NOT_IMPLEMENTED,
            Json(json!({
                "ok": false, "supported": false, "action": action,
                "error": "透明代理需要宿主机钩子：请配置 experimental.clash_api.transparent_hook",
            })),
        )
            .into_response();
    }
    match apply_transparent_hook(&s, mode).await {
        Ok(()) => Json(json!({
            "ok": true, "supported": true, "action": action,
            "mode": mode, "current": s.transparent_mode.read().clone(),
        }))
        .into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"ok": false, "supported": true, "action": action, "error": e})),
        )
            .into_response(),
    }
}

pub(crate) fn restart_response(state: &ClashState, mut body: Value) -> Response {
    if state.supervised {
        tokio::spawn(async {
            tokio::time::sleep(Duration::from_millis(350)).await;
            std::process::exit(75);
        });
        if let Some(obj) = body.as_object_mut() {
            obj.insert("restarting".into(), json!(true));
        }
    } else if let Some(obj) = body.as_object_mut() {
        obj.insert("restartRequired".into(), json!(true));
        obj.insert(
            "note".into(),
            json!("当前进程未以 --supervise 启动，配置已落盘，重启后生效"),
        );
    }
    Json(body).into_response()
}

async fn service_action(
    State(s): State<Arc<ClashState>>,
    headers: HeaderMap,
    Path(action): Path<String>,
) -> Response {
    if !s.authorized_rest(&headers) {
        return deny();
    }
    match action.as_str() {
        "start" => Json(json!({"ok": true, "running": true})).into_response(),
        "stop" => {
            let shutdown = s.shutdown.clone();
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(250)).await;
                shutdown.cancel();
            });
            Json(json!({"ok": true, "stopping": true})).into_response()
        }
        "restart" => restart_response(&s, json!({"ok": true})),
        other => bad(format!("未知服务操作 `{other}`")),
    }
}

// ---------------------------------------------------------------------------
// ACL (WebUI shape) mapped onto the core ACL registry
// ---------------------------------------------------------------------------

async fn acl_get(State(s): State<Arc<ClashState>>, headers: HeaderMap) -> Response {
    if !s.authorized_rest(&headers) {
        return deny();
    }
    let rules = s.system.acl.read().clone();
    let ips: Vec<String> = rules
        .iter()
        .filter(|rule| rule.matcher == "ip" || rule.matcher == "host")
        .map(|rule| rule.value.clone())
        .collect();
    Json(json!({
        "acl": {
            "mode": "all",
            "ips": ips,
            "macs": [],
            "bypassCidrs": [],
            "bypassPorts": [],
            "localTakeover": super::has_tun(&s),
        },
        "applies": false,
        "supported": false,
        "read_only": true,
        "note": "ANOVEX 内核目前只在建立连接时做路由匹配，没有按客户端 IP/MAC 的准入执行器；本页仅展示只读状态",
        "rules": rules,
    }))
    .into_response()
}

async fn acl_put(State(s): State<Arc<ClashState>>, headers: HeaderMap) -> Response {
    if !s.authorized_rest(&headers) {
        return deny();
    }
    (
        StatusCode::NOT_IMPLEMENTED,
        Json(json!({
            "ok": false,
            "supported": false,
            "error": "按客户端 IP/MAC 的准入策略尚未在路由层执行；为避免静默忽略，保存已被拒绝",
        })),
    )
        .into_response()
}

// ---------------------------------------------------------------------------
// Core / system info
// ---------------------------------------------------------------------------

async fn core_info(State(s): State<Arc<ClashState>>, headers: HeaderMap) -> Response {
    if !s.authorized_rest(&headers) {
        return deny();
    }
    // Single source of truth: the capabilities module is the only place that
    // names the kernel. No `mihomo_installed` / `singbox_installed` fields —
    // the WebUI must never render other cores or claim they are "not installed".
    Json(super::capabilities::identity()).into_response()
}

/// `GET /core/capabilities` — the real ANOVEX capability matrix, derived from
/// the shared capabilities module so REST and WebSocket never drift.
async fn core_capabilities(State(s): State<Arc<ClashState>>, headers: HeaderMap) -> Response {
    if !s.authorized_rest(&headers) {
        return deny();
    }
    let running = config_json(&s).get("experimental").is_some();
    Json(super::capabilities::capabilities(running)).into_response()
}

#[derive(Debug, Deserialize)]
struct CoreBody {
    #[serde(default)]
    core: String,
    #[serde(default)]
    name: String,
}

async fn core_switch(
    State(s): State<Arc<ClashState>>,
    headers: HeaderMap,
    Json(body): Json<CoreBody>,
) -> Response {
    if !s.authorized_rest(&headers) {
        return deny();
    }
    let requested = if body.core.is_empty() {
        body.name
    } else {
        body.core
    };
    if requested == "anovex" {
        Json(json!({"ok": true, "active": "anovex"})).into_response()
    } else {
        bad(format!(
            "`{requested}` 不是 ANOVEX 内置内核；本构建只包含 anovex"
        ))
    }
}

async fn core_update(State(s): State<Arc<ClashState>>, headers: HeaderMap) -> Response {
    if !s.authorized_rest(&headers) {
        return deny();
    }
    not_supported("在线内核更新（请使用 GitHub Release 产物替换二进制）")
}

async fn core_update_status(State(s): State<Arc<ClashState>>, headers: HeaderMap) -> Response {
    if !s.authorized_rest(&headers) {
        return deny();
    }
    Json(json!({
        "state": "idle",
        "log": "",
        "core_type": "anovex",
        "core_version": VERSION,
    }))
    .into_response()
}

async fn system_proxy(State(s): State<Arc<ClashState>>, headers: HeaderMap) -> Response {
    if !s.authorized_rest(&headers) {
        return deny();
    }
    let clash_port = config_json(&s)
        .get("experimental")
        .and_then(|e| e.get("clash_api"))
        .and_then(|c| c.get("external_controller"))
        .and_then(|v| v.as_str())
        .and_then(|addr| addr.rsplit(':').next())
        .and_then(|port| port.parse::<u16>().ok())
        .unwrap_or(9090);
    Json(json!({
        "running": true,
        "backend": "none",
        "tun_name": "",
        "routing_mode": "",
        "ipv6_support": true,
        "read_only": true,
        "source": "anovex",
        "mixed_port": s.mixed_port,
        "clash_api_port": clash_port,
    }))
    .into_response()
}

async fn system_geo(State(s): State<Arc<ClashState>>, headers: HeaderMap) -> Response {
    if !s.authorized_rest(&headers) {
        return deny();
    }
    not_supported("Geo 数据在线更新（规则集在配置中指定，重启后重新拉取）")
}

// ---------------------------------------------------------------------------
// Config validation and patching
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct TextBody {
    #[serde(default)]
    text: String,
}

pub(crate) fn validate_text(text: &str) -> Result<(String, Vec<String>), Vec<String>> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Err(vec!["配置内容为空".into()]);
    }
    let toml_text = if trimmed.starts_with('{') {
        anovex_option::convert::json_to_toml(trimmed)
            .map_err(|e| vec![e])?
            .toml
    } else if trimmed.lines().any(|line| {
        let line = line.trim_start();
        line.starts_with("proxies:")
            || line.starts_with("proxy-groups:")
            || line.starts_with("mixed-port:")
    }) {
        anovex_option::mihomo::mihomo_to_toml(trimmed)
            .map_err(|e| vec![e])?
            .toml
    } else {
        trimmed.to_string()
    };
    match anovex_option::Config::parse_str(&toml_text) {
        Ok(config) => match config.validate() {
            Ok(()) => Ok((toml_text, Vec::new())),
            Err(e) => Err(vec![e.to_string()]),
        },
        Err(e) => Err(vec![e.to_string()]),
    }
}

async fn config_validate(
    State(s): State<Arc<ClashState>>,
    headers: HeaderMap,
    Json(body): Json<TextBody>,
) -> Response {
    if !s.authorized_rest(&headers) {
        return deny();
    }
    let text = if body.text.trim().is_empty() {
        match state_config_text(&s) {
            Ok(text) => text,
            Err(e) => return bad(e),
        }
    } else {
        body.text.clone()
    };
    match validate_text(&text) {
        Ok((toml_text, warnings)) => Json(json!({
            "base": {"ok": true, "errors": [], "warnings": warnings},
            "merged": {"ok": true, "errors": [], "warnings": warnings},
            "mixinKeys": [],
            "preview": toml_text,
        }))
        .into_response(),
        Err(errors) => Json(json!({
            "base": {"ok": false, "errors": errors, "warnings": []},
            "merged": {"ok": false, "errors": errors, "warnings": []},
            "mixinKeys": [],
            "preview": "",
        }))
        .into_response(),
    }
}

pub(crate) fn state_config_text(state: &ClashState) -> Result<String, String> {
    let path = state
        .config_path
        .clone()
        .ok_or_else(|| "当前实例没有配置文件路径".to_string())?;
    std::fs::read_to_string(&path).map_err(|e| format!("读取 {} 失败: {e}", path.display()))
}

pub(crate) fn write_config_text(state: &ClashState, text: &str) -> Result<PathBuf, String> {
    let path = state
        .config_path
        .clone()
        .ok_or_else(|| "当前实例没有配置文件路径".to_string())?;
    if let Ok(previous) = std::fs::read_to_string(&path) {
        let _ = std::fs::write(path.with_extension("toml.bak"), previous);
    }
    std::fs::write(&path, text).map_err(|e| format!("写入 {} 失败: {e}", path.display()))?;
    Ok(path)
}

/// Applies the WebUI's partial config patch onto the live TOML document.
pub(crate) fn apply_config_patch(state: &ClashState, patch: &Value) -> Result<Value, String> {
    let mut warnings: Vec<String> = Vec::new();
    let mode_only =
        patch.get("mode").is_some() && patch.as_object().map(|obj| obj.len() == 1).unwrap_or(false);
    if let Some(mode) = patch.get("mode").and_then(|v| v.as_str()) {
        apply_mode(state, mode)?;
        if mode_only {
            return Ok(json!({"ok": true, "mode": mode, "restartRequired": false}));
        }
    }

    // Values the core cannot enact must not be silently acknowledged. Accept them only when
    // the request merely restates the current state (the Settings form always submits them).
    let current_flags: [(&str, bool); 3] = [
        ("tun", super::has_tun(state)),
        ("ipv6", true),
        ("systemProxy", false),
    ];
    for (key, current) in current_flags {
        if let Some(value) = patch.get(key) {
            let requested = value
                .as_bool()
                .or_else(|| match value.as_str() {
                    Some("true") => Some(true),
                    Some("false") => Some(false),
                    _ => None,
                })
                .unwrap_or(current);
            if requested != current {
                return Err(format!(
                    "`{key}` 需要宿主网络权限或对应内核能力，ANOVEX 无法修改；请先用手工配置启用"
                ));
            }
        }
    }
    if let Some(value) = patch.get("ipv6Mode").and_then(|v| v.as_str()) {
        if value != "proxy" {
            return Err(format!(
                "`ipv6Mode={value}` 不受支持；ANOVEX 固定按 proxy 处理 IPv6 出站"
            ));
        }
    }
    if let Some(value) = patch.get("quic").and_then(|v| v.as_str()) {
        if value != "proxy" {
            return Err(format!(
                "`quic={value}` 不受支持；ANOVEX 没有独立的 QUIC 拦截器"
            ));
        }
    }
    if let Some(value) = patch.get("tunStack").and_then(|v| v.as_str()) {
        if value != "mixed" && value != "gvisor" {
            return Err(format!(
                "`tunStack={value}` 不受支持；ANOVEX 的 TUN 使用内置 userspace 栈"
            ));
        }
    }

    let dns_patch = patch.get("dns").and_then(|v| v.as_object());
    if let Some(dns) = dns_patch {
        if dns
            .get("enhanced-mode")
            .and_then(|v| v.as_str())
            .is_some_and(|mode| mode != "redir-host")
        {
            warnings.push("DNS enhanced-mode 仅支持 redir-host，fake-ip 未应用".into());
        }
        for key in [
            "fake-ip-range",
            "fake-ip-filter",
            "fallback",
            "fallback-filter",
            "default-nameserver",
        ] {
            let meaningful = dns
                .get(key)
                .map(|v| match v {
                    Value::Array(items) => !items.is_empty(),
                    Value::String(s) => !s.is_empty() && key != "fake-ip-range",
                    Value::Bool(b) => *b,
                    Value::Object(o) => !o.is_empty(),
                    _ => false,
                })
                .unwrap_or(false);
            if meaningful {
                warnings.push(format!("DNS 字段 `{key}` 无法映射到 ANOVEX 配置，已忽略"));
            }
        }
    }

    // Compare against the live state first: a no-op save must not require a config path
    // (tests/embedded callers) and must not trigger a restart.
    let ui_dns_now = super::ui_dns(state);
    let mut changed = false;
    if let Some(level) = patch.get("logLevel").and_then(|v| v.as_str()) {
        if level != super::log_level(state) {
            changed = true;
        }
    }
    if let Some(port) = patch.get("mixedPort").and_then(|v| v.as_u64()) {
        if Some(port as u16) != state.mixed_port {
            changed = true;
        }
    }
    if let Some(allow) = patch.get("allowLan").and_then(|v| v.as_bool()) {
        if allow != super::allow_lan(state) {
            changed = true;
        }
    }
    if let Some(insecure) = patch.get("allowInsecure").and_then(|v| v.as_bool()) {
        if insecure != super::allow_insecure(state) {
            changed = true;
        }
    }
    if let Some(dns) = dns_patch {
        if let Some(names) = dns.get("nameserver").and_then(|v| v.as_array()) {
            let wanted: Vec<String> = names
                .iter()
                .filter_map(|v| v.as_str())
                .map(str::to_string)
                .collect();
            let current: Vec<String> = ui_dns_now
                .get("nameserver")
                .and_then(|v| v.as_array())
                .map(|items| {
                    items
                        .iter()
                        .filter_map(|v| v.as_str().map(str::to_string))
                        .collect()
                })
                .unwrap_or_default();
            if wanted != current {
                changed = true;
            }
        }
        if let Some(psn) = dns
            .get("proxy-server-nameserver")
            .and_then(|v| v.as_array())
        {
            let wanted: Vec<String> = psn
                .iter()
                .filter_map(|v| v.as_str())
                .map(str::to_string)
                .collect();
            let current: Vec<String> = ui_dns_now
                .get("proxy-server-nameserver")
                .and_then(|v| v.as_array())
                .map(|items| {
                    items
                        .iter()
                        .filter_map(|v| v.as_str().map(str::to_string))
                        .collect()
                })
                .unwrap_or_default();
            if wanted != current {
                changed = true;
            }
        }
        if dns.get("enable").and_then(|v| v.as_bool()) == Some(false)
            && ui_dns_now.get("enable").and_then(|v| v.as_bool()) == Some(true)
        {
            changed = true;
        }
    }
    if !changed {
        return Ok(json!({
            "ok": true,
            "restartRequired": false,
            "warnings": warnings,
        }));
    }

    let text = state_config_text(state)?;
    let mut table: toml::Table = toml::from_str(&text).map_err(|e| format!("配置解析失败: {e}"))?;
    if let Some(level) = patch.get("logLevel").and_then(|v| v.as_str()) {
        let log = table
            .entry("log")
            .or_insert_with(|| toml::Value::Table(toml::Table::new()));
        if let Some(log) = log.as_table_mut() {
            log.insert("level".into(), toml::Value::String(level.to_string()));
        }
    }
    if let Some(port) = patch.get("mixedPort").and_then(|v| v.as_u64()) {
        if let Some(inbounds) = table.get_mut("inbounds").and_then(|v| v.as_array_mut()) {
            for inbound in inbounds.iter_mut() {
                if inbound.get("type").and_then(|t| t.as_str()) == Some("mixed") {
                    if let Some(inbound) = inbound.as_table_mut() {
                        inbound.insert("listen_port".into(), toml::Value::Integer(port as i64));
                    }
                }
            }
        }
    }
    if let Some(allow) = patch.get("allowLan").and_then(|v| v.as_bool()) {
        if let Some(inbounds) = table.get_mut("inbounds").and_then(|v| v.as_array_mut()) {
            for inbound in inbounds.iter_mut() {
                let kind = inbound.get("type").and_then(|t| t.as_str()).unwrap_or("");
                if matches!(kind, "mixed" | "socks" | "http") {
                    if let Some(inbound) = inbound.as_table_mut() {
                        inbound.insert(
                            "listen".into(),
                            toml::Value::String(if allow { "0.0.0.0" } else { "127.0.0.1" }.into()),
                        );
                    }
                }
            }
        }
    }
    if let Some(insecure) = patch.get("allowInsecure").and_then(|v| v.as_bool()) {
        if insecure != super::allow_insecure(state) {
            let mut updated_tls = 0usize;
            if let Some(outbounds) = table.get_mut("outbounds").and_then(|v| v.as_array_mut()) {
                for ob in outbounds {
                    if let Some(tls) = ob.get_mut("tls").and_then(|v| v.as_table_mut()) {
                        tls.insert("insecure".into(), toml::Value::Boolean(insecure));
                        updated_tls += 1;
                    }
                }
            }
            if updated_tls == 0 && insecure {
                warnings.push("当前配置中没有启用 TLS 的出站节点，已忽略 allowInsecure".into());
            }
        }
    }
    if let Some(dns) = dns_patch {
        let dns_enabled = dns.get("enable").and_then(|v| v.as_bool());
        let dns_table = table
            .entry("dns")
            .or_insert_with(|| toml::Value::Table(toml::Table::new()));
        if let Some(dns_table) = dns_table.as_table_mut() {
            if let Some(psn) = dns
                .get("proxy-server-nameserver")
                .and_then(|v| v.as_array())
            {
                let entries: Vec<toml::Value> = psn
                    .iter()
                    .filter_map(|v| v.as_str())
                    .map(|s| toml::Value::String(s.to_string()))
                    .collect();
                dns_table.insert(
                    "proxy_server_nameserver".into(),
                    toml::Value::Array(entries),
                );
            }
            if dns_enabled == Some(false) {
                for key in [
                    "servers",
                    "groups",
                    "rules",
                    "final",
                    "listen",
                    "listen_port",
                    "doh_listen",
                    "doh_listen_port",
                ] {
                    dns_table.remove(key);
                }
            } else if let Some(names) = dns.get("nameserver").and_then(|v| v.as_array()) {
                let servers: Vec<toml::Value> = names
                    .iter()
                    .filter_map(|v| v.as_str())
                    .enumerate()
                    .map(|(idx, address)| {
                        let mut entry = toml::Table::new();
                        entry.insert("tag".into(), toml::Value::String(format!("dns-{idx}")));
                        entry.insert("address".into(), toml::Value::String(address.to_string()));
                        toml::Value::Table(entry)
                    })
                    .collect();
                dns_table.insert("servers".into(), toml::Value::Array(servers));
            }
        }
    }
    let merged = toml::to_string_pretty(&table).map_err(|e| e.to_string())?;
    let config = anovex_option::Config::parse_str(&merged).map_err(|e| format!("配置无效: {e}"))?;
    config
        .validate()
        .map_err(|e| format!("配置校验失败: {e}"))?;
    write_config_text(state, &merged)?;
    Ok(json!({
        "ok": true,
        "restartRequired": true,
        "warnings": warnings,
    }))
}

// ---------------------------------------------------------------------------
// Probe endpoints
// ---------------------------------------------------------------------------

async fn probe_capabilities(State(s): State<Arc<ClashState>>, headers: HeaderMap) -> Response {
    if !s.authorized_rest(&headers) {
        return deny();
    }
    Json(json!({
        "supported": true,
        "checks": ["dns", "tcp", "tls", "http", "icmp", "throughput"],
        "modes": ["https", "http", "tls", "tcp", "dns", "icmp"],
    }))
    .into_response()
}

#[derive(Debug, Deserialize)]
struct ProbeBatchBody {
    #[serde(default)]
    group: String,
    #[serde(default)]
    concurrency: Option<usize>,
    #[serde(default, rename = "timeoutMs")]
    timeout_ms: Option<u64>,
}

async fn probe_batch(
    State(s): State<Arc<ClashState>>,
    headers: HeaderMap,
    Json(body): Json<ProbeBatchBody>,
) -> Response {
    if !s.authorized_rest(&headers) {
        return deny();
    }
    let members: Vec<String> = s
        .router
        .outbound(&body.group)
        .and_then(|outbound| outbound.group_info().map(|info| info.members))
        .unwrap_or_else(|| vec![body.group.clone()]);
    let _ = body.timeout_ms;
    if members.is_empty() {
        return bad("策略组为空");
    }
    let task = s
        .tasks
        .create("probe.batch", &format!("测速 {}", body.group));
    let task_id = task.id.clone();
    let response_id = task.id.clone();
    let total = members.len();
    let state = s.clone();
    let concurrency = body.concurrency.unwrap_or(8).clamp(1, 64);
    tokio::spawn(async move {
        use futures::StreamExt;
        let mut completed = 0usize;
        let mut success = 0usize;
        let mut delays = Vec::new();
        let probes = members.into_iter().map(|member| {
            let state = state.clone();
            async move {
                let value = delay_for_node(&state, &member).await.unwrap_or(0);
                (member, value)
            }
        });
        let mut stream = futures::stream::iter(probes).buffer_unordered(concurrency);
        while let Some((_member, value)) = stream.next().await {
            if state.tasks.is_cancelled(&task_id) {
                return;
            }
            completed += 1;
            if value > 0 {
                success += 1;
                delays.push(value);
            }
            state
                .tasks
                .set_progress(&task_id, ((completed * 100) / total) as u8);
        }
        if state.tasks.is_cancelled(&task_id) {
            return;
        }
        delays.sort_unstable();
        let pick = |p: f64| -> u64 {
            if delays.is_empty() {
                0
            } else {
                let idx = ((delays.len() - 1) as f64 * p).round() as usize;
                delays[idx] as u64
            }
        };
        state.tasks.finish(
            &task_id,
            json!({
                "stats": {
                    "total": total,
                    "success": success,
                    "p50Ms": pick(0.5),
                    "p95Ms": pick(0.95),
                    "cancelled": false,
                }
            }),
        );
    });
    Json(json!({"taskId": response_id, "total": total})).into_response()
}

async fn probe_cancel(
    State(s): State<Arc<ClashState>>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    if !s.authorized_rest(&headers) {
        return deny();
    }
    if let Some(task_id) = body.get("taskId").and_then(|v| v.as_str()) {
        s.tasks.cancel(task_id);
    }
    Json(json!({"ok": true})).into_response()
}

#[derive(Debug, Deserialize)]
struct ProbeDirectBody {
    target: String,
    mode: String,
    #[serde(default, rename = "timeoutMs")]
    timeout_ms: Option<u64>,
    #[serde(default)]
    dns_server: Option<String>,
    #[serde(default)]
    qtype: Option<String>,
}

async fn probe_direct(
    State(s): State<Arc<ClashState>>,
    headers: HeaderMap,
    Json(body): Json<ProbeDirectBody>,
) -> Response {
    if !s.authorized_rest(&headers) {
        return deny();
    }
    let target = Target::host(body.target.clone());
    let _ = (&body.dns_server, &body.qtype);
    let mut request = ProbeRequest::new(target);
    match body.mode.as_str() {
        "https" => request = request.https(),
        "http" => request = request.http(),
        "tls" => request = request.tls(),
        "tcp" => {}
        "icmp" => {
            request.checks = vec![anovex_probe::Check::Icmp];
        }
        "dns" => {
            if s.dns.is_none() {
                return bad("未配置 DNS 引擎，无法执行 DNS 探测");
            }
            request.checks = vec![anovex_probe::Check::Dns];
        }
        other => return bad(format!("未知探测模式 `{other}`")),
    }
    request.timeout = Some(Duration::from_millis(body.timeout_ms.unwrap_or(5000)));
    request.insecure = true;
    let report = match s.probe.run(request).await {
        Ok(report) => report,
        Err(e) => return bad(format!("探测失败: {e}")),
    };
    let loss = report.packet_loss / 100.0;
    Json(json!({
        "error": report.error.clone().map(|message| json!({"code": "PROBE_FAILED", "message": message})),
        "resolvedIp": report.resolved_ip.map(|ip| ip.to_string()),
        "dnsMs": report.timings.dns_ms,
        "tcpMs": report.timings.tcp_ms,
        "tlsMs": report.timings.tls_ms,
        "ttfbMs": report.timings.ttfb_ms,
        "totalMs": report.total_ms,
        "httpStatus": report.status_code,
        "nativeResult": {
            "records": [],
            "samples": report.samples.len(),
            "received": report.samples.iter().filter(|s| s.status == anovex_probe::task::SampleStatus::Success).count(),
            "sent": report.samples.len(),
            "avgMs": report.p50_ms,
            "minMs": report.samples.iter().map(|s| s.total_ms).reduce(f64::min),
            "maxMs": report.samples.iter().map(|s| s.total_ms).reduce(f64::max),
            "jitterMs": report.jitter_ms,
            "loss": loss,
            "redirects": 0,
        },
        "downloadBps": report.download_bps,
        "uploadBps": report.upload_bps,
    }))
    .into_response()
}

// ---------------------------------------------------------------------------
// Diagnostics
// ---------------------------------------------------------------------------

async fn diagnostics(State(s): State<Arc<ClashState>>, headers: HeaderMap) -> Response {
    if !s.authorized_rest(&headers) {
        return deny();
    }
    let mut text = String::new();
    text.push_str("ANOVEX diagnostics\n");
    text.push_str(&format!("version: {VERSION}\n"));
    text.push_str(&format!("uptime: {}s\n", s.uptime()));
    text.push_str(&format!("mode: {}\n", s.mode.read().clone()));
    text.push_str(&format!(
        "config: {}\n",
        s.config_path
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_default()
    ));
    text.push_str(&format!("mixed_port: {:?}\n", s.mixed_port));
    text.push_str(&format!("outbounds: {:?}\n", s.router.tags()));
    text.push_str(&format!(
        "default_outbound: {:?}\n",
        s.router.default_outbound_tag()
    ));
    text.push_str(&format!("connections: {}\n", s.connections.views().len()));
    text.push_str(&format!("dns_engine: {}\n", s.dns.is_some()));
    text.push_str("\n--- recent logs ---\n");
    if let Value::Array(lines) = super::logbuf::snapshot(80) {
        for line in lines {
            let level = line.get("level").and_then(|v| v.as_str()).unwrap_or("");
            let message = line.get("message").and_then(|v| v.as_str()).unwrap_or("");
            let time = line.get("time").and_then(|v| v.as_u64()).unwrap_or(0);
            text.push_str(&format!("[{time}] {level} {message}\n"));
        }
    }
    Json(json!({"text": text})).into_response()
}

// ---------------------------------------------------------------------------
// Profiles
// ---------------------------------------------------------------------------

struct SubscriptionUserInfo {
    used_bytes: u64,
    total_bytes: u64,
    expire_unix: u64,
}

struct FetchedSubscription {
    text: String,
    userinfo: Option<SubscriptionUserInfo>,
}

fn parse_userinfo_header(raw: &str) -> Option<SubscriptionUserInfo> {
    let mut upload = 0u64;
    let mut download = 0u64;
    let mut total = 0u64;
    let mut expire = 0u64;
    let mut saw_any = false;
    for part in raw.split(';') {
        let Some((k, v)) = part.trim().split_once('=') else {
            continue;
        };
        let Ok(val) = v.trim().parse::<u64>() else {
            continue;
        };
        saw_any = true;
        match k.trim().to_ascii_lowercase().as_str() {
            "upload" => upload = val,
            "download" => download = val,
            "total" => total = val,
            "expire" => expire = val,
            _ => {}
        }
    }
    saw_any.then_some(SubscriptionUserInfo {
        used_bytes: upload.saturating_add(download),
        total_bytes: total,
        expire_unix: expire,
    })
}

fn format_bytes(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut value = bytes as f64;
    let mut idx = 0;
    while value >= 1024.0 && idx + 1 < UNITS.len() {
        value /= 1024.0;
        idx += 1;
    }
    if idx == 0 {
        format!("{bytes} B")
    } else {
        format!("{value:.2} {}", UNITS[idx])
    }
}

fn apply_userinfo(meta: &mut profiles::ProfileMeta, info: Option<&SubscriptionUserInfo>) {
    let Some(info) = info else {
        return;
    };
    meta.used = format_bytes(info.used_bytes);
    meta.total = format_bytes(info.total_bytes);
    meta.used_share = if info.total_bytes > 0 {
        (info.used_bytes as f64 / info.total_bytes as f64).clamp(0.0, 1.0)
    } else {
        0.0
    };
    let now = tasks::unix_now();
    meta.expire_days = if info.expire_unix > now {
        (info.expire_unix - now).div_ceil(86_400)
    } else {
        0
    };
}

async fn fetch_subscription(
    url: &str,
    user_agent: &str,
    timeout: u64,
    retry: u64,
) -> Result<FetchedSubscription, String> {
    const MAX_SUB_BYTES: usize = 8 * 1024 * 1024;
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(timeout.clamp(1, 300)))
        .user_agent(user_agent)
        .build()
        .map_err(|e| e.to_string())?;
    let mut last = String::from("订阅请求失败");
    for _ in 0..=retry.min(5) {
        match client.get(url).send().await {
            Ok(mut resp) => {
                if !resp.status().is_success() {
                    last = format!("订阅返回 HTTP {}", resp.status());
                    continue;
                }
                if resp
                    .content_length()
                    .is_some_and(|n| n > MAX_SUB_BYTES as u64)
                {
                    return Err("订阅内容超过 8MB".into());
                }
                let userinfo = resp
                    .headers()
                    .get("subscription-userinfo")
                    .and_then(|v| v.to_str().ok())
                    .and_then(parse_userinfo_header);
                let mut buf = Vec::new();
                while let Some(chunk) = resp.chunk().await.map_err(|e| e.to_string())? {
                    if buf.len().saturating_add(chunk.len()) > MAX_SUB_BYTES {
                        return Err("订阅内容超过 8MB".into());
                    }
                    buf.extend_from_slice(&chunk);
                }
                let text = String::from_utf8(buf).map_err(|e| e.to_string())?;
                return Ok(FetchedSubscription { text, userinfo });
            }
            Err(e) => last = e.to_string(),
        }
    }
    Err(last)
}

#[allow(clippy::too_many_arguments)]
fn meta_for(
    name: &str,
    kind: &str,
    url: &str,
    user_agent: &str,
    timeout: u64,
    retry: u64,
    interval: u64,
    converted: &profiles::Converted,
) -> profiles::ProfileMeta {
    profiles::ProfileMeta {
        id: profiles::new_profile_id(),
        name: name.to_string(),
        kind: kind.to_string(),
        url: url.to_string(),
        user_agent: user_agent.to_string(),
        timeout,
        retry,
        interval,
        updated_at: profiles::now_label(),
        updated_unix: tasks::unix_now(),
        expire_days: 0,
        used_share: 0.0,
        used: "0 B".into(),
        total: "0 B".into(),
        proxies: converted.nodes,
        groups: converted.groups,
        rules: converted.rules,
        singbox_ready: false,
    }
}

async fn profiles_list(State(s): State<Arc<ClashState>>, headers: HeaderMap) -> Response {
    if !s.authorized_rest(&headers) {
        return deny();
    }
    let mut list = s.profiles.list();
    // When the live config was provisioned outside the WebUI (e.g. injected by
    // a deployment script), the profile store is empty and the config page
    // showed nothing. Surface the running config as a read-only current entry
    // so imported/provisioned subscriptions are always visible. All counts are
    // derived from the real running config — never fabricated.
    if list.is_empty() {
        if let Some(current) = live_config_profile(&s) {
            list.push(current);
        }
    }
    Json(Value::Array(list)).into_response()
}

/// Builds a read-only profile descriptor for the config that is actually loaded.
fn live_config_profile(s: &ClashState) -> Option<Value> {
    let cfg = super::config_json(s);
    let outbounds = cfg.get("outbounds").and_then(|v| v.as_array())?;

    let group_types = [
        "selector",
        "urltest",
        "fallback",
        "loadbalance",
        "direct",
        "block",
    ];
    let infra_types = [
        "direct", "block", "reject", "fakeip", "dns", "mixed", "redir", "redirect", "tproxy",
        "tun", "http", "socks",
    ];
    let mut proxies = 0usize;
    let mut groups = 0usize;
    for ob in outbounds {
        let ty = ob.get("type").and_then(|v| v.as_str()).unwrap_or("");
        if group_types.contains(&ty) {
            groups += 1;
        } else if !ty.is_empty() && !infra_types.contains(&ty) {
            proxies += 1;
        }
    }
    // Fall back to the router's real node count when config parsing yields none.
    if proxies == 0 {
        proxies = s.router.tags().len();
    }
    let rules = s.rules.len();
    let updated = s.config_path.as_ref().and_then(|p| {
        std::fs::metadata(p)
            .ok()
            .and_then(|m| m.modified().ok())
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_secs())
    });
    let updated_at = updated
        .map(|secs| {
            // ISO-like UTC label without pulling in a date crate.
            format!("{}", secs)
        })
        .unwrap_or_default();

    Some(json!({
        "id": "current",
        "name": "当前配置",
        "type": "local",
        "url": "",
        "userAgent": "",
        "timeout": 0,
        "retry": 0,
        "interval": 0,
        "updatedAt": updated_at,
        "usedShare": 0.0,
        "used": "—",
        "total": "—",
        "expireDays": 0,
        "proxies": proxies,
        "groups": groups,
        "rules": rules,
        "active": true,
        "singboxReady": true,
        "readonly": true,
    }))
}

#[derive(Debug, Deserialize)]
struct ImportBody {
    #[serde(default)]
    url: String,
    #[serde(default, rename = "userAgent")]
    user_agent: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    text: String,
}

async fn profile_import(
    State(s): State<Arc<ClashState>>,
    headers: HeaderMap,
    Json(body): Json<ImportBody>,
) -> Response {
    if !s.authorized_rest(&headers) {
        return deny();
    }
    if body.url.is_empty() {
        return bad("缺少订阅链接");
    }
    let ua = if body.user_agent.is_empty() {
        DEFAULT_UA
    } else {
        &body.user_agent
    };
    let fetched = match fetch_subscription(&body.url, ua, 45, 1).await {
        Ok(fetched) => fetched,
        Err(e) => return bad(e),
    };
    let converted = match profiles::convert_subscription(&fetched.text) {
        Ok(converted) => converted,
        Err(e) => return bad(e),
    };
    let name = if body.name.is_empty() {
        url_host(&body.url)
    } else {
        body.name
    };
    let mut meta = meta_for(&name, "url", &body.url, ua, 45, 1, 0, &converted);
    apply_userinfo(&mut meta, fetched.userinfo.as_ref());
    if let Err(e) = s.profiles.save(&meta, &fetched.text, &converted.toml) {
        return bad(e);
    }
    super::logbuf::record(
        "info",
        "anovex.api",
        format!("profile imported: {} ({} nodes)", meta.name, meta.proxies),
    );
    Json(json!({"ok": true, "profile": meta.to_json(false)})).into_response()
}

async fn profile_import_local(
    State(s): State<Arc<ClashState>>,
    headers: HeaderMap,
    Json(body): Json<ImportBody>,
) -> Response {
    if !s.authorized_rest(&headers) {
        return deny();
    }
    if body.text.trim().is_empty() {
        return bad("配置内容为空");
    }
    let converted = match profiles::convert_subscription(&body.text) {
        Ok(converted) => converted,
        Err(e) => return bad(e),
    };
    let name = if body.name.is_empty() {
        format!("本地配置 {}", profiles::now_label())
    } else {
        body.name
    };
    let meta = meta_for(&name, "local", "", DEFAULT_UA, 45, 0, 0, &converted);
    if let Err(e) = s.profiles.save(&meta, &body.text, &converted.toml) {
        return bad(e);
    }
    Json(json!({"ok": true, "profile": meta.to_json(false)})).into_response()
}

async fn profile_update_all(State(s): State<Arc<ClashState>>, headers: HeaderMap) -> Response {
    if !s.authorized_rest(&headers) {
        return deny();
    }
    let mut updated = 0usize;
    let mut active_updated = false;
    let mut results = Vec::new();
    for meta in s.profiles.list() {
        let id = meta
            .get("id")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let kind = meta.get("type").and_then(|v| v.as_str()).unwrap_or("");
        if kind != "url" {
            continue;
        }
        match refresh_profile(&s, &id).await {
            Ok(is_active) => {
                updated += 1;
                active_updated |= is_active;
                results.push(json!({"id": id, "ok": true, "active": is_active}));
            }
            Err(e) => results.push(json!({"id": id, "ok": false, "error": e})),
        }
    }
    let body = json!({"ok": true, "updated": updated, "results": results});
    if active_updated {
        restart_response(&s, body)
    } else {
        Json(body).into_response()
    }
}

async fn profile_update(
    State(s): State<Arc<ClashState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    if !s.authorized_rest(&headers) {
        return deny();
    }
    match refresh_profile(&s, &id).await {
        Ok(true) => restart_response(&s, json!({"ok": true, "profile": s.profiles.get_json(&id)})),
        Ok(false) => Json(json!({"ok": true, "profile": s.profiles.get_json(&id)})).into_response(),
        Err(e) => bad(e),
    }
}

async fn refresh_profile(state: &ClashState, id: &str) -> Result<bool, String> {
    let mut meta = state
        .profiles
        .get(id)
        .ok_or_else(|| "配置不存在".to_string())?;
    if meta.url.is_empty() {
        return Err("本地配置没有订阅链接".into());
    }
    let ua = if meta.user_agent.is_empty() {
        DEFAULT_UA
    } else {
        &meta.user_agent
    };
    let fetched = fetch_subscription(&meta.url, ua, meta.timeout, meta.retry).await?;
    let converted = profiles::convert_subscription(&fetched.text)?;
    meta.updated_at = profiles::now_label();
    meta.updated_unix = tasks::unix_now();
    meta.proxies = converted.nodes;
    meta.groups = converted.groups;
    meta.rules = converted.rules;
    apply_userinfo(&mut meta, fetched.userinfo.as_ref());
    state.profiles.save(&meta, &fetched.text, &converted.toml)?;
    let is_active = state.profiles.active_id().as_deref() == Some(id);
    if is_active {
        apply_profile_config(state, id)?;
    }
    Ok(is_active)
}

pub(crate) fn spawn_profile_scheduler(state: Arc<ClashState>) {
    tokio::spawn(async move {
        let mut last_attempt: std::collections::HashMap<String, u64> =
            std::collections::HashMap::new();
        let mut ticker = tokio::time::interval(Duration::from_secs(30));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        ticker.tick().await;
        loop {
            tokio::select! {
                _ = state.shutdown.cancelled() => break,
                _ = ticker.tick() => {}
            }
            let now = tasks::unix_now();
            for meta in state.profiles.list_metas() {
                if meta.kind != "url" || meta.interval == 0 || meta.url.is_empty() {
                    continue;
                }
                let last_ok = if meta.updated_unix > 0 {
                    meta.updated_unix
                } else {
                    state.profiles.meta_modified_unix(&meta.id)
                };
                if last_ok == 0 || now.saturating_sub(last_ok) < meta.interval {
                    continue;
                }
                let cooldown = meta.interval.min(300);
                if last_attempt
                    .get(&meta.id)
                    .is_some_and(|ts| now.saturating_sub(*ts) < cooldown)
                {
                    continue;
                }
                last_attempt.insert(meta.id.clone(), now);
                match refresh_profile(&state, &meta.id).await {
                    Ok(true) if state.supervised => {
                        tracing::info!(
                            "active profile `{}` auto-updated; restarting supervised core",
                            meta.id
                        );
                        tokio::time::sleep(Duration::from_millis(350)).await;
                        std::process::exit(75);
                    }
                    Ok(_) => {}
                    Err(err) => {
                        tracing::warn!("scheduled refresh for profile `{}` failed: {err}", meta.id);
                    }
                }
            }
        }
    });
}

fn apply_profile_config(state: &ClashState, id: &str) -> Result<(), String> {
    let profile_toml = state
        .profiles
        .config_text(id)
        .ok_or_else(|| "配置内容不存在".to_string())?;
    let base = state_config_text(state)?;
    let merged = profiles::merge_into_base(&base, &profile_toml)?;
    write_config_text(state, &merged)?;
    state.profiles.set_active(Some(id.to_string()));
    Ok(())
}

async fn profile_apply(
    State(s): State<Arc<ClashState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    if !s.authorized_rest(&headers) {
        return deny();
    }
    if s.profiles.get(&id).is_none() {
        return bad("配置不存在");
    }
    match apply_profile_config(&s, &id) {
        Ok(()) => restart_response(&s, json!({"ok": true, "active": id})),
        Err(e) => bad(e),
    }
}

async fn profile_delete(
    State(s): State<Arc<ClashState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    if !s.authorized_rest(&headers) {
        return deny();
    }
    let removed = s.profiles.delete(&id);
    Json(json!({"ok": removed})).into_response()
}

#[derive(Debug, Deserialize)]
struct ProfilePatch {
    #[serde(default)]
    name: String,
    #[serde(default)]
    url: String,
    #[serde(default)]
    interval: u64,
    #[serde(default, rename = "userAgent")]
    user_agent: String,
    #[serde(default)]
    timeout: u64,
    #[serde(default)]
    retry: u64,
}

async fn profile_patch(
    State(s): State<Arc<ClashState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(body): Json<ProfilePatch>,
) -> Response {
    if !s.authorized_rest(&headers) {
        return deny();
    }
    let Some(mut meta) = s.profiles.get(&id) else {
        return bad("配置不存在");
    };
    if !body.name.is_empty() {
        meta.name = body.name;
    }
    meta.url = body.url;
    if body.interval > 0 && meta.url.is_empty() {
        return bad("本地配置没有订阅链接，无法开启自动更新");
    }
    meta.interval = body.interval;
    meta.user_agent = body.user_agent;
    if body.timeout > 0 {
        meta.timeout = body.timeout.clamp(5, 300);
    }
    meta.retry = body.retry.min(5);
    match s.profiles.save_meta(&meta) {
        Ok(()) => Json(json!({"ok": true, "profile": s.profiles.get_json(&id)})).into_response(),
        Err(e) => bad(e),
    }
}

async fn profile_raw_get(
    State(s): State<Arc<ClashState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    if !s.authorized_rest(&headers) {
        return deny();
    }
    let text = s
        .profiles
        .raw_text(&id)
        .or_else(|| s.profiles.config_text(&id))
        .or_else(|| {
            // The read-only "current" entry maps to the live config file.
            if id == "current" {
                s.config_path
                    .as_ref()
                    .and_then(|p| std::fs::read_to_string(p).ok())
            } else {
                None
            }
        });
    match text {
        Some(text) => Json(json!({"text": text})).into_response(),
        None => bad("配置不存在"),
    }
}

async fn profile_raw_put(
    State(s): State<Arc<ClashState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(body): Json<TextBody>,
) -> Response {
    if !s.authorized_rest(&headers) {
        return deny();
    }
    let Some(mut meta) = s.profiles.get(&id) else {
        return bad("配置不存在");
    };
    if body.text.trim().is_empty() {
        return bad("配置内容为空");
    }
    let converted = match profiles::convert_subscription(&body.text) {
        Ok(converted) => converted,
        Err(e) => return bad(e),
    };
    meta.updated_at = profiles::now_label();
    meta.proxies = converted.nodes;
    meta.groups = converted.groups;
    meta.rules = converted.rules;
    if let Err(e) = s.profiles.save(&meta, &body.text, &converted.toml) {
        return bad(e);
    }
    if s.profiles.active_id().as_deref() == Some(id.as_str()) {
        if let Err(e) = apply_profile_config(&s, &id) {
            return bad(e);
        }
        return restart_response(&s, json!({"ok": true}));
    }
    Json(json!({"ok": true})).into_response()
}

fn url_host(url: &str) -> String {
    url::Url::parse(url)
        .ok()
        .and_then(|u| u.host_str().map(str::to_string))
        .unwrap_or_else(|| format!("订阅 {}", profiles::now_label()))
}

// ---------------------------------------------------------------------------
// Backups
// ---------------------------------------------------------------------------

fn backup_dir(state: &ClashState) -> PathBuf {
    let dir = state.profiles.dir().join("backups");
    let _ = std::fs::create_dir_all(&dir);
    dir
}

fn resolve_backup_path(state: &ClashState, name: &str) -> Result<PathBuf, String> {
    if name.is_empty()
        || !name.ends_with(".json.gz")
        || name.contains("..")
        || !name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    {
        return Err("非法的备份文件名".into());
    }
    let mut comps = std::path::Path::new(name).components();
    match (comps.next(), comps.next()) {
        (Some(std::path::Component::Normal(_)), None) => {}
        _ => return Err("非法的备份文件名".into()),
    }
    let dir = backup_dir(state);
    let candidate = dir.join(name);
    if candidate.exists() {
        let canon_dir = std::fs::canonicalize(&dir).map_err(|e| e.to_string())?;
        let canon_file = std::fs::canonicalize(&candidate).map_err(|e| e.to_string())?;
        if !canon_file.starts_with(&canon_dir) {
            return Err("备份路径超出允许目录".into());
        }
        return Ok(canon_file);
    }
    Ok(candidate)
}

fn create_backup(state: &ClashState, label: &str) -> Result<String, String> {
    let config = state_config_text(state)?;
    let mut profiles_data = Vec::new();
    for meta in state.profiles.list() {
        let id = meta
            .get("id")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        profiles_data.push(json!({
            "meta": meta,
            "raw": state.profiles.raw_text(&id).unwrap_or_default(),
            "config": state.profiles.config_text(&id).unwrap_or_default(),
        }));
    }
    let payload = json!({
        "version": 1,
        "createdAt": tasks::unix_now(),
        "config": config,
        "profiles": profiles_data,
    });
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder
        .write_all(payload.to_string().as_bytes())
        .map_err(|e| e.to_string())?;
    let bytes = encoder.finish().map_err(|e| e.to_string())?;
    let name = format!(
        "{}-{}.json.gz",
        tasks::unix_now(),
        label
            .chars()
            .filter(|c| c.is_ascii_alphanumeric())
            .collect::<String>()
    );
    std::fs::write(backup_dir(state).join(&name), bytes).map_err(|e| e.to_string())?;
    Ok(name)
}

fn read_backup(path: &std::path::Path) -> Result<Value, String> {
    let bytes = std::fs::read(path).map_err(|e| e.to_string())?;
    let mut decoder = GzDecoder::new(&bytes[..]);
    let mut text = String::new();
    decoder
        .read_to_string(&mut text)
        .map_err(|e| e.to_string())?;
    serde_json::from_str(&text).map_err(|e| e.to_string())
}

fn restore_backup(state: &ClashState, payload: &Value) -> Result<(), String> {
    let config = payload
        .get("config")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "备份缺少配置".to_string())?;
    let config_obj = anovex_option::Config::parse_str(config).map_err(|e| e.to_string())?;
    config_obj.validate().map_err(|e| e.to_string())?;
    write_config_text(state, config)?;
    if let Some(profiles_data) = payload.get("profiles").and_then(|v| v.as_array()) {
        for item in profiles_data {
            let Some(meta_value) = item.get("meta") else {
                continue;
            };
            let Ok(meta) = serde_json::from_value::<profiles::ProfileMeta>(meta_value.clone())
            else {
                continue;
            };
            let raw = item.get("raw").and_then(|v| v.as_str()).unwrap_or("");
            let toml_text = item.get("config").and_then(|v| v.as_str()).unwrap_or("");
            if !toml_text.is_empty() {
                let _ = state.profiles.save(&meta, raw, toml_text);
            }
        }
    }
    Ok(())
}

async fn backup_list(State(s): State<Arc<ClashState>>, headers: HeaderMap) -> Response {
    if !s.authorized_rest(&headers) {
        return deny();
    }
    let mut snapshots = Vec::new();
    if let Ok(entries) = std::fs::read_dir(backup_dir(&s)) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("gz") {
                continue;
            }
            let Ok(meta) = entry.metadata() else {
                continue;
            };
            let created = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map(|d| d.as_secs())
                .unwrap_or(0);
            snapshots.push(json!({
                "name": path.file_name().and_then(|n| n.to_str()).unwrap_or(""),
                "size": meta.len(),
                "createdAt": created,
            }));
        }
    }
    Json(json!({"snapshots": snapshots})).into_response()
}

#[derive(Debug, Deserialize)]
struct BackupCreate {
    #[serde(default)]
    label: String,
}

async fn backup_create(
    State(s): State<Arc<ClashState>>,
    headers: HeaderMap,
    Json(body): Json<BackupCreate>,
) -> Response {
    if !s.authorized_rest(&headers) {
        return deny();
    }
    let label = if body.label.is_empty() {
        "manual"
    } else {
        &body.label
    };
    match create_backup(&s, label) {
        Ok(name) => Json(json!({"ok": true, "name": name})).into_response(),
        Err(e) => bad(e),
    }
}

#[derive(Debug, Deserialize)]
struct BackupRestore {
    name: String,
}

async fn backup_restore(
    State(s): State<Arc<ClashState>>,
    headers: HeaderMap,
    Json(body): Json<BackupRestore>,
) -> Response {
    if !s.authorized_rest(&headers) {
        return deny();
    }
    let path = match resolve_backup_path(&s, &body.name) {
        Ok(path) => path,
        Err(e) => return bad(e),
    };
    let payload = match read_backup(&path) {
        Ok(payload) => payload,
        Err(e) => return bad(e),
    };
    if let Err(e) = restore_backup(&s, &payload) {
        return bad(e);
    }
    restart_response(&s, json!({"ok": true}))
}

async fn backup_delete(
    State(s): State<Arc<ClashState>>,
    headers: HeaderMap,
    Path(name): Path<String>,
) -> Response {
    if !s.authorized_rest(&headers) {
        return deny();
    }
    let path = match resolve_backup_path(&s, &name) {
        Ok(path) => path,
        Err(e) => return bad(e),
    };
    let removed = std::fs::remove_file(path).is_ok();
    Json(json!({"ok": removed})).into_response()
}

async fn backup_upload(
    State(s): State<Arc<ClashState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if !s.authorized_rest(&headers) {
        return deny();
    }
    if body.len() > 24 * 1024 * 1024 {
        return bad("备份文件超过 24MB");
    }
    let mut decoder = GzDecoder::new(&body[..]);
    let mut text = String::new();
    if let Err(e) = decoder.read_to_string(&mut text) {
        return bad(format!("不是有效的 gzip 备份: {e}"));
    }
    let payload: Value = match serde_json::from_str(&text) {
        Ok(payload) => payload,
        Err(e) => return bad(format!("备份 JSON 无效: {e}")),
    };
    let name = format!("upload-{}.json.gz", tasks::unix_now());
    if let Err(e) = std::fs::write(backup_dir(&s).join(&name), &body) {
        return bad(e.to_string());
    }
    if let Err(e) = restore_backup(&s, &payload) {
        return bad(e);
    }
    restart_response(&s, json!({"ok": true, "name": name}))
}

async fn backup_download(
    State(s): State<Arc<ClashState>>,
    headers: HeaderMap,
    Path(name): Path<String>,
) -> Response {
    if !s.authorized_rest(&headers) {
        return deny();
    }
    let path = match resolve_backup_path(&s, &name) {
        Ok(path) => path,
        Err(e) => return bad(e),
    };
    match std::fs::read(path) {
        Ok(bytes) => {
            let mut response = Response::new(Body::from(bytes));
            response
                .headers_mut()
                .insert(header::CONTENT_TYPE, "application/gzip".parse().unwrap());
            if let Ok(disposition) = format!("attachment; filename=\"{name}\"").parse() {
                response
                    .headers_mut()
                    .insert(header::CONTENT_DISPOSITION, disposition);
            }
            response
        }
        Err(e) => bad(e.to_string()),
    }
}

// ---------------------------------------------------------------------------
// Providers
// ---------------------------------------------------------------------------

async fn provider_update(
    State(s): State<Arc<ClashState>>,
    headers: HeaderMap,
    Path(_name): Path<String>,
) -> Response {
    if !s.authorized_rest(&headers) {
        return deny();
    }
    let has_remote = state_config_text(&s)
        .ok()
        .and_then(|text| toml::from_str::<toml::Table>(&text).ok())
        .and_then(|table| table.get("route").cloned())
        .and_then(|route| route.get("rule_set").cloned())
        .and_then(|sets| sets.as_array().cloned())
        .map(|sets| {
            sets.iter()
                .any(|set| set.get("type").and_then(|t| t.as_str()) == Some("remote"))
        })
        .unwrap_or(false);
    if has_remote {
        restart_response(&s, json!({"ok": true, "updated": true}))
    } else {
        Json(json!({"ok": true, "updated": false, "note": "没有远程提供者"})).into_response()
    }
}

// ---------------------------------------------------------------------------
// Router
// ---------------------------------------------------------------------------

pub fn rules_from_config(config: &anovex_option::Config) -> Vec<Value> {
    let mut rules = Vec::new();
    for rule in &config.route.rules {
        let (kind, payload) = if let Some(v) = &rule.domain {
            ("DOMAIN", v.join(","))
        } else if let Some(v) = &rule.domain_suffix {
            ("DOMAIN-SUFFIX", v.join(","))
        } else if let Some(v) = &rule.domain_keyword {
            ("DOMAIN-KEYWORD", v.join(","))
        } else if let Some(v) = &rule.domain_regex {
            ("DOMAIN-REGEX", v.join(","))
        } else if let Some(v) = &rule.ip_cidr {
            ("IP-CIDR", v.join(","))
        } else if let Some(v) = &rule.geosite {
            ("GEOSITE", v.join(","))
        } else if let Some(v) = &rule.geoip {
            ("GEOIP", v.join(","))
        } else if let Some(v) = &rule.process_name {
            ("PROCESS-NAME", v.join(","))
        } else if let Some(v) = &rule.rule_set {
            ("RULE-SET", v.join(","))
        } else if let Some(v) = &rule.inbound {
            ("INBOUND", v.join(","))
        } else {
            ("MATCH", String::new())
        };
        let proxy = rule.outbound.clone().unwrap_or_else(|| {
            if rule.action.as_deref() == Some("reject") {
                "REJECT".into()
            } else {
                "DIRECT".into()
            }
        });
        rules.push(json!({"type": kind, "payload": payload, "proxy": proxy}));
    }
    rules
}

pub fn router() -> AxumRouter<Arc<ClashState>> {
    AxumRouter::new()
        .route("/ipinfo/refresh", post(ipinfo_refresh))
        .route("/proxy/mode", put(proxy_mode))
        .route("/proxy/acl", get(acl_get).put(acl_put))
        .route("/proxy/{action}", post(proxy_action))
        .route("/service/{action}", post(service_action))
        .route("/core", get(core_info))
        .route("/core/capabilities", get(core_capabilities))
        .route("/core/switch", post(core_switch))
        .route("/core/update", post(core_update))
        .route("/core/update/status", get(core_update_status))
        .route("/system/proxy", get(system_proxy))
        .route("/system/geo", post(system_geo))
        .route("/config/validate", post(config_validate))
        .route("/diagnostics", get(diagnostics))
        .route("/probe/capabilities", get(probe_capabilities))
        .route("/probe/batch", post(probe_batch))
        .route("/probe/cancel", post(probe_cancel))
        .route("/probe/direct", post(probe_direct))
        .route("/providers/proxies/{name}/update", post(provider_update))
        .route("/providers/rules/{name}/update", post(provider_update))
        .route("/profiles", get(profiles_list))
        .route("/profiles/import", post(profile_import))
        .route("/profiles/import-local", post(profile_import_local))
        .route("/profiles/update-all", post(profile_update_all))
        .route("/profiles/{id}/update", post(profile_update))
        .route("/profiles/{id}/apply", post(profile_apply))
        .route(
            "/profiles/{id}/raw",
            get(profile_raw_get).put(profile_raw_put),
        )
        .route(
            "/profiles/{id}",
            axum::routing::patch(profile_patch).delete(profile_delete),
        )
        .route("/backup", get(backup_list).post(backup_create))
        .route("/backup/restore", post(backup_restore))
        .route("/backup/upload", post(backup_upload))
        .route("/backup/download/{name}", get(backup_download))
        .route("/backup/{name}", axum::routing::delete(backup_delete))
}
