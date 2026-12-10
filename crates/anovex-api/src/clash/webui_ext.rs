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

use anovex_dns::message::Message as DnsMessage;
use anovex_dns::name::Name as DnsName;
use anovex_dns::record::{RData, RecordType};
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

fn redact_secrets(text: &str) -> String {
    let mut out = text.to_string();
    for key in ["token=", "secret=", "password=", "key=", "auth="] {
        while let Some(pos) = out.to_ascii_lowercase().find(key) {
            let start = pos + key.len();
            let end = out[start..]
                .find(['&', ' ', '\n', '\r', '"', '\'', ')'])
                .map(|i| start + i)
                .unwrap_or(out.len());
            if start < end && &out[start..end] != "[REDACTED]" {
                out.replace_range(start..end, "[REDACTED]");
            } else {
                break;
            }
        }
    }
    out
}

fn bad(error: impl Into<String>) -> Response {
    (
        StatusCode::BAD_REQUEST,
        Json(json!({"ok": false, "error": redact_secrets(&error.into())})),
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

        // 1. IPv4 geo/owner enrichment — MUST query the specific `ip4` discovered via
        // `cdn-cgi/trace` (e.g. `/geoip/{ip4}`), never a bare `/geoip` endpoint that would
        // return the router's direct China Mobile WAN ISP instead of the proxy exit!
        if !ip4.is_empty() && ip4 != "0.0.0.0" {
            let ip_sb_url = format!("https://api.ip.sb/geoip/{ip4}");
            if let Some(geo) = fetch_json(client, &ip_sb_url).await {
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
                for url in [
                    format!("https://ipwho.is/{ip4}"),
                    format!("https://ipapi.co/{ip4}/json/"),
                    format!("http://ip-api.com/json/{ip4}"),
                ] {
                    if let Some(geo) = fetch_json(client, &url).await {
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
                        if !isp.is_empty() || !org.is_empty() {
                            break;
                        }
                    }
                }
            }
        } else {
            if let Some(geo) = fetch_json(client, "https://api-ipv4.ip.sb/geoip").await {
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

fn effective_hook(state: &ClashState) -> Option<PathBuf> {
    if let Some(path) = &state.transparent_hook {
        if path.is_file() {
            return Some(path.clone());
        }
    }
    let default = PathBuf::from("/usr/libexec/anovex/proxy-rules.sh");
    if default.is_file() {
        Some(default)
    } else {
        None
    }
}

async fn run_hook(hook: &PathBuf, arg: &str) -> Result<String, String> {
    let fut = tokio::process::Command::new(hook).arg(arg).output();
    let out = tokio::time::timeout(Duration::from_secs(8), fut)
        .await
        .map_err(|_| format!("透明代理脚本执行超时 ({arg})"))?
        .map_err(|e| format!("无法执行透明代理脚本: {e}"))?;
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    if out.status.success() {
        Ok(stdout)
    } else {
        let msg = if stderr.trim().is_empty() {
            stdout
        } else {
            stderr
        };
        Err(format!("透明代理脚本失败: {}", msg.trim()))
    }
}

pub(crate) async fn current_proxy_status(state: &ClashState) -> Value {
    let tun_in = super::has_tun(state);
    let Some(hook) = effective_hook(state) else {
        return json!({
            "enabled": false,
            "mode": "off",
            "rulesActive": false,
            "tun": tun_in,
        });
    };
    let Ok(out) = run_hook(&hook, "status").await else {
        return json!({
            "enabled": false,
            "mode": "off",
            "rulesActive": false,
            "tun": tun_in,
        });
    };
    let has_main = out.contains("table inet anovex: PRESENT");
    let has_tun_tbl = out.contains("table inet anovex_tun: PRESENT");
    let active = has_main || has_tun_tbl;
    let mode = if !active {
        "off".to_string()
    } else if has_tun_tbl && !has_main {
        "tun".to_string()
    } else {
        let saved = state.transparent_mode.read().clone();
        if saved == "off" {
            "redirect".to_string()
        } else {
            saved
        }
    };
    json!({
        "enabled": active,
        "mode": mode,
        "rulesActive": active,
        "tun": tun_in || has_tun_tbl,
    })
}

#[derive(Debug, Deserialize)]
struct ModeBody {
    mode: String,
}

/// Applies a transparent-proxy mode through the configured host hook. The core itself never
/// touches netfilter/routing; `transparent_hook` is an operator-provided executable invoked as
/// `HOOK <mode>`. This keeps WebUI mode switching real without hardcoding any system behavior.
#[allow(dead_code)]
async fn apply_transparent_hook(s: &ClashState, mode: &str) -> Result<(), String> {
    let hook = s.transparent_hook.as_ref().ok_or_else(|| {
        "未配置 experimental.clash_api.transparent_hook，无法切换透明代理模式".to_string()
    })?;
    if hook.as_os_str().is_empty() {
        return Err("transparent_hook 为空".to_string());
    }
    let output = TokioCommand::new(hook)
        .arg(mode)
        .output()
        .await
        .map_err(|e| format!("执行透明代理钩子 `{}` 失败: {e}", hook.display()))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stdout = String::from_utf8_lossy(&output.stdout);
        return Err(format!(
            "透明代理钩子 `{} {mode}` 返回 {}: {} {}",
            hook.display(),
            output.status,
            stdout.trim(),
            stderr.trim()
        ));
    }
    *s.transparent_mode.write() = mode.to_string();
    Ok(())
}

fn transparent_mode_path(state: &ClashState) -> PathBuf {
    if let Some(path) = state.config_path.as_deref() {
        if let Some(parent) = path.parent() {
            return parent.join("transparent_mode");
        }
    }
    PathBuf::from("/etc/anovex/transparent_mode")
}

pub(crate) fn save_transparent_mode(state: &ClashState, mode: &str) {
    let path = transparent_mode_path(state);
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let _ = std::fs::write(&path, mode);
}

pub(crate) fn load_transparent_mode(state: &ClashState) -> Option<String> {
    let text = std::fs::read_to_string(transparent_mode_path(state)).ok()?;
    let mode = text.trim().to_string();
    if matches!(
        mode.as_str(),
        "off" | "redirect" | "tproxy" | "both" | "tun"
    ) {
        Some(mode)
    } else {
        None
    }
}

pub(crate) fn spawn_restore_transparent_mode(state: &Arc<ClashState>) {
    let Some(hook) = effective_hook(state) else {
        return;
    };
    let desired = load_transparent_mode(state).unwrap_or_else(|| {
        if super::has_tun(state) {
            "tun".to_string()
        } else {
            "off".to_string()
        }
    });
    if desired == "off" {
        return;
    }
    let st = Arc::clone(state);
    tokio::spawn(async move {
        // Wait briefly for TUN inbound (if configured) to open anovex0.
        tokio::time::sleep(std::time::Duration::from_millis(600)).await;
        if run_hook(&hook, &desired).await.is_ok() {
            *st.transparent_mode.write() = desired;
        }
    });
}

async fn proxy_mode(
    State(s): State<Arc<ClashState>>,
    headers: HeaderMap,
    Json(body): Json<ModeBody>,
) -> Response {
    if !s.authorized_rest(&headers) {
        return deny();
    }
    let hook = effective_hook(&s);
    match body.mode.as_str() {
        "off" => {
            if let Some(hook) = hook {
                if let Err(e) = run_hook(&hook, "off").await {
                    return bad(e);
                }
            }
            *s.transparent_mode.write() = "off".to_string();
            save_transparent_mode(&s, "off");
            Json(json!({"ok": true, "mode": "off", "applied": true})).into_response()
        }
        mode @ ("redirect" | "tproxy" | "both" | "tun") => {
            let Some(hook) = hook else {
                return (
                    StatusCode::NOT_IMPLEMENTED,
                    Json(json!({
                        "ok": false,
                        "supported": false,
                        "mode": body.mode,
                        "error": "透明代理需要宿主机安装 nftables/TPROXY 或 TUN 设备，且未配置 transparent_hook",
                    })),
                )
                    .into_response();
            };
            if let Err(e) = run_hook(&hook, mode).await {
                return bad(e);
            }
            *s.transparent_mode.write() = mode.to_string();
            save_transparent_mode(&s, mode);
            Json(json!({"ok": true, "mode": mode, "applied": true})).into_response()
        }
        other => bad(format!("未知透明代理模式 `{other}`")),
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
    let Some(hook) = effective_hook(&s) else {
        return match action.as_str() {
            "start" | "stop" | "restart" => (
                StatusCode::NOT_IMPLEMENTED,
                Json(json!({
                    "ok": false,
                    "supported": false,
                    "action": action,
                    "error": "透明代理接管需要宿主机配置 transparent_hook 脚本",
                })),
            )
                .into_response(),
            other => bad(format!("未知操作 `{other}`")),
        };
    };
    match action.as_str() {
        "start" => {
            let mode = {
                let saved = s.transparent_mode.read().clone();
                if saved == "off" {
                    if super::has_tun(&s) {
                        "tun".to_string()
                    } else {
                        "redirect".to_string()
                    }
                } else {
                    saved
                }
            };
            if let Err(e) = run_hook(&hook, &mode).await {
                return bad(e);
            }
            *s.transparent_mode.write() = mode.clone();
            save_transparent_mode(&s, &mode);
            Json(json!({"ok": true, "enabled": true, "mode": mode})).into_response()
        }
        "stop" => {
            if let Err(e) = run_hook(&hook, "stop").await {
                return bad(e);
            }
            *s.transparent_mode.write() = "off".to_string();
            save_transparent_mode(&s, "off");
            Json(json!({"ok": true, "enabled": false, "mode": "off"})).into_response()
        }
        "restart" => {
            let mode = {
                let saved = s.transparent_mode.read().clone();
                if saved == "off" {
                    if super::has_tun(&s) {
                        "tun".to_string()
                    } else {
                        "redirect".to_string()
                    }
                } else {
                    saved
                }
            };
            let _ = run_hook(&hook, "stop").await;
            if let Err(e) = run_hook(&hook, &mode).await {
                return bad(e);
            }
            *s.transparent_mode.write() = mode.clone();
            save_transparent_mode(&s, &mode);
            Json(json!({"ok": true, "enabled": true, "mode": mode})).into_response()
        }
        other => bad(format!("未知操作 `{other}`")),
    }
}

pub(crate) fn restart_response(state: &ClashState, mut body: Value) -> Response {
    let procd_managed = !state.supervised && std::path::Path::new("/etc/init.d/anovex").exists();
    if state.supervised || procd_managed {
        let code = if state.supervised { 75 } else { 0 };
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(350)).await;
            std::process::exit(code);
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
        "start" => {
            // `/service/stop` cancels the shutdown token; if it is already cancelled the
            // core is shutting down and cannot be "started" again from here. Report the
            // real state instead of a fabricated `running: true`.
            let running = !s.shutdown.is_cancelled();
            if running {
                Json(json!({"ok": true, "running": true})).into_response()
            } else {
                (
                    StatusCode::CONFLICT,
                    Json(json!({"ok": false, "running": false, "error": "core is stopping; restart via the supervisor"})),
                )
                    .into_response()
            }
        }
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

#[derive(Debug, Clone, serde::Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct WebUiAcl {
    #[serde(default = "default_acl_mode")]
    mode: String,
    #[serde(default)]
    ips: Vec<String>,
    #[serde(default)]
    macs: Vec<String>,
    #[serde(default)]
    bypass_cidrs: Vec<String>,
    #[serde(default)]
    bypass_ports: Vec<String>,
    #[serde(default = "default_true")]
    local_takeover: bool,
}

fn default_acl_mode() -> String {
    "all".to_string()
}

fn default_true() -> bool {
    true
}

impl Default for WebUiAcl {
    fn default() -> Self {
        Self {
            mode: default_acl_mode(),
            ips: Vec::new(),
            macs: Vec::new(),
            bypass_cidrs: Vec::new(),
            bypass_ports: Vec::new(),
            local_takeover: true,
        }
    }
}

fn acl_file_path(state: &ClashState) -> PathBuf {
    if let Some(path) = state.config_path.as_deref() {
        if let Some(parent) = path.parent() {
            return parent.join("acl.json");
        }
    }
    PathBuf::from("/etc/anovex/acl.json")
}

fn load_webui_acl(state: &ClashState) -> WebUiAcl {
    let path = acl_file_path(state);
    if let Ok(text) = std::fs::read_to_string(&path) {
        if let Ok(acl) = serde_json::from_str::<WebUiAcl>(&text) {
            return acl;
        }
    }
    let rules = state.system.acl.read().clone();
    let ips: Vec<String> = rules
        .iter()
        .filter(|rule| rule.matcher == "ip" || rule.matcher == "host")
        .map(|rule| rule.value.clone())
        .collect();
    WebUiAcl {
        ips,
        ..WebUiAcl::default()
    }
}

async fn acl_get(State(s): State<Arc<ClashState>>, headers: HeaderMap) -> Response {
    if !s.authorized_rest(&headers) {
        return deny();
    }
    let acl = load_webui_acl(&s);
    let rules = s.system.acl.read().clone();
    let active_mode = s.transparent_mode.read().clone();
    let applies = active_mode != "off" && effective_hook(&s).is_some();
    Json(json!({
        "acl": acl,
        "applies": applies,
        "supported": true,
        "read_only": false,
        "transparentMode": active_mode,
        "rules": rules,
    }))
    .into_response()
}

async fn acl_put(
    State(s): State<Arc<ClashState>>,
    headers: HeaderMap,
    Json(body): Json<WebUiAcl>,
) -> Response {
    if !s.authorized_rest(&headers) {
        return deny();
    }
    let mode = body.mode.trim().to_ascii_lowercase();
    if !matches!(mode.as_str(), "all" | "allow" | "block") {
        return bad(format!("不支持的 ACL 模式 `{}`", body.mode));
    }
    if mode == "allow" && body.ips.is_empty() && body.macs.is_empty() {
        return bad("白名单模式下客户端 IP/MAC 列表不能为空，避免整个局域网意外直连");
    }
    let normalized = WebUiAcl {
        mode: mode.clone(),
        ips: body
            .ips
            .into_iter()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
            .collect(),
        macs: body
            .macs
            .into_iter()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
            .collect(),
        bypass_cidrs: body
            .bypass_cidrs
            .into_iter()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
            .collect(),
        bypass_ports: body
            .bypass_ports
            .into_iter()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
            .collect(),
        local_takeover: body.local_takeover,
    };

    let path = acl_file_path(&s);
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let payload = match serde_json::to_string_pretty(&normalized) {
        Ok(text) => text,
        Err(e) => return bad(format!("序列化 ACL 失败: {e}")),
    };
    if let Err(e) = std::fs::write(&path, payload) {
        return bad(format!("写入 ACL 文件 `{}` 失败: {e}", path.display()));
    }

    // Sync into runtime ACL registry so `/acl` stays consistent.
    {
        let mut acl_rules = s.system.acl.write();
        acl_rules.clear();
        let action = if mode == "block" { "direct" } else { "proxy" };
        for (idx, ip) in normalized.ips.iter().enumerate() {
            acl_rules.push(super::system::AclRule {
                id: format!("webui-ip-{idx}"),
                matcher: "ip".to_string(),
                value: ip.clone(),
                action: action.to_string(),
            });
        }
    }

    let active_mode = s.transparent_mode.read().clone();
    let mut applied = false;
    if active_mode != "off" {
        if let Some(hook) = effective_hook(&s) {
            if let Err(e) = run_hook(&hook, &active_mode).await {
                return bad(format!("ACL 已保存，但重建防火墙规则失败: {e}"));
            }
            applied = true;
        }
    }

    Json(json!({
        "ok": true,
        "acl": normalized,
        "applied": applied,
        "applies": active_mode != "off",
    }))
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
    let dir = s
        .config_path
        .as_ref()
        .and_then(|p| p.parent())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/etc/anovex"));
    let task = s.tasks.create("system.geo", "更新 GeoIP / GeoSite");
    let task_id = task.id.clone();
    let response_id = task.id.clone();
    let state = s.clone();
    tokio::spawn(async move {
        let client = match reqwest::Client::builder()
            .timeout(Duration::from_secs(60))
            .user_agent("ANOVEX/1.0")
            .build()
        {
            Ok(c) => c,
            Err(e) => {
                state.tasks.fail(&task_id, e.to_string());
                return;
            }
        };
        let targets = [
            (
                "GeoIP.dat",
                "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geoip.dat",
            ),
            (
                "GeoSite.dat",
                "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geosite.dat",
            ),
        ];
        for (idx, (filename, url)) in targets.iter().enumerate() {
            match client.get(*url).send().await {
                Ok(resp) if resp.status().is_success() => match resp.bytes().await {
                    Ok(bytes) if !bytes.is_empty() => {
                        let tmp = dir.join(format!("{filename}.tmp"));
                        let dst = dir.join(filename);
                        if let Err(e) =
                            std::fs::write(&tmp, &bytes).and_then(|_| std::fs::rename(&tmp, &dst))
                        {
                            state
                                .tasks
                                .fail(&task_id, format!("写入 {filename} 失败: {e}"));
                            return;
                        }
                    }
                    Ok(_) => {
                        state
                            .tasks
                            .fail(&task_id, format!("{filename} 下载内容为空"));
                        return;
                    }
                    Err(e) => {
                        state
                            .tasks
                            .fail(&task_id, format!("读取 {filename} 失败: {e}"));
                        return;
                    }
                },
                Ok(resp) => {
                    state
                        .tasks
                        .fail(&task_id, format!("{filename} 返回 HTTP {}", resp.status()));
                    return;
                }
                Err(e) => {
                    state
                        .tasks
                        .fail(&task_id, format!("下载 {filename} 失败: {e}"));
                    return;
                }
            }
            state
                .tasks
                .set_progress(&task_id, if idx == 0 { 50 } else { 95 });
        }
        state.tasks.finish(&task_id, json!({"ok": true}));
    });
    Json(json!({"ok": true, "taskId": response_id})).into_response()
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

/// GET /dns/raw — the complete native `DnsOptions` section (sing-box shape), not the mihomo
/// projection. Every field the core understands is returned so the WebUI can edit all of it.
async fn dns_raw_get(State(s): State<Arc<ClashState>>, headers: HeaderMap) -> Response {
    if !s.authorized_rest(&headers) {
        return deny();
    }
    let cfg = config_json(&s);
    let dns = cfg.get("dns").cloned().unwrap_or_else(|| json!({}));
    Json(json!({
        "running": s.dns.is_some(),
        "dns": dns,
        "supported_types": anovex_option::dns::SUPPORTED_DNS_TYPES,
    }))
    .into_response()
}

/// PUT /dns/raw — replace the whole `[dns]` section with an editor-supplied native object.
/// Body may be `{"dns": {...}}` or the bare dns object. Validated by the real core parser.
async fn dns_raw_put(
    State(s): State<Arc<ClashState>>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    if !s.authorized_rest(&headers) {
        return deny();
    }
    let dns = body.get("dns").unwrap_or(&body);
    match apply_dns_raw(&s, dns) {
        Ok(result) => restart_response(&s, result),
        Err(error) => (
            StatusCode::BAD_REQUEST,
            Json(json!({"ok": false, "error": error})),
        )
            .into_response(),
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

/// Converts a JSON value into an equivalent `toml::Value`. JSON numbers become TOML integers
/// or floats, objects become tables, arrays stay arrays. Used by the native DNS editor so the
/// full `DnsOptions` surface can be persisted into the live TOML document without a hand-written
/// per-field mapper (which would drift from the option structs as they evolve).
fn dns_json_to_toml(value: &Value) -> Result<toml::Value, String> {
    match value {
        Value::Null => Err("null 不能写入 TOML".into()),
        Value::Bool(b) => Ok(toml::Value::Boolean(*b)),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                Ok(toml::Value::Integer(i))
            } else if let Some(f) = n.as_f64() {
                Ok(toml::Value::Float(f))
            } else {
                Err(format!("数字 {n} 超出 TOML 范围"))
            }
        }
        Value::String(s) => Ok(toml::Value::String(s.clone())),
        Value::Array(items) => items
            .iter()
            .map(dns_json_to_toml)
            .collect::<Result<Vec<_>, _>>()
            .map(toml::Value::Array),
        Value::Object(map) => {
            let mut table = toml::Table::new();
            for (key, val) in map {
                // Skip empty optional collections the editor emits but that would create
                // meaningless empty arrays/tables in the file.
                match val {
                    // The WebUI sends `null` for every untouched optional field; drop
                    // them instead of failing the save (TOML has no null).
                    Value::Null => continue,
                    Value::Array(a) if a.is_empty() => continue,
                    Value::Object(o) if o.is_empty() => continue,
                    _ => {}
                }
                table.insert(key.clone(), dns_json_to_toml(val)?);
            }
            Ok(toml::Value::Table(table))
        }
    }
}

/// Merges a native `DnsOptions` JSON into the given config TOML text and validates the result
/// with the real core parser. Kept state-free so validation can be unit-tested directly.
fn merge_dns_raw_into_config(text: &str, dns: &Value) -> Result<String, String> {
    let dns_table = match dns_json_to_toml(dns)? {
        toml::Value::Table(t) => t,
        _ => return Err("dns 必须是对象".into()),
    };
    let mut table: toml::Table = toml::from_str(text).map_err(|e| format!("配置解析失败: {e}"))?;
    table.insert("dns".into(), toml::Value::Table(dns_table));
    let merged = toml::to_string_pretty(&table).map_err(|e| e.to_string())?;
    let config = anovex_option::Config::parse_str(&merged).map_err(|e| format!("配置无效: {e}"))?;
    config
        .validate()
        .map_err(|e| format!("配置校验失败: {e}"))?;
    Ok(merged)
}

/// Replaces the whole `[dns]` section with the editor's native `DnsOptions` JSON, validates the
/// resulting config against the real core parser, then writes it back. Returns the standard
/// restart response so procd restarts the process with the new DNS config.
pub(crate) fn apply_dns_raw(state: &ClashState, dns: &Value) -> Result<Value, String> {
    let text = state_config_text(state)?;
    let merged = merge_dns_raw_into_config(&text, dns)?;
    write_config_text(state, &merged)?;
    Ok(json!({"ok": true, "restartRequired": true}))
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
    let current_flags: [(&str, bool); 1] = [("systemProxy", false)];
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
        if !matches!(value, "proxy" | "off" | "direct") {
            return Err(format!("未知 ipv6Mode `{value}`"));
        }
    }
    if let Some(value) = patch.get("quic").and_then(|v| v.as_str()) {
        if !matches!(value, "proxy" | "reject" | "bypass") {
            return Err(format!("未知 quic 策略 `{value}`"));
        }
    }
    if let Some(value) = patch.get("tunStack").and_then(|v| v.as_str()) {
        // The core ships a single userspace (gVisor-like) stack; `system` and `mixed`
        // are names from other kernels and must not be acknowledged.
        if !matches!(value, "userspace" | "gvisor") {
            return Err(format!(
                "`tunStack={value}` 不受支持：内核仅实现 userspace / gvisor 栈"
            ));
        }
    }
    // Stack only exists on a TUN inbound: without one there is nothing to rewrite, so
    // report it instead of forcing a pointless restart.
    if let Some(stack) = patch.get("tunStack").and_then(|v| v.as_str()) {
        let tun_enabled = patch.get("tun").and_then(|v| v.as_bool()).unwrap_or(false);
        if !tun_enabled && !super::has_tun(state) {
            return Ok(json!({
                "ok": true,
                "restartRequired": false,
                "warnings": [format!("TUN 未启用，协议栈 `{stack}` 保存后将在启用 TUN 时生效")],
            }));
        }
    }

    let dns_patch = patch.get("dns").and_then(|v| v.as_object());
    if let Some(dns) = dns_patch {
        for key in ["fake-ip-filter", "fallback-filter", "default-nameserver"] {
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
    if let Some(tun) = patch.get("tun").and_then(|v| v.as_bool()) {
        if tun != super::has_tun(state) {
            changed = true;
        }
    }
    if let Some(ipv6) = patch.get("ipv6").and_then(|v| v.as_bool()) {
        if ipv6 != super::ipv6_enabled(state) {
            changed = true;
        }
    }
    if let Some(v6_mode) = patch.get("ipv6Mode").and_then(|v| v.as_str()) {
        if v6_mode != super::ipv6_mode(state) {
            changed = true;
        }
    }
    if let Some(quic) = patch.get("quic").and_then(|v| v.as_str()) {
        if quic != super::quic_mode(state) {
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
        if dns
            .get("direct-nameserver")
            .and_then(|v| v.as_array())
            .is_some()
            || dns.get("fallback").and_then(|v| v.as_array()).is_some()
            || dns
                .get("nameserver-policy")
                .and_then(|v| v.as_object())
                .is_some()
            || dns
                .get("ipv6")
                .and_then(|v| v.as_bool())
                .is_some_and(|v| Some(v) != ui_dns_now.get("ipv6").and_then(|c| c.as_bool()))
            || dns
                .get("enhanced-mode")
                .and_then(|v| v.as_str())
                .is_some_and(|m| m != super::dns_mode(state))
        {
            changed = true;
        }
        if let Some(enable) = dns.get("enable").and_then(|v| v.as_bool()) {
            if Some(enable) != ui_dns_now.get("enable").and_then(|v| v.as_bool()) {
                changed = true;
            }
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
        let mut updated = false;
        if let Some(inbounds) = table.get_mut("inbounds").and_then(|v| v.as_array_mut()) {
            for inbound in inbounds.iter_mut() {
                if inbound.get("type").and_then(|t| t.as_str()) == Some("mixed") {
                    if let Some(inbound) = inbound.as_table_mut() {
                        inbound.insert("listen_port".into(), toml::Value::Integer(port as i64));
                        updated = true;
                    }
                }
            }
        }
        if !updated {
            warnings.push(format!(
                "配置里没有 mixed 入站，混合端口 {port} 未写入；请先在订阅/配置中保留 mixed-in"
            ));
        }
    }
    if let Some(allow) = patch.get("allowLan").and_then(|v| v.as_bool()) {
        let mut updated = 0;
        if let Some(inbounds) = table.get_mut("inbounds").and_then(|v| v.as_array_mut()) {
            for inbound in inbounds.iter_mut() {
                let kind = inbound.get("type").and_then(|t| t.as_str()).unwrap_or("");
                if matches!(kind, "mixed" | "socks" | "http") {
                    if let Some(inbound) = inbound.as_table_mut() {
                        inbound.insert(
                            "listen".into(),
                            toml::Value::String(if allow { "0.0.0.0" } else { "127.0.0.1" }.into()),
                        );
                        updated += 1;
                    }
                }
            }
        }
        if updated == 0 {
            warnings.push("配置里没有 mixed/socks/http 入站，局域网开关未写入".into());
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
    if let Some(tun) = patch.get("tun").and_then(|v| v.as_bool()) {
        if tun != super::has_tun(state) {
            let inbounds = table
                .entry("inbounds")
                .or_insert_with(|| toml::Value::Array(Vec::new()));
            if let Some(list) = inbounds.as_array_mut() {
                if tun {
                    let exists = list
                        .iter()
                        .any(|i| i.get("type").and_then(|t| t.as_str()) == Some("tun"));
                    if !exists {
                        let stack = patch
                            .get("tunStack")
                            .and_then(|v| v.as_str())
                            .unwrap_or("userspace");
                        let mut entry = toml::Table::new();
                        entry.insert("tag".into(), toml::Value::String("tun-in".into()));
                        entry.insert("type".into(), toml::Value::String("tun".into()));
                        entry.insert(
                            "interface_name".into(),
                            toml::Value::String("anovex0".into()),
                        );
                        entry.insert("mtu".into(), toml::Value::Integer(9000));
                        entry.insert("stack".into(), toml::Value::String(stack.to_string()));
                        list.push(toml::Value::Table(entry));
                    }
                    if load_transparent_mode(state).as_deref().unwrap_or("off") == "off" {
                        save_transparent_mode(state, "tun");
                    } else {
                        warnings.push(format!(
                            "已写入 TUN 入站，但当前透明代理模式仍为 {}；如需三层接管请切换模式",
                            load_transparent_mode(state).unwrap_or_else(|| "off".into())
                        ));
                    }
                } else {
                    list.retain(|i| i.get("type").and_then(|t| t.as_str()) != Some("tun"));
                    if load_transparent_mode(state).as_deref() == Some("tun") {
                        save_transparent_mode(state, "off");
                    }
                }
            }
        }
    }
    if let Some(stack) = patch.get("tunStack").and_then(|v| v.as_str()) {
        let mut applied = false;
        if let Some(inbounds) = table.get_mut("inbounds").and_then(|v| v.as_array_mut()) {
            for inbound in inbounds.iter_mut() {
                if inbound.get("type").and_then(|t| t.as_str()) == Some("tun") {
                    if let Some(inbound) = inbound.as_table_mut() {
                        inbound.insert("stack".into(), toml::Value::String(stack.to_string()));
                        applied = true;
                    }
                }
            }
        }
        if !applied
            && patch
                .get("tun")
                .and_then(|v| v.as_bool())
                .unwrap_or_else(|| super::has_tun(state))
        {
            warnings.push(format!("TUN 未启用，协议栈 `{stack}` 将在启用 TUN 时生效"));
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
                // Disabling the engine stops the listeners only. Upstreams, groups, rules and
                // the final target stay in the file so re-enabling does not lose the setup.
                for key in ["listen", "listen_port", "doh_listen", "doh_listen_port"] {
                    dns_table.remove(key);
                }
                dns_table.insert("auto_listen".into(), toml::Value::Boolean(false));
            } else {
                if dns_enabled == Some(true) {
                    dns_table.insert("auto_listen".into(), toml::Value::Boolean(true));
                }
                let mut existing_servers = dns_table
                    .get("servers")
                    .and_then(|v| v.as_array())
                    .cloned()
                    .unwrap_or_default();
                if let Some(ns_ipv6) = dns.get("ipv6").and_then(|v| v.as_bool()) {
                    dns_table.insert("disable_ipv6".into(), toml::Value::Boolean(!ns_ipv6));
                }
                if let Some(names) = dns.get("nameserver").and_then(|v| v.as_array()) {
                    let addrs: Vec<String> = names
                        .iter()
                        .filter_map(|v| v.as_str())
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_string)
                        .collect();
                    if !addrs.is_empty() {
                        existing_servers.retain(|s| {
                            !s.get("tag")
                                .and_then(|v| v.as_str())
                                .is_some_and(|t| t.starts_with("ns-"))
                        });
                        for (idx, addr) in addrs.iter().enumerate() {
                            // Keep one tag per address: re-saving an unchanged page must not
                            // pile up `ns-0..ns-N` duplicates of upstreams the config already has.
                            let present = existing_servers.iter().any(|s| {
                                s.get("address").and_then(|v| v.as_str()) == Some(addr.as_str())
                            });
                            if present {
                                continue;
                            }
                            let mut entry = toml::Table::new();
                            entry.insert("tag".into(), toml::Value::String(format!("ns-{idx}")));
                            entry.insert("address".into(), toml::Value::String(addr.clone()));
                            existing_servers.push(toml::Value::Table(entry));
                        }
                        if !dns_table.contains_key("final") {
                            dns_table.insert("final".into(), toml::Value::String("ns-0".into()));
                        }
                    }
                }
                if let Some(directs) = dns.get("direct-nameserver").and_then(|v| v.as_array()) {
                    existing_servers.retain(|s| {
                        !s.get("tag")
                            .and_then(|v| v.as_str())
                            .is_some_and(|t| t.starts_with("direct-"))
                    });
                    for (idx, addr) in directs.iter().filter_map(|v| v.as_str()).enumerate() {
                        let mut entry = toml::Table::new();
                        entry.insert("tag".into(), toml::Value::String(format!("direct-{idx}")));
                        entry.insert("address".into(), toml::Value::String(addr.to_string()));
                        existing_servers.push(toml::Value::Table(entry));
                    }
                    if !directs.is_empty() {
                        let rules = dns_table
                            .entry("rules")
                            .or_insert_with(|| toml::Value::Array(Vec::new()));
                        if let Some(arr) = rules.as_array_mut() {
                            arr.retain(|r| {
                                !r.get("geosite")
                                    .and_then(|v| v.as_array())
                                    .is_some_and(|g| g.iter().any(|x| x.as_str() == Some("cn")))
                            });
                            let mut cn_rule = toml::Table::new();
                            cn_rule.insert(
                                "geosite".into(),
                                toml::Value::Array(vec![toml::Value::String("cn".into())]),
                            );
                            cn_rule.insert("server".into(), toml::Value::String("direct-0".into()));
                            arr.insert(0, toml::Value::Table(cn_rule));
                        }
                    }
                }
                if let Some(fbs) = dns.get("fallback").and_then(|v| v.as_array()) {
                    existing_servers.retain(|s| {
                        !s.get("tag")
                            .and_then(|v| v.as_str())
                            .is_some_and(|t| t.starts_with("fb-"))
                    });
                    for (idx, addr) in fbs.iter().filter_map(|v| v.as_str()).enumerate() {
                        let mut entry = toml::Table::new();
                        entry.insert("tag".into(), toml::Value::String(format!("fb-{idx}")));
                        entry.insert("address".into(), toml::Value::String(addr.to_string()));
                        existing_servers.push(toml::Value::Table(entry));
                    }
                }
                if let Some(policy_obj) = dns.get("nameserver-policy").and_then(|v| v.as_object()) {
                    existing_servers.retain(|s| {
                        !s.get("tag")
                            .and_then(|v| v.as_str())
                            .is_some_and(|t| t.starts_with("policy-"))
                    });
                    let rules = dns_table
                        .entry("rules")
                        .or_insert_with(|| toml::Value::Array(Vec::new()));
                    if let Some(arr) = rules.as_array_mut() {
                        arr.retain(|r| {
                            !r.get("server")
                                .and_then(|v| v.as_str())
                                .is_some_and(|s| s.starts_with("policy-"))
                        });
                        for (idx, (pattern, servers_val)) in policy_obj.iter().enumerate() {
                            let addr = servers_val
                                .as_array()
                                .and_then(|a| a.first())
                                .and_then(|v| v.as_str())
                                .or_else(|| servers_val.as_str())
                                .unwrap_or("")
                                .trim();
                            if addr.is_empty() {
                                continue;
                            }
                            let tag = format!("policy-{idx}");
                            let mut srv = toml::Table::new();
                            srv.insert("tag".into(), toml::Value::String(tag.clone()));
                            srv.insert("address".into(), toml::Value::String(addr.to_string()));
                            existing_servers.push(toml::Value::Table(srv));

                            let mut rule = toml::Table::new();
                            if let Some(gs) = pattern.strip_prefix("geosite:") {
                                rule.insert(
                                    "geosite".into(),
                                    toml::Value::Array(vec![toml::Value::String(gs.to_string())]),
                                );
                            } else if let Some(suf) = pattern.strip_prefix("+.") {
                                rule.insert(
                                    "domain_suffix".into(),
                                    toml::Value::Array(vec![toml::Value::String(suf.to_string())]),
                                );
                            } else {
                                rule.insert(
                                    "domain".into(),
                                    toml::Value::Array(vec![toml::Value::String(pattern.clone())]),
                                );
                            }
                            rule.insert("server".into(), toml::Value::String(tag));
                            arr.insert(0, toml::Value::Table(rule));
                        }
                    }
                }
                // Self-developed Real-IP DNS engine: strip any legacy fakeip server/rules.
                existing_servers
                    .retain(|s| s.get("type").and_then(|v| v.as_str()) != Some("fakeip"));
                if let Some(rules) = dns_table.get_mut("rules").and_then(|v| v.as_array_mut()) {
                    rules.retain(|r| r.get("server").and_then(|v| v.as_str()) != Some("fakeip"));
                }
                dns_table.insert("servers".into(), toml::Value::Array(existing_servers));
            }
        }
    }
    // Wire top-level ipv6, ipv6Mode, and quic into dns.disable_ipv6 and route.rules.
    let req_ipv6 = patch.get("ipv6").and_then(|v| v.as_bool());
    let req_v6_mode = patch.get("ipv6Mode").and_then(|v| v.as_str());
    if req_ipv6.is_some() || req_v6_mode.is_some() {
        let disable_v6 = req_ipv6 == Some(false) || req_v6_mode == Some("off");
        if let Some(dns_table) = table
            .entry("dns")
            .or_insert_with(|| toml::Value::Table(toml::Table::new()))
            .as_table_mut()
        {
            dns_table.insert("disable_ipv6".into(), toml::Value::Boolean(disable_v6));
        }
        let route_table = table
            .entry("route")
            .or_insert_with(|| toml::Value::Table(toml::Table::new()));
        if let Some(route_table) = route_table.as_table_mut() {
            let rules = route_table
                .entry("rules")
                .or_insert_with(|| toml::Value::Array(Vec::new()));
            if let Some(arr) = rules.as_array_mut() {
                arr.retain(|r| {
                    !r.get("ip_cidr")
                        .and_then(|v| v.as_array())
                        .is_some_and(|a| a.len() == 1 && a[0].as_str() == Some("::/0"))
                });
                let target_ob = if disable_v6 {
                    Some("reject")
                } else if req_v6_mode == Some("direct") {
                    Some("direct")
                } else {
                    None
                };
                if let Some(ob) = target_ob {
                    let mut rule = toml::Table::new();
                    rule.insert(
                        "ip_cidr".into(),
                        toml::Value::Array(vec![toml::Value::String("::/0".into())]),
                    );
                    rule.insert("outbound".into(), toml::Value::String(ob.into()));
                    arr.insert(0, toml::Value::Table(rule));
                }
            }
        }
    }
    if let Some(quic) = patch.get("quic").and_then(|v| v.as_str()) {
        let route_table = table
            .entry("route")
            .or_insert_with(|| toml::Value::Table(toml::Table::new()));
        if let Some(route_table) = route_table.as_table_mut() {
            let rules = route_table
                .entry("rules")
                .or_insert_with(|| toml::Value::Array(Vec::new()));
            if let Some(arr) = rules.as_array_mut() {
                arr.retain(|r| {
                    !r.get("protocol")
                        .and_then(|v| v.as_array())
                        .is_some_and(|a| a.len() == 1 && a[0].as_str() == Some("quic"))
                });
                let target_ob = match quic {
                    "reject" => Some("reject"),
                    "bypass" => Some("direct"),
                    _ => None,
                };
                if let Some(ob) = target_ob {
                    let mut rule = toml::Table::new();
                    rule.insert(
                        "protocol".into(),
                        toml::Value::Array(vec![toml::Value::String("quic".into())]),
                    );
                    rule.insert("outbound".into(), toml::Value::String(ob.into()));
                    arr.insert(0, toml::Value::Table(rule));
                }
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
// Kernel section editor (testing / recovery / cache_file / log / api)
// ---------------------------------------------------------------------------

/// Sections the WebUI "内核参数" page owns. They were config-file-only before.
const EDITABLE_SECTIONS: [(&str, &str); 7] = [
    ("log", "log"),
    ("testing", "testing"),
    ("recovery", "recovery"),
    ("cacheFile", "cache_file"),
    ("clashApi", "clash_api"),
    ("v2rayApi", "v2ray_api"),
    // Route rules are edited as JSON from the rules page; the core parser still validates
    // every rule before the file is written.
    ("route", "route"),
];

pub(crate) async fn config_sections_get(
    State(s): State<Arc<ClashState>>,
    headers: HeaderMap,
) -> Response {
    if !s.authorized_rest(&headers) {
        return deny();
    }
    let cfg = super::config_json(&s);
    let experimental = cfg
        .get("experimental")
        .cloned()
        .unwrap_or_else(|| json!({}));
    Json(json!({
        "log": cfg.get("log").cloned().unwrap_or_else(|| json!({})),
        "testing": cfg.get("testing").cloned().unwrap_or_else(|| json!({})),
        "recovery": cfg.get("recovery").cloned().unwrap_or_else(|| json!({})),
        "cacheFile": experimental.get("cache_file").cloned().unwrap_or_else(|| json!({})),
        "clashApi": experimental.get("clash_api").cloned().unwrap_or_else(|| json!({})),
        "v2rayApi": experimental.get("v2ray_api").cloned().unwrap_or_else(|| json!({})),
        "route": cfg.get("route").cloned().unwrap_or_else(|| json!({})),
    }))
    .into_response()
}

pub(crate) async fn config_sections_put(
    State(s): State<Arc<ClashState>>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    if !s.authorized_rest(&headers) {
        return deny();
    }
    match apply_config_sections(&s, &body) {
        Ok(result) => {
            if result.get("restartRequired") == Some(&json!(false)) {
                Json(result).into_response()
            } else {
                restart_response(&s, result)
            }
        }
        Err(error) => (
            StatusCode::BAD_REQUEST,
            Json(json!({"ok": false, "error": error})),
        )
            .into_response(),
    }
}

fn merge_toml_table(
    target: &mut toml::Table,
    patch: &serde_json::Map<String, Value>,
) -> Result<(), String> {
    for (key, value) in patch {
        match value {
            Value::Null => {
                target.remove(key);
            }
            Value::Object(map) => {
                let entry = target
                    .entry(key.clone())
                    .or_insert_with(|| toml::Value::Table(toml::Table::new()));
                match entry.as_table_mut() {
                    Some(table) => merge_toml_table(table, map)?,
                    None => {
                        let mut table = toml::Table::new();
                        merge_toml_table(&mut table, map)?;
                        *entry = toml::Value::Table(table);
                    }
                }
            }
            other => {
                target.insert(key.clone(), dns_json_to_toml(other)?);
            }
        }
    }
    Ok(())
}

pub(crate) fn apply_config_sections(state: &ClashState, body: &Value) -> Result<Value, String> {
    let text = state_config_text(state)?;
    let mut table: toml::Table = toml::from_str(&text).map_err(|e| format!("配置解析失败: {e}"))?;
    let mut touched = false;
    for (ui_key, toml_key) in EDITABLE_SECTIONS {
        let Some(section) = body.get(ui_key).and_then(|v| v.as_object()) else {
            continue;
        };
        touched = true;
        if matches!(ui_key, "cacheFile" | "clashApi" | "v2rayApi") {
            let experimental = table
                .entry("experimental")
                .or_insert_with(|| toml::Value::Table(toml::Table::new()));
            let Some(experimental) = experimental.as_table_mut() else {
                return Err("experimental 不是表".into());
            };
            let entry = experimental
                .entry(toml_key)
                .or_insert_with(|| toml::Value::Table(toml::Table::new()));
            let Some(entry) = entry.as_table_mut() else {
                return Err(format!("experimental.{toml_key} 不是表"));
            };
            merge_toml_table(entry, section)?;
            // An empty table would serialize as a bare header and still enables the
            // feature in some cases; drop it instead.
            if entry.is_empty() {
                experimental.remove(toml_key);
            }
        } else {
            let entry = table
                .entry(toml_key)
                .or_insert_with(|| toml::Value::Table(toml::Table::new()));
            let Some(entry) = entry.as_table_mut() else {
                return Err(format!("{toml_key} 不是表"));
            };
            merge_toml_table(entry, section)?;
        }
    }
    if !touched {
        return Ok(json!({"ok": true, "restartRequired": false}));
    }
    let merged = toml::to_string_pretty(&table).map_err(|e| e.to_string())?;
    let config = anovex_option::Config::parse_str(&merged).map_err(|e| format!("配置无效: {e}"))?;
    config
        .validate()
        .map_err(|e| format!("配置校验失败: {e}"))?;
    write_config_text(state, &merged)?;
    Ok(json!({"ok": true, "restartRequired": true}))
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

fn expand_probe_members(router: &anovex_route::Router, target: &str) -> Vec<String> {
    let mut visited = std::collections::HashSet::new();
    let mut out = Vec::new();
    let mut seen_nodes = std::collections::HashSet::new();

    fn walk(
        router: &anovex_route::Router,
        tag: &str,
        visited: &mut std::collections::HashSet<String>,
        seen_nodes: &mut std::collections::HashSet<String>,
        out: &mut Vec<String>,
    ) {
        if !visited.insert(tag.to_string()) {
            return;
        }
        let Some(ob) = router.outbound(tag) else {
            return;
        };
        if let Some(info) = ob.group_info() {
            for m in info.members {
                walk(router, &m, visited, seen_nodes, out);
            }
        } else if !matches!(
            ob.kind(),
            anovex_route::OutboundKind::Direct | anovex_route::OutboundKind::Block
        ) && seen_nodes.insert(tag.to_string())
        {
            out.push(tag.to_string());
        }
    }

    let trimmed = target.trim();
    if trimmed.is_empty() || trimmed == "all" || trimmed == "全部" {
        for tag in router.tags() {
            walk(router, &tag, &mut visited, &mut seen_nodes, &mut out);
        }
    } else if router.outbound(trimmed).is_some() {
        walk(router, trimmed, &mut visited, &mut seen_nodes, &mut out);
    } else {
        // Fallback: allow probing a single tag directly if it exists.
        out.push(trimmed.to_string());
    }
    out
}

async fn probe_batch(
    State(s): State<Arc<ClashState>>,
    headers: HeaderMap,
    Json(body): Json<ProbeBatchBody>,
) -> Response {
    if !s.authorized_rest(&headers) {
        return deny();
    }
    let members = expand_probe_members(&s.router, &body.group);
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
    #[serde(default, rename = "dnsServer")]
    dns_server: Option<String>,
    #[serde(default)]
    qtype: Option<String>,
}

/// Split a `host[:port]` DNS endpoint. Bare hosts (and IPv6 literals without a port) keep
/// the classic 53 default so `1.1.1.1` and `127.0.0.1:1053` both work.
fn parse_dns_endpoint(raw: &str) -> Result<(String, u16), String> {
    let raw = raw.trim();
    if raw.is_empty() {
        return Err("DNS server is empty".into());
    }
    if let Some(rest) = raw.strip_prefix('[') {
        let (host, tail) = rest
            .split_once(']')
            .ok_or_else(|| format!("bad DNS server `{raw}`"))?;
        let port = tail
            .strip_prefix(':')
            .map(|p| p.parse::<u16>().map_err(|_| format!("bad port in `{raw}`")))
            .transpose()?
            .unwrap_or(53);
        return Ok((host.to_string(), port));
    }
    match raw.rsplit_once(':') {
        Some((host, port)) if !host.is_empty() && !port.contains(':') => {
            let port = port
                .parse::<u16>()
                .map_err(|_| format!("bad port in `{raw}`"))?;
            Ok((host.to_string(), port))
        }
        _ => Ok((raw.to_string(), 53)),
    }
}

fn render_record(record: &anovex_dns::message::Record) -> Option<String> {
    Some(match &record.rdata {
        RData::A(ip) => format!("A {ip}"),
        RData::Aaaa(ip) => format!("AAAA {ip}"),
        RData::Cname(name) => format!("CNAME {name}"),
        RData::Ns(name) => format!("NS {name}"),
        RData::Ptr(name) => format!("PTR {name}"),
        RData::Mx {
            preference,
            exchange,
        } => format!("MX {preference} {exchange}"),
        RData::Txt(chunks) => format!("TXT \"{}\"", chunks.join(" ")),
        RData::Srv {
            priority,
            weight,
            port,
            target,
        } => format!("SRV {priority} {weight} {port} {target}"),
        RData::Soa { mname, .. } => format!("SOA {mname}"),
        _ => return None,
    })
}

/// One-shot DNS probe against an arbitrary resolver. UDP first, TCP retry on truncation —
/// this is what the WebUI "网络诊断 → DNS" mode reports (server, rcode and real records).
pub(crate) async fn dns_probe_once(
    server: &str,
    domain: &str,
    qtype: &str,
    timeout: Duration,
) -> Result<Value, String> {
    let name = DnsName::parse(domain).map_err(|e| format!("bad domain `{domain}`: {e}"))?;
    let qtype_parsed = RecordType::parse(qtype).map_err(|e| format!("bad qtype: {e}"))?;
    let (host, port) = parse_dns_endpoint(server)?;
    let addr = tokio::net::lookup_host((host.as_str(), port))
        .await
        .map_err(|e| format!("resolve `{host}:{port}`: {e}"))?
        .next()
        .ok_or_else(|| format!("`{host}:{port}` has no address"))?;

    let id = (rand::random::<u16>()) | 1;
    let query = DnsMessage::new_query(id, name.clone(), qtype_parsed).to_bytes();

    let started = Instant::now();
    let mut transport = "udp";
    let mut truncated = false;
    let buf = {
        let sock = tokio::net::UdpSocket::bind("0.0.0.0:0")
            .await
            .map_err(|e| format!("bind UDP: {e}"))?;
        sock.connect(addr)
            .await
            .map_err(|e| format!("connect {addr}: {e}"))?;
        sock.send(&query)
            .await
            .map_err(|e| format!("send to {addr}: {e}"))?;
        let mut buf = vec![0u8; 4096];
        match tokio::time::timeout(timeout, sock.recv(&mut buf)).await {
            Ok(Ok(n)) => {
                buf.truncate(n);
                buf
            }
            Ok(Err(e)) => return Err(format!("recv from {addr}: {e}")),
            Err(_) => return Err(format!("timeout after {} ms", timeout.as_millis())),
        }
    };
    let mut reply = DnsMessage::parse(&buf).map_err(|e| format!("parse reply: {e}"))?;
    if reply.truncated() {
        truncated = true;
        transport = "tcp";
        let mut stream = tokio::time::timeout(timeout, tokio::net::TcpStream::connect(addr))
            .await
            .map_err(|_| "TCP retry connect timeout".to_string())?
            .map_err(|e| format!("TCP retry connect {addr}: {e}"))?;
        let mut framed = Vec::with_capacity(query.len() + 2);
        framed.extend_from_slice(&(query.len() as u16).to_be_bytes());
        framed.extend_from_slice(&query);
        stream
            .write_all(&framed)
            .await
            .map_err(|e| format!("TCP retry send: {e}"))?;
        let mut len = [0u8; 2];
        stream
            .read_exact(&mut len)
            .await
            .map_err(|e| format!("TCP retry length: {e}"))?;
        let mut body = vec![0u8; u16::from_be_bytes(len) as usize];
        stream
            .read_exact(&mut body)
            .await
            .map_err(|e| format!("TCP retry body: {e}"))?;
        reply = DnsMessage::parse(&body).map_err(|e| format!("parse TCP reply: {e}"))?;
    }
    let elapsed = started.elapsed().as_secs_f64() * 1000.0;
    let records: Vec<String> = reply.answers.iter().filter_map(render_record).collect();
    let rcode = reply.response_code().code();
    Ok(json!({
        "records": records,
        "rcode": rcode,
        "truncated": truncated,
        "transport": transport,
        "server": format!("{addr}"),
        "elapsedMs": (elapsed * 10.0).round() / 10.0,
    }))
}

/// A user-typed probe target, split into what the probe engine actually needs.
struct ProbeTargetParts {
    host: String,
    port: Option<u16>,
    path: String,
}

/// Splits `https://host:port/path`, `host:port`, `[::1]:443` and bare `1.1.1.1` /
/// `example.com` into host, port and HTTP path. Mode only supplies the default port.
fn parse_probe_target(raw: &str, mode: &str) -> Result<ProbeTargetParts, String> {
    let raw = raw.trim();
    if raw.is_empty() {
        return Err("请输入探测目标".into());
    }
    if raw.chars().any(|c| c.is_whitespace()) {
        return Err(format!("目标 `{raw}` 含有空格"));
    }

    let default_port = match mode {
        "https" | "tls" => Some(443),
        "http" => Some(80),
        _ => None,
    };

    let mut rest = raw;
    if let Some((scheme, tail)) = raw.split_once("://") {
        let scheme = scheme.to_ascii_lowercase();
        if !matches!(scheme.as_str(), "http" | "https" | "tcp" | "tls") {
            return Err(format!("不支持的协议 `{scheme}://`"));
        }
        rest = tail;
    }
    let (authority, path) = match rest.find('/') {
        Some(index) => (&rest[..index], &rest[index..]),
        None => (rest, "/"),
    };
    let authority = authority.rsplit('@').next().unwrap_or(authority);
    if authority.is_empty() {
        return Err(format!("目标 `{raw}` 缺少主机名"));
    }
    let (host, explicit_port) = split_authority(authority)?;
    if host.is_empty() {
        return Err(format!("目标 `{raw}` 缺少主机名"));
    }
    Ok(ProbeTargetParts {
        host,
        port: explicit_port.or(default_port),
        path: if path.is_empty() {
            "/".into()
        } else {
            path.to_string()
        },
    })
}

/// `host`, `host:port` or `[v6]:port` → (host without brackets, optional port).
fn split_authority(authority: &str) -> Result<(String, Option<u16>), String> {
    if let Some(rest) = authority.strip_prefix('[') {
        let (host, tail) = rest
            .split_once(']')
            .ok_or_else(|| format!("IPv6 地址 `{authority}` 缺少 `]`"))?;
        let port = tail
            .strip_prefix(':')
            .map(|p| p.parse::<u16>().map_err(|_| format!("端口 `{p}` 无效")))
            .transpose()?;
        return Ok((host.to_string(), port));
    }
    match authority.rsplit_once(':') {
        Some((host, port)) if !host.is_empty() && !port.is_empty() => {
            let port = port
                .parse::<u16>()
                .map_err(|_| format!("端口 `{port}` 无效"))?;
            Ok((host.to_string(), Some(port)))
        }
        _ => Ok((authority.to_string(), None)),
    }
}

async fn probe_direct(
    State(s): State<Arc<ClashState>>,
    headers: HeaderMap,
    Json(body): Json<ProbeDirectBody>,
) -> Response {
    if !s.authorized_rest(&headers) {
        return deny();
    }
    if body.mode == "dns" {
        let server = body
            .dns_server
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .or_else(|| s.dns_listen.clone())
            .unwrap_or_else(|| "127.0.0.1:53".to_string());
        let qtype = body
            .qtype
            .as_deref()
            .map(|q| q.trim().to_ascii_uppercase())
            .filter(|q| !q.is_empty())
            .unwrap_or_else(|| "A".to_string());
        let timeout = Duration::from_millis(body.timeout_ms.unwrap_or(5000));
        return match dns_probe_once(&server, &body.target, &qtype, timeout).await {
            Ok(reply) => {
                let dns_ms = reply
                    .get("elapsedMs")
                    .and_then(|v| v.as_f64())
                    .unwrap_or(0.0);
                // `resolvedIp` stays an address (the first A/AAAA answer), not a rendered
                // record line: the WebUI prints it as "解析结果 <ip>".
                let first = reply
                    .get("records")
                    .and_then(|v| v.as_array())
                    .and_then(|a| {
                        a.iter().filter_map(|v| v.as_str()).find_map(|line| {
                            line.strip_prefix("A ")
                                .or_else(|| line.strip_prefix("AAAA "))
                                .map(str::to_string)
                        })
                    });
                Json(json!({
                    "error": null,
                    "mode": "dns",
                    "target": body.target,
                    "dnsServer": server,
                    "qtype": qtype,
                    "rcode": reply.get("rcode").cloned().unwrap_or(Value::Null),
                    "dnsMs": dns_ms,
                    "totalMs": dns_ms,
                    "resolvedIp": first,
                    "nativeResult": reply,
                }))
                .into_response()
            }
            Err(message) => Json(json!({
                "error": {"code": "DNS_PROBE_FAILED", "message": message},
                "mode": "dns",
                "target": body.target,
                "dnsServer": server,
                "qtype": qtype,
            }))
            .into_response(),
        };
    }
    // The WebUI accepts a URL, host:port or bare IP for every mode. Handing
    // "https://host/path" straight to the resolver made the DNS check fail with
    // "name contains characters outside the DNS printable set" — i.e. the whole
    // diagnostics panel looked broken. Split the input first.
    let parsed = match parse_probe_target(&body.target, &body.mode) {
        Ok(parsed) => parsed,
        Err(message) => return bad(message),
    };
    let mut request = ProbeRequest::new(Target::host(parsed.host.clone()));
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
    if let Some(port) = parsed.port {
        request.port = Some(port);
    }
    if request.has(anovex_probe::Check::Http) && parsed.path != "/" {
        request.http_path = Some(parsed.path.clone());
    }
    // SNI must be the host name, never "host:port" or a URL.
    if request.has(anovex_probe::Check::Tls) && parsed.host.parse::<std::net::IpAddr>().is_err() {
        request.sni = Some(parsed.host.clone());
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
    text.push_str(&format!(
        "dns_engine: {} ({})\n",
        s.dns.is_some(),
        super::dns_mode(&s)
    ));
    text.push_str(&format!(
        "firewall_backend: {}\n",
        super::firewall_backend()
    ));
    let pstat = current_proxy_status(&s).await;
    text.push_str(&format!("transparent_proxy: {}\n", pstat));
    if let Some(info) = s.ip_info.read().as_ref() {
        text.push_str(&format!(
            "egress_ip: {} ({})\n",
            info.get("ip").and_then(|v| v.as_str()).unwrap_or("-"),
            info.get("country_code")
                .and_then(|v| v.as_str())
                .unwrap_or("--")
        ));
        if let Some(trace) = info.get("cf_trace").and_then(|v| v.as_array()) {
            text.push_str("\n--- cloudflare trace ---\n");
            for item in trace {
                let k = item.get("key").and_then(|v| v.as_str()).unwrap_or("");
                let v = item.get("value").and_then(|v| v.as_str()).unwrap_or("");
                if !k.is_empty() {
                    text.push_str(&format!("{k}={v}\n"));
                }
            }
        }
    }
    text.push_str("\n--- recent logs ---\n");
    if let Value::Array(lines) = super::logbuf::snapshot(80) {
        for line in lines {
            let level = line.get("level").and_then(|v| v.as_str()).unwrap_or("");
            let message = line.get("message").and_then(|v| v.as_str()).unwrap_or("");
            let time = line.get("time").and_then(|v| v.as_u64()).unwrap_or(0);
            text.push_str(&format!("[{time}] {level} {message}\n"));
        }
    }
    Json(json!({"text": redact_secrets(&text)})).into_response()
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

/// True if a literal IP address points at a network the subscription fetcher must never reach:
/// loopback, RFC1918 private ranges, link-local, and the cloud metadata endpoint. Hostnames are
/// checked separately (after resolution) in the redirect policy so a public name cannot resolve
/// to an internal address.
fn blocked_literal_ip(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => {
            let octets = v4.octets();
            octets == [0, 0, 0, 0]
                || octets[0] == 10
                || (octets[0] == 172 && (16..=31).contains(&octets[1]))
                || (octets[0] == 192 && octets[1] == 168)
                || (octets[0] == 169 && octets[1] == 254)
                || (octets[0] == 100 && (64..=127).contains(&octets[1]))
        }
        std::net::IpAddr::V6(v6) => {
            let seg = v6.segments();
            seg == [0, 0, 0, 0, 0, 0, 0, 1] // ::1
                || (seg[0] & 0xfe00) == 0xfc00 // fc00::/7 unique-local
                || (seg[0] & 0xffc0) == 0xfe80 // fe80::/10 link-local
        }
    }
}

/// Reject a subscription URL whose host is a blocked literal IP. Hostnames are validated after
/// DNS resolution by the redirect policy; here we only catch the direct-literal case plus the
/// obviously internal hostnames.
fn subscription_url_rejected(url: &reqwest::Url) -> Option<String> {
    let host = url.host_str().unwrap_or("");
    if host.eq_ignore_ascii_case("localhost")
        || host.eq_ignore_ascii_case("metadata")
        || host.eq_ignore_ascii_case("metadata.google.internal")
    {
        return Some("subscription URL must not target an internal host".into());
    }
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        if blocked_literal_ip(ip) {
            return Some("subscription URL must not target an internal address".into());
        }
    }
    None
}

async fn fetch_subscription(
    url: &str,
    user_agent: &str,
    timeout: u64,
    retry: u64,
) -> Result<FetchedSubscription, String> {
    const MAX_SUB_BYTES: usize = 8 * 1024 * 1024;
    const MAX_REDIRECTS: usize = 5;
    let mut builder = reqwest::Client::builder()
        .timeout(Duration::from_secs(timeout.clamp(1, 300)))
        .user_agent(user_agent)
        .redirect(reqwest::redirect::Policy::custom(|attempt| {
            // Re-validate every redirect hop: a public URL can 302 to an internal address.
            if let Some(reason) = subscription_url_rejected(attempt.url()) {
                return attempt.error(reason);
            }
            if attempt.url().path_and_query().is_none() {
                return attempt.error("redirect target has no path");
            }
            if attempt.previous().len() >= MAX_REDIRECTS {
                return attempt.error("too many redirects");
            }
            attempt.follow()
        }));
    let parsed = reqwest::Url::parse(url).map_err(|e| format!("invalid subscription URL: {e}"))?;
    if let Some(reason) = subscription_url_rejected(&parsed) {
        return Err(reason);
    }
    let client = builder.build().map_err(|e| e.to_string())?;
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
            Err(e) => {
                // Do not echo the underlying error verbatim: a redirect to an internal address
                // surfaces its host/port here, which combined with no API auth is a browser-driven
                // internal GET primitive. Report a generic reason instead.
                last = if e.is_redirect() {
                    "订阅请求被重定向到内网地址".into()
                } else {
                    "订阅请求失败".into()
                };
            }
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

fn unwrap_clash_url(raw: &str) -> (String, Option<String>) {
    let trimmed = raw.trim();
    if trimmed.to_ascii_lowercase().starts_with("clash://") {
        if let Ok(parsed) = url::Url::parse(trimmed) {
            let mut inner_url = None;
            let mut inner_name = None;
            for (k, v) in parsed.query_pairs() {
                if k == "url" && !v.trim().is_empty() {
                    inner_url = Some(v.into_owned());
                } else if k == "name" && !v.trim().is_empty() {
                    inner_name = Some(v.into_owned());
                }
            }
            if let Some(u) = inner_url {
                return (u, inner_name);
            }
        }
    }
    (trimmed.to_string(), None)
}

async fn profile_import(
    State(s): State<Arc<ClashState>>,
    headers: HeaderMap,
    Json(body): Json<ImportBody>,
) -> Response {
    if !s.authorized_rest(&headers) {
        return deny();
    }
    if body.url.trim().is_empty() {
        return bad("缺少订阅链接");
    }
    let (target_url, unwrapped_name) = unwrap_clash_url(&body.url);
    let ua = if body.user_agent.is_empty() {
        DEFAULT_UA
    } else {
        &body.user_agent
    };
    let fetched = match fetch_subscription(&target_url, ua, 45, 1).await {
        Ok(fetched) => fetched,
        Err(e) => return bad(e),
    };
    let converted = match profiles::convert_subscription(&fetched.text) {
        Ok(converted) => converted,
        Err(e) => return bad(e),
    };
    let name = if !body.name.is_empty() {
        body.name
    } else if let Some(n) = unwrapped_name {
        n
    } else {
        url_host(&target_url)
    };
    let mut meta = meta_for(&name, "url", &target_url, ua, 45, 1, 0, &converted);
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
        let mut tick_no = 0u64;
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        ticker.tick().await;
        loop {
            tokio::select! {
                _ = state.shutdown.cancelled() => break,
                _ = ticker.tick() => {}
            }
            let now = tasks::unix_now();
            // `TaskRegistry::prune` existed but was never called, so every `probe/batch` and
            // `system/geo` request (dashboard auto-refresh included) leaked a finished task and
            // a permanent entry in the `cancelled` set for the life of the process.
            tick_no = tick_no.wrapping_add(1);
            if tick_no.is_multiple_of(10) {
                state.tasks.prune();
            }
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

/// Merges the persisted `mixin.yaml` overlay into a candidate config text.
///
/// Semantics (matching the WebUI description): objects merge recursively, `rules` entries are
/// prepended (user rules win), `null` deletes a key, every other value replaces. The result is
/// parsed and validated by the real core parser before it can be written.
fn apply_mixin_overlay(state: &ClashState, text: &str) -> Result<String, String> {
    let overlay = state
        .system
        .mixin
        .read()
        .get("overlay")
        .cloned()
        .unwrap_or_else(|| json!({}));
    if overlay.as_object().map(|o| o.is_empty()).unwrap_or(true) {
        return Ok(text.to_string());
    }
    let base: toml::Table = toml::from_str(text).map_err(|e| format!("配置解析失败: {e}"))?;
    let base_json = serde_json::to_value(&base).map_err(|e| e.to_string())?;
    let merged = merge_mixin_json(base_json, &overlay);
    let merged_table = match dns_json_to_toml(&merged)? {
        toml::Value::Table(t) => t,
        _ => return Err("混入结果不是对象".into()),
    };
    let merged_text =
        toml::to_string_pretty(&merged_table).map_err(|e| format!("序列化失败: {e}"))?;
    let config = anovex_option::Config::parse_str(&merged_text)
        .map_err(|e| format!("混入后配置无效: {e}"))?;
    config
        .validate()
        .map_err(|e| format!("混入后配置校验失败: {e}"))?;
    Ok(merged_text)
}

/// JSON merge used by the mixin overlay. `null` removes the key; `rules` prepend.
fn merge_mixin_json(mut base: Value, overlay: &Value) -> Value {
    let (Some(base_map), Some(overlay_map)) = (base.as_object_mut(), overlay.as_object()) else {
        return overlay.clone();
    };
    for (key, value) in overlay_map {
        if value.is_null() {
            base_map.remove(key);
            continue;
        }
        let prepend = key == "rules" || key == "rule_providers" || key == "rule-providers";
        match base_map.get_mut(key) {
            Some(existing) if existing.is_object() && value.is_object() => {
                *existing = merge_mixin_json(existing.clone(), value);
            }
            Some(existing) if prepend && existing.is_array() && value.is_array() => {
                let mut merged: Vec<Value> = Vec::new();
                if let Some(items) = value.as_array() {
                    for item in items {
                        if !merged.iter().any(|m| m == item) {
                            merged.push(item.clone());
                        }
                    }
                }
                if let Some(items) = existing.as_array() {
                    for item in items {
                        if !merged.iter().any(|m| m == item) {
                            merged.push(item.clone());
                        }
                    }
                }
                *existing = Value::Array(merged);
            }
            _ => {
                base_map.insert(key.clone(), value.clone());
            }
        }
    }
    Value::Object(base_map.clone())
}

fn apply_profile_config(state: &ClashState, id: &str) -> Result<(), String> {
    let profile_toml = state
        .profiles
        .config_text(id)
        .ok_or_else(|| "配置内容不存在".to_string())?;
    let base = state_config_text(state)?;
    let merged = profiles::merge_into_base(&base, &profile_toml)?;
    let merged = apply_mixin_overlay(state, &merged)?;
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
    // A PATCH that omits `url` sent an empty string here, which silently unbound the
    // subscription and stopped auto-updates for that profile.
    if !body.url.is_empty() {
        meta.url = body.url;
    }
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

/// Upper bound on the *decompressed* size of an uploaded/restored gzip backup. Backups are
/// configuration plus a little metadata; anything larger is a decompression bomb.
const MAX_BACKUP_DECOMPRESSED: u64 = 64 * 1024 * 1024;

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
    // The caller only bounded the *compressed* upload; a ~2 MB gzip stream can inflate to
    // gigabytes (the process runs with panic=abort, so OOM is fatal). Read through `Take` so the
    // decompressed size is capped independently of what the peer sent.
    let mut decoder = GzDecoder::new(std::io::Read::take(&bytes[..], MAX_BACKUP_DECOMPRESSED));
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
    // See `read_backup`: cap the *decompressed* size, not just the uploaded bytes.
    let mut decoder = GzDecoder::new(std::io::Read::take(&body[..], MAX_BACKUP_DECOMPRESSED));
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
        .route("/dns/raw", get(dns_raw_get).put(dns_raw_put))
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

#[cfg(test)]
mod probe_target_tests {
    use super::parse_probe_target;
    use serde_json::Value;

    #[test]
    fn splits_url_into_host_without_scheme() {
        let parts = parse_probe_target("https://www.gstatic.com/generate_204", "https").unwrap();
        assert_eq!(parts.host, "www.gstatic.com");
        assert_eq!(parts.port, Some(443));
        assert_eq!(parts.path, "/generate_204");
    }

    #[test]
    fn keeps_explicit_port_and_path() {
        let parts = parse_probe_target("http://example.com:8080/health?x=1", "http").unwrap();
        assert_eq!(parts.host, "example.com");
        assert_eq!(parts.port, Some(8080));
        assert_eq!(parts.path, "/health?x=1");
    }

    #[test]
    fn handles_bare_host_port_and_ipv6() {
        assert_eq!(
            parse_probe_target("1.1.1.1", "tcp").unwrap().host,
            "1.1.1.1"
        );
        let parts = parse_probe_target("example.com:8443", "tls").unwrap();
        assert_eq!(
            (parts.host.as_str(), parts.port),
            ("example.com", Some(8443))
        );
        let parts = parse_probe_target("[2606:4700::1111]:443", "tcp").unwrap();
        assert_eq!(parts.host, "2606:4700::1111");
        assert_eq!(parts.port, Some(443));
    }

    #[test]
    fn rejects_spaces_and_empty_targets() {
        assert!(parse_probe_target("", "https").is_err());
        assert!(parse_probe_target("https://exa mple.com", "https").is_err());
    }

    #[test]
    fn dns_json_to_toml_maps_all_scalar_types() {
        let v: Value = serde_json::from_str(
            r#"{"strategy":"prefer_ipv4","disable_cache":true,"cache_capacity":4096,
                "timeout":"5s","strategy_ratio":0.5,"listen_port":1053}"#,
        )
        .unwrap();
        let t = super::dns_json_to_toml(&v)
            .unwrap()
            .as_table()
            .unwrap()
            .clone();
        assert_eq!(t.get("strategy").unwrap().as_str(), Some("prefer_ipv4"));
        assert_eq!(t.get("disable_cache").unwrap().as_bool(), Some(true));
        assert_eq!(t.get("cache_capacity").unwrap().as_integer(), Some(4096));
        assert_eq!(t.get("timeout").unwrap().as_str(), Some("5s"));
        assert_eq!(t.get("listen_port").unwrap().as_integer(), Some(1053));
        assert!(t.get("strategy_ratio").unwrap().as_float().is_some());
    }

    #[test]
    fn dns_json_to_toml_skips_empty_collections_and_nested_nulls() {
        let v: Value = serde_json::from_str(
            r#"{"servers":[],"groups":{},"rules":[{"tag":"x"}],"final":"ns-0","timeout":null}"#,
        )
        .unwrap();
        let t = super::dns_json_to_toml(&v)
            .unwrap()
            .as_table()
            .unwrap()
            .clone();
        assert!(!t.contains_key("servers"), "empty arrays must be skipped");
        assert!(!t.contains_key("groups"), "empty objects must be skipped");
        assert!(
            !t.contains_key("timeout"),
            "untouched optional fields arrive as null and must be skipped"
        );
        assert!(t.contains_key("rules"));
        assert_eq!(t.get("final").unwrap().as_str(), Some("ns-0"));
        // TOML has no null value at all, so a top-level null is still an error.
        assert!(super::dns_json_to_toml(&Value::Null).is_err());
    }

    const MIN_CONFIG: &str = r#"
[[inbounds]]
tag = "socks-in"
type = "socks"
listen = "127.0.0.1"
listen_port = 17890

[[outbounds]]
tag = "direct"
type = "direct"

[route]
final = "direct"
"#;

    #[test]
    fn merge_dns_raw_accepts_full_native_options() {
        let dns: Value = serde_json::from_str(
            r#"{
                "servers": [
                    {"tag":"local","type":"https","server":"223.5.5.5"},
                    {"tag":"remote","type":"https","server":"1.1.1.1","detour":"direct"}
                ],
                "groups": [{"tag":"dns-remote","servers":["remote"],"strategy":"prefer_ipv4"}],
                "rules": [{"geosite":["cn"],"server":"local"}],
                "final":"dns-remote",
                "strategy":"prefer_ipv4",
                "timeout":"5s",
                "disable_cache":false,
                "cache_capacity":4096,
                "optimistic":{"enabled":true,"interval":"10s"},
                "prewarm":{"domains":["example.com"],"interval":"1h"},
                "auto_listen":true,
                "listen_port":1053,
                "udp":true,"tcp":true
            }"#,
        )
        .unwrap();
        let merged = super::merge_dns_raw_into_config(MIN_CONFIG, &dns).unwrap();
        let parsed = anovex_option::Config::parse_str(&merged).unwrap();
        // Config::parse_str force-injects the built-in public DNS on top of the two
        // user-defined servers, so at least those two must survive plus the built-ins.
        assert!(parsed.dns.servers.len() >= 2);
        assert!(parsed.dns.find_server("local").is_some());
        assert!(parsed.dns.find_server("remote").is_some());
        assert_eq!(parsed.dns.groups.len(), 1);
        assert_eq!(parsed.dns.rules.len(), 1);
        assert_eq!(parsed.dns.final_server.as_deref(), Some("dns-remote"));
        assert_eq!(parsed.dns.cache_capacity, Some(4096));
        assert!(parsed.dns.optimistic.is_some());
        assert!(parsed.dns.prewarm.is_some());
    }

    #[test]
    fn merge_dns_raw_rejects_unknown_fields_and_invalid_values() {
        // `deny_unknown_fields` on DnsOptions means typo'd keys are rejected by the real parser.
        let bad_key: Value = serde_json::from_str(r#"{"stratgy":"prefer_ipv4"}"#).unwrap();
        assert!(
            super::merge_dns_raw_into_config(MIN_CONFIG, &bad_key).is_err(),
            "unknown DNS field must be rejected"
        );
        // Unknown server type must be rejected by validation.
        let bad_type: Value =
            serde_json::from_str(r#"{"servers":[{"tag":"x","type":"bogus","server":"1.1.1.1"}]}"#)
                .unwrap();
        assert!(
            super::merge_dns_raw_into_config(MIN_CONFIG, &bad_type).is_err(),
            "invalid DNS server type must be rejected"
        );
    }

    #[test]
    fn dns_json_to_toml_preserves_nested_optimistic_and_server_fields() {
        let v: Value = serde_json::from_str(
            r#"{"optimistic":{"enabled":true,"interval":"10s"},
                "servers":[{"tag":"cf","type":"https","server":"1.1.1.1","detour":"proxy"}],
                "prewarm":{"domains":["example.com"],"interval":"1h"}}"#,
        )
        .unwrap();
        let t = super::dns_json_to_toml(&v)
            .unwrap()
            .as_table()
            .unwrap()
            .clone();
        let opt = t.get("optimistic").unwrap().as_table().unwrap();
        assert_eq!(opt.get("enabled").unwrap().as_bool(), Some(true));
        let servers = t.get("servers").unwrap().as_array().unwrap();
        let cf = servers[0].as_table().unwrap();
        assert_eq!(cf.get("detour").unwrap().as_str(), Some("proxy"));
        assert_eq!(cf.get("type").unwrap().as_str(), Some("https"));
        let pw = t.get("prewarm").unwrap().as_table().unwrap();
        assert_eq!(pw.get("interval").unwrap().as_str(), Some("1h"));
    }
}

#[cfg(test)]
mod mixin_tests {
    use super::merge_mixin_json;
    use serde_json::json;

    #[test]
    fn overlay_prepends_rules_and_deletes_null() {
        let base = json!({
            "route": {"rules": [{"domain": ["a.com"], "outbound": "proxy"}], "final": "proxy"},
            "log": {"level": "info"},
        });
        let overlay = json!({
            "route": {"rules": [{"domain": ["b.com"], "outbound": "direct"}]},
            "log": null,
        });
        let merged = merge_mixin_json(base, &overlay);
        let rules = merged["route"]["rules"].as_array().unwrap();
        assert_eq!(rules.len(), 2);
        assert_eq!(rules[0]["domain"][0], "b.com");
        assert!(merged.get("log").is_none());
    }

    #[test]
    fn overlay_merges_objects_recursively() {
        let base = json!({"dns": {"strategy": "prefer_ipv4", "udp": true}});
        let overlay = json!({"dns": {"strategy": "prefer_ipv6"}});
        let merged = merge_mixin_json(base, &overlay);
        assert_eq!(merged["dns"]["strategy"], "prefer_ipv6");
        assert_eq!(merged["dns"]["udp"], true);
    }
}
