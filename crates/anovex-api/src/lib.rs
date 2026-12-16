//! REST control API: status, DNS resolution/purge, query audit, and Clash-compatible WebUI API.

#![recursion_limit = "256"]

pub mod clash;
pub mod v2ray;

use std::sync::Arc;
use std::time::Instant;

use anovex_dns::engine::DnsEngine;
use anovex_dns::router::{DnsQueryMeta, Strategy};
use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use tokio_util::sync::CancellationToken;

#[derive(Clone)]
pub struct ApiState {
    pub dns: Option<Arc<DnsEngine>>,
    pub inbound_tags: Vec<String>,
    pub outbound_tags: Vec<String>,
    pub started: Instant,
    pub secret: String,
}

#[derive(Serialize)]
struct Status {
    uptime_ms: u128,
    inbounds: Vec<String>,
    outbounds: Vec<String>,
    dns_enabled: bool,
}

#[derive(Deserialize)]
struct ResolveParams {
    name: String,
    #[serde(default)]
    strategy: Option<String>,
}

#[derive(Serialize)]
struct ResolveResponse {
    name: String,
    ips: Vec<String>,
    elapsed_ms: f64,
}

#[derive(Serialize)]
struct PurgeResponse {
    purged: usize,
}

#[derive(Deserialize)]
struct AuditParams {
    #[serde(default)]
    limit: Option<usize>,
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn authorized(headers: &HeaderMap, secret: &str) -> bool {
    if secret.is_empty() {
        return true;
    }
    headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .is_some_and(|token| constant_time_eq(token.as_bytes(), secret.as_bytes()))
}

fn reject() -> Response {
    (StatusCode::UNAUTHORIZED, "unauthorized").into_response()
}

async fn status(State(state): State<Arc<ApiState>>, headers: HeaderMap) -> Response {
    if !authorized(&headers, &state.secret) {
        return reject();
    }
    Json(Status {
        uptime_ms: state.started.elapsed().as_millis(),
        inbounds: state.inbound_tags.clone(),
        outbounds: state.outbound_tags.clone(),
        dns_enabled: state.dns.is_some(),
    })
    .into_response()
}

async fn resolve(
    State(state): State<Arc<ApiState>>,
    headers: HeaderMap,
    Query(params): Query<ResolveParams>,
) -> Response {
    if !authorized(&headers, &state.secret) {
        return reject();
    }
    let Some(dns) = state.dns.clone() else {
        return (StatusCode::SERVICE_UNAVAILABLE, "dns is not enabled").into_response();
    };
    let strategy = match params.strategy.as_deref() {
        None | Some("") | Some("prefer_ipv4") => Strategy::PreferIpv4,
        Some("prefer_ipv6") => Strategy::PreferIpv6,
        Some("ipv4_only") => Strategy::Ipv4Only,
        Some("ipv6_only") => Strategy::Ipv6Only,
        Some(other) => {
            return (
                StatusCode::BAD_REQUEST,
                format!("unknown strategy `{other}`"),
            )
                .into_response()
        }
    };
    let started = Instant::now();
    let meta = DnsQueryMeta {
        domain: Some(&params.name),
        ..Default::default()
    };
    match dns.resolve(&params.name, strategy, &meta).await {
        Ok(ips) => Json(ResolveResponse {
            name: params.name,
            ips: ips.into_iter().map(|ip| ip.to_string()).collect(),
            elapsed_ms: started.elapsed().as_secs_f64() * 1000.0,
        })
        .into_response(),
        Err(e) => (StatusCode::BAD_GATEWAY, e.to_string()).into_response(),
    }
}

async fn purge(State(state): State<Arc<ApiState>>, headers: HeaderMap) -> Response {
    if !authorized(&headers, &state.secret) {
        return reject();
    }
    let Some(dns) = state.dns.clone() else {
        return (StatusCode::SERVICE_UNAVAILABLE, "dns is not enabled").into_response();
    };
    Json(PurgeResponse {
        purged: dns.purge_cache(),
    })
    .into_response()
}

async fn audit(
    State(state): State<Arc<ApiState>>,
    headers: HeaderMap,
    Query(params): Query<AuditParams>,
) -> Response {
    if !authorized(&headers, &state.secret) {
        return reject();
    }
    let Some(dns) = state.dns.clone() else {
        return (StatusCode::SERVICE_UNAVAILABLE, "dns is not enabled").into_response();
    };
    let limit = params.limit.unwrap_or(50).min(500);
    Json(serde_json::json!({
        "cache_hit_ratio": dns.audit().cache_hit_ratio(),
        "upstreams": dns.upstream_stats(),
        "recent": dns.audit_recent(limit),
    }))
    .into_response()
}

pub fn router(state: Arc<ApiState>) -> Router {
    Router::new()
        .route("/status", get(status))
        .route("/dns/resolve", get(resolve))
        .route("/dns/purge", post(purge))
        .route("/dns/audit", get(audit))
        .with_state(state)
}

/// Runs the API server until the shutdown token is cancelled.
pub async fn serve(
    listener: tokio::net::TcpListener,
    state: Arc<ApiState>,
    shutdown: CancellationToken,
) -> std::io::Result<()> {
    let addr = listener.local_addr()?;
    tracing::info!(%addr, "rest api listening");
    axum::serve(listener, router(state))
        .with_graceful_shutdown(async move { shutdown.cancelled().await })
        .await
}

/// Embedded ANOVEX WebUI assets, compiled into the binary for a self-contained core.
static WEBUI: include_dir::Dir = include_dir::include_dir!("$CARGO_MANIFEST_DIR/webui");

/// Returns the MIME type for a known WebUI asset extension.
///
/// The embedded asset set is fixed and tiny; a static table avoids both a runtime
/// dependency on `mime_guess` and the per-request heap allocation (previously leaked
/// via `Box::leak`) needed to turn its result into a `&'static str`.
fn webui_mime(path: &str) -> &'static str {
    let ext = path.rsplit_once('.').map(|(_, ext)| ext).unwrap_or("");
    match ext.to_ascii_lowercase().as_str() {
        "html" | "htm" => "text/html; charset=utf-8",
        "js" | "mjs" => "application/javascript; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "json" => "application/json; charset=utf-8",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "ico" => "image/x-icon",
        "woff" => "font/woff",
        "woff2" => "font/woff2",
        "ttf" => "font/ttf",
        "map" => "application/json; charset=utf-8",
        _ => "application/octet-stream",
    }
}

/// Serves a single embedded WebUI asset by its relative path.
fn webui_file(path: &str) -> Option<(&'static [u8], &'static str)> {
    let file = WEBUI.get_file(path)?;
    Some((file.contents(), webui_mime(path)))
}

/// Serves the WebUI index document.
fn webui_index() -> &'static [u8] {
    WEBUI
        .get_file("index.html")
        .map(|f| f.contents())
        .unwrap_or(b"<!doctype html><title>ANOVEX</title>")
}

/// Inject the real API port into the WebUI index so `config.js` can build a correct
/// cross-origin fallback when the page is served from uhttpd on :80. Without this the
/// front-end falls back to a hardcoded port that may not match `external_controller`,
/// and every API call 404s — the UI looks loaded but nothing wires up.
///
/// The injected value is a plain integer parsed from the bound listener port, so there is
/// no injection surface: it can only be digits. The `ANOVEX_API_PORT_MARKER` placeholder is
/// placed in `index.html` right before `config.js` is loaded.
const ANOVEX_API_PORT_MARKER: &str = "__ANOVEX_API_PORT__";

fn webui_index_with_port(port: u16) -> Vec<u8> {
    let raw = webui_index();
    let text = String::from_utf8_lossy(raw);
    let script = format!("<script>window.ANOVEX_API_PORT={};</script>", port);
    let injected = if text.contains(ANOVEX_API_PORT_MARKER) {
        text.replacen(ANOVEX_API_PORT_MARKER, &script, 1)
    } else {
        // Fallback for an index.html built without the marker: prepend inside <head>.
        text.replacen("<head>", &format!("<head>{script}"), 1)
    };
    injected.into_bytes()
}

/// Extracts the host name from a `Host` header / authority, stripping any port and IPv6
/// brackets so `[::1]:9090` becomes `::1`.
fn header_hostname(value: &str) -> Option<String> {
    let value = value.trim();
    if value.is_empty() {
        return None;
    }
    if let Some(rest) = value.strip_prefix('[') {
        let end = rest.find(']')?;
        return Some(rest[..end].to_ascii_lowercase());
    }
    let host = match value.rsplit_once(':') {
        Some((head, port)) if !head.is_empty() && port.chars().all(|c| c.is_ascii_digit()) => head,
        _ => value,
    };
    Some(host.trim_end_matches('.').to_ascii_lowercase())
}

/// True when a Host value cannot be produced by DNS rebinding: loopback names and IP literals.
fn host_is_ip_or_localhost(host: &str) -> bool {
    host == "localhost" || host.parse::<std::net::IpAddr>().is_ok()
}

/// Host/Origin guard for the control API and WebUI.
///
/// A browser tricked by a DNS-rebinding page sends `Host: attacker.example` to the local
/// listener and can drive the WebUI API from a script. Requests with a domain-name Host are
/// therefore rejected unless they carry the API secret; IP-literal and `localhost` hosts keep
/// working as before (the normal `http://192.168.1.1:9090/anovex/` and `127.0.0.1` cases).
/// Browser requests whose `Origin` names a different host are always rejected.
async fn clash_host_guard(
    axum::extract::State(state): axum::extract::State<Arc<clash::ClashState>>,
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> Response {
    let raw_host = req
        .headers()
        .get(axum::http::header::HOST)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string)
        .or_else(|| req.uri().authority().map(|a| a.as_str().to_string()));
    let Some(raw_host) = raw_host else {
        return (StatusCode::BAD_REQUEST, "missing Host header").into_response();
    };
    let Some(hostname) = header_hostname(&raw_host) else {
        return (StatusCode::BAD_REQUEST, "invalid Host header").into_response();
    };
    if !host_is_ip_or_localhost(&hostname)
        && (!state.auth.is_required() || !state.authorized_rest(req.headers()))
    {
        return (
            StatusCode::FORBIDDEN,
            "domain-name Host is not allowed without authentication;              use the listener IP address or configure a clash_api secret",
        )
            .into_response();
    }
    if let Some(origin) = req
        .headers()
        .get(axum::http::header::ORIGIN)
        .and_then(|v| v.to_str().ok())
    {
        let origin_host = url::Url::parse(origin).ok().and_then(|u| {
            u.host_str()
                .map(|h| h.trim_end_matches('.').to_ascii_lowercase())
        });
        if origin_host.as_deref() != Some(hostname.as_str()) {
            return (StatusCode::FORBIDDEN, "cross-origin request denied").into_response();
        }
    }
    next.run(req).await
}

/// Builds the combined Clash API + embedded WebUI router mounted under `/anovex`.
pub fn clash_router(state: Arc<clash::ClashState>, api_port: u16) -> axum::Router {
    use axum::http::{header::CONTENT_TYPE, HeaderValue, StatusCode};
    use axum::response::IntoResponse;
    use axum::routing::get;

    let api = clash::router(state.clone());

    fn with_content_type(bytes: impl Into<axum::body::Body>, ct: &str) -> Response {
        let value =
            HeaderValue::from_str(ct).unwrap_or_else(|_| HeaderValue::from_static("text/plain"));
        (StatusCode::OK, [(CONTENT_TYPE, value)], bytes.into()).into_response()
    }

    // index.html is rendered per-request to inject the real API port (see
    // webui_index_with_port); static assets keep the zero-copy &'static [u8] path.
    let index_html = webui_index_with_port(api_port);
    let index_handler = get(move || {
        let body = index_html.clone();
        async move { with_content_type(body, "text/html; charset=utf-8") }
    });

    // Static asset handler: `/anovex/<path>` -> embedded file; directory -> index.
    let static_handler = get(
        move |axum::extract::Path(path): axum::extract::Path<String>| async move {
            let clean = path.trim_start_matches('/');
            if clean.is_empty() || clean == "index.html" {
                return with_content_type(
                    webui_index_with_port(api_port),
                    "text/html; charset=utf-8",
                );
            }
            // The wildcard can shadow `/anovex/api/*` for routes the inner API router lacks;
            // report those as an explicit unsupported API response instead of a static 404.
            if clean == "api" || clean.starts_with("api/") {
                return (
                    StatusCode::NOT_IMPLEMENTED,
                    Json(serde_json::json!({
                        "error": format!("API endpoint `/anovex/{clean}` is not implemented by ANOVEX core"),
                        "supported": false,
                    })),
                )
                    .into_response();
            }
            match webui_file(clean) {
                Some((bytes, mime)) => with_content_type(bytes, mime),
                None => (StatusCode::NOT_FOUND, "not found").into_response(),
            }
        },
    );

    axum::Router::new()
        .nest("/anovex/api", api)
        .route("/anovex", index_handler.clone())
        .route("/anovex/", index_handler)
        .route("/anovex/{*path}", static_handler)
        .route(
            "/",
            get(|| async { axum::response::Redirect::temporary("/anovex/") }),
        )
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            clash_host_guard,
        ))
}

/// Runs the Clash-compatible WebUI API server until the shutdown token is cancelled.
pub async fn serve_clash(
    listener: tokio::net::TcpListener,
    state: Arc<clash::ClashState>,
    shutdown: CancellationToken,
) -> std::io::Result<()> {
    let addr = listener.local_addr()?;
    let api_port = addr.port();
    tracing::info!(%addr, "clash webui api listening");
    axum::serve(listener, clash_router(state, api_port))
        .with_graceful_shutdown(async move { shutdown.cancelled().await })
        .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn webui_index_injects_real_api_port() {
        let html = String::from_utf8(webui_index_with_port(9090)).unwrap();
        assert!(
            html.contains("window.ANOVEX_API_PORT=9090;"),
            "index must carry the bound API port for the cross-origin fallback"
        );
        assert!(
            !html.contains(ANOVEX_API_PORT_MARKER),
            "the injection marker must be fully replaced"
        );
        // The injected value is placed before config.js so it is defined in time.
        let port_at = html.find("window.ANOVEX_API_PORT=").unwrap();
        let cfg_at = html.find("js/config.js").unwrap();
        assert!(
            port_at < cfg_at,
            "port must be injected before config.js loads"
        );
    }

    #[test]
    fn webui_index_port_injection_handles_custom_port() {
        let html = String::from_utf8(webui_index_with_port(19090)).unwrap();
        assert!(html.contains("window.ANOVEX_API_PORT=19090;"));
        assert!(!html.contains("ANOVEX_API_PORT=9090"));
    }

    #[test]
    fn webui_mime_maps_known_assets_without_allocation() {
        assert!(webui_mime("app.js").starts_with("application/javascript"));
        assert!(webui_mime("style.css").starts_with("text/css"));
        assert!(webui_mime("index.html").starts_with("text/html"));
        assert_eq!(webui_mime("favicon.png"), "image/png");
        assert_eq!(webui_mime("font.woff2"), "font/woff2");
        assert_eq!(webui_mime("data.SVG"), "image/svg+xml");
        assert_eq!(webui_mime("unknown.bin"), "application/octet-stream");
        assert_eq!(webui_mime("noext"), "application/octet-stream");
    }

    #[test]
    fn webui_mime_never_duplicates_charset() {
        // The handler passes the returned value directly to the Content-Type header, so
        // the string must already be a complete header value (no caller-side appending).
        for path in ["app.js", "style.css", "index.html", "data.json"] {
            let mime = webui_mime(path);
            assert_eq!(
                mime.matches("charset=").count(),
                1,
                "path={path}, mime={mime}"
            );
        }
    }
}

#[cfg(test)]
mod host_guard_tests {
    use super::{header_hostname, host_is_ip_or_localhost};

    #[test]
    fn host_header_parsing_strips_ports_and_brackets() {
        assert_eq!(
            header_hostname("127.0.0.1:9090").as_deref(),
            Some("127.0.0.1")
        );
        assert_eq!(header_hostname("[::1]:9090").as_deref(), Some("::1"));
        assert_eq!(header_hostname("LocalHost").as_deref(), Some("localhost"));
        assert_eq!(
            header_hostname("evil.example.:80").as_deref(),
            Some("evil.example")
        );
        assert_eq!(header_hostname(""), None);
        assert_eq!(header_hostname("[::1"), None);
    }

    #[test]
    fn only_ip_literals_and_localhost_are_immune_to_rebinding() {
        assert!(host_is_ip_or_localhost("127.0.0.1"));
        assert!(host_is_ip_or_localhost("192.168.1.1"));
        assert!(host_is_ip_or_localhost("::1"));
        assert!(host_is_ip_or_localhost("localhost"));
        assert!(!host_is_ip_or_localhost("evil.example"));
        assert!(!host_is_ip_or_localhost("localhost.evil.example"));
        assert!(!host_is_ip_or_localhost(""));
    }
}
