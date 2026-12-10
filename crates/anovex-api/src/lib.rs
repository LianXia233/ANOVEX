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

fn authorized(headers: &HeaderMap, secret: &str) -> bool {
    if secret.is_empty() {
        return true;
    }
    headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .is_some_and(|token| token == secret)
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

/// Builds the combined Clash API + embedded WebUI router mounted under `/anovex`.
pub fn clash_router(state: Arc<clash::ClashState>, api_port: u16) -> axum::Router {
    clash_router_with_host(state, api_port, "127.0.0.1")
}

/// Same as [`clash_router`] but enforces a Host header allow-list derived from the bound
/// interface. Without this, a router on a LAN address is reachable via DNS rebinding: a page on
/// `evil.example` resolves the router's IP and the browser sends `Host: evil.example`, which the
/// API happily serves. Only the bound host and loopback names are accepted.
pub fn clash_router_with_host(
    state: Arc<clash::ClashState>,
    api_port: u16,
    bound_host: &str,
) -> axum::Router {
    use axum::http::{header::CONTENT_TYPE, HeaderValue, StatusCode};
    use axum::response::IntoResponse;
    use axum::routing::get;

    let api = clash::router(state);
    let allowed_hosts: std::collections::HashSet<String> = {
        let mut set = std::collections::HashSet::new();
        for h in [bound_host, "localhost", "127.0.0.1", "::1"] {
            set.insert(h.to_ascii_lowercase());
        }
        set
    };

    async fn host_guard(
        allowed_hosts: std::collections::HashSet<String>,
        req: axum::extract::Request,
        next: axum::middleware::Next,
    ) -> axum::response::Response {
        let host = req
            .headers()
            .get("host")
            .and_then(|v| v.to_str().ok())
            .and_then(|h| h.split(':').next().unwrap_or(h).to_ascii_lowercase());
        let allowed = host
            .as_deref()
            .is_some_and(|h| allowed_hosts.contains(h));
        if !allowed {
            return (StatusCode::FORBIDDEN, "host not allowed").into_response();
        }
        next.run(req).await
    }

    let host_layer = axum::middleware::from_fn_with_state(
        allowed_hosts,
        host_guard,
    );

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
        .nest("/anovex/api", api.route_layer(host_layer))
        .route("/anovex", index_handler.clone())
        .route("/anovex/", index_handler)
        .route("/anovex/{*path}", static_handler)
        .route(
            "/",
            get(|| async { axum::response::Redirect::temporary("/anovex/") }),
        )
}

/// Runs the Clash-compatible WebUI API server until the shutdown token is cancelled.
pub async fn serve_clash(
    listener: tokio::net::TcpListener,
    state: Arc<clash::ClashState>,
    shutdown: CancellationToken,
) -> std::io::Result<()> {
    let addr = listener.local_addr()?;
    let api_port = addr.port();
    let bound_host = addr.ip().to_string();
    tracing::info!(%addr, "clash webui api listening");
    axum::serve(
        listener,
        clash_router_with_host(state, api_port, &bound_host),
    )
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
