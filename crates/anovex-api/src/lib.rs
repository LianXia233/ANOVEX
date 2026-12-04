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

/// Serves a single embedded WebUI asset by its relative path.
fn webui_file(path: &str) -> Option<(&'static [u8], &'static str)> {
    let file = WEBUI.get_file(path)?;
    let mime = mime_guess::from_path(path).first_or_octet_stream();
    // Leak the mime string to obtain a 'static str; the set is tiny and fixed.
    let mime: &'static str = Box::leak(mime.essence_str().to_string().into_boxed_str());
    Some((file.contents(), mime))
}

/// Serves the WebUI index document.
fn webui_index() -> &'static [u8] {
    WEBUI
        .get_file("index.html")
        .map(|f| f.contents())
        .unwrap_or(b"<!doctype html><title>ANOVEX</title>")
}

/// Builds the combined Clash API + embedded WebUI router mounted under `/anovex`.
pub fn clash_router(state: Arc<clash::ClashState>) -> axum::Router {
    use axum::http::{header::CONTENT_TYPE, HeaderValue, StatusCode};
    use axum::response::IntoResponse;
    use axum::routing::get;

    let api = clash::router(state);

    fn with_content_type(bytes: &'static [u8], ct: &str) -> Response {
        let value =
            HeaderValue::from_str(ct).unwrap_or_else(|_| HeaderValue::from_static("text/plain"));
        (StatusCode::OK, [(CONTENT_TYPE, value)], bytes).into_response()
    }

    // Static asset handler: `/anovex/<path>` -> embedded file; directory -> index.
    let static_handler = get(
        |axum::extract::Path(path): axum::extract::Path<String>| async move {
            let clean = path.trim_start_matches('/');
            if clean.is_empty() || clean == "index.html" {
                return with_content_type(webui_index(), "text/html; charset=utf-8");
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
                Some((bytes, mime)) => with_content_type(bytes, &format!("{mime}; charset=utf-8")),
                None => (StatusCode::NOT_FOUND, "not found").into_response(),
            }
        },
    );

    axum::Router::new()
        .nest("/anovex/api", api)
        .route(
            "/anovex",
            get(|| async { with_content_type(webui_index(), "text/html; charset=utf-8") }),
        )
        .route(
            "/anovex/",
            get(|| async { with_content_type(webui_index(), "text/html; charset=utf-8") }),
        )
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
    tracing::info!(%addr, "clash webui api listening");
    axum::serve(listener, clash_router(state))
        .with_graceful_shutdown(async move { shutdown.cancelled().await })
        .await
}
