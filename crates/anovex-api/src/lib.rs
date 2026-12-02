//! REST control API: status, DNS resolution/purge, and query audit.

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
