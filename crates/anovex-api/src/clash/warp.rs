//! Cloudflare WARP control API for the WebUI.
//!
//! Endpoints are mounted under `/flclash/api/warp/*`. Registration and key
//! rotation call the Cloudflare device API through the protocol crate; account
//! files are written with mode 0600 and never leaked to logs. The generated
//! `[[outbounds]]` TOML can be pasted into a profile or applied through the
//! existing config endpoint.

use std::sync::{Arc, OnceLock};
use std::time::Duration;

use anovex_protocol::warp::{
    endpoint_candidates, load_account, register_or_rotate, render_toml, save_account, WarpAccount,
    WarpEndpoint, DEFAULT_MTU, REG_BASE_URL,
};
use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router as AxumRouter};
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use serde_json::json;

use super::{deny, ClashState};

const REGISTER_TIMEOUT: Duration = Duration::from_secs(20);

/// The most recently registered/loaded account, kept in memory so the WebUI can
/// generate configs without re-entering keys on every page load.
static ACCOUNT: OnceLock<RwLock<Option<WarpAccount>>> = OnceLock::new();

fn account_slot() -> &'static RwLock<Option<WarpAccount>> {
    ACCOUNT.get_or_init(|| RwLock::new(None))
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct AccountRequest {
    /// Existing account to rotate. Omit to register a fresh device.
    pub account: Option<WarpAccount>,
    /// Optional proxy URL used only for the registration HTTP requests.
    pub proxy: Option<String>,
    /// When set, persist the account to this path with mode 0600.
    pub save_path: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct LoadRequest {
    pub path: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct EndpointQuery {
    #[serde(default)]
    pub ipv6: bool,
    #[serde(default = "default_limit")]
    pub limit: usize,
}

fn default_limit() -> usize {
    64
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConfigRequest {
    pub account: WarpAccount,
    pub endpoint: WarpEndpoint,
    #[serde(default = "default_tag")]
    pub tag: String,
    #[serde(default = "default_mtu")]
    pub mtu: u32,
}

fn default_tag() -> String {
    "warp".into()
}

fn default_mtu() -> u32 {
    DEFAULT_MTU
}

fn bad_request(message: impl Into<String>) -> Response {
    (
        StatusCode::BAD_REQUEST,
        Json(json!({"error": message.into()})),
    )
        .into_response()
}

/// Reports WARP capability and a redacted view of the in-memory account.
async fn status(State(state): State<Arc<ClashState>>, headers: HeaderMap) -> Response {
    if !state.authorized_rest(&headers) {
        return deny();
    }
    let account = account_slot().read().clone();
    Json(json!({
        "supported": true,
        "registration_api": REG_BASE_URL,
        "data_plane": "wireguard",
        "account": account.as_ref().map(WarpAccount::redacted),
        "registered": account.is_some(),
    }))
    .into_response()
}

/// Registers a new WARP device or rotates the key of an existing one.
async fn register(
    State(state): State<Arc<ClashState>>,
    headers: HeaderMap,
    Json(req): Json<AccountRequest>,
) -> Response {
    if !state.authorized_rest(&headers) {
        return deny();
    }
    let account = match register_or_rotate(
        req.account.as_ref(),
        REGISTER_TIMEOUT,
        req.proxy.as_deref(),
    )
    .await
    {
        Ok(account) => account,
        Err(err) => {
            return (
                StatusCode::BAD_GATEWAY,
                Json(json!({"error": format!("WARP registration failed: {err}")})),
            )
                .into_response()
        }
    };
    if let Some(path) = req.save_path.as_deref().filter(|p| !p.is_empty()) {
        if let Err(err) = save_account(path, &account) {
            tracing::warn!("failed to save WARP account to {path}: {err}");
        }
    }
    *account_slot().write() = Some(account.clone());
    Json(json!({
        "account": account,
        "redacted": account.redacted(),
    }))
    .into_response()
}

/// Loads an existing account file into the in-memory slot.
async fn load(
    State(state): State<Arc<ClashState>>,
    headers: HeaderMap,
    Json(req): Json<LoadRequest>,
) -> Response {
    if !state.authorized_rest(&headers) {
        return deny();
    }
    let account = match load_account(&req.path) {
        Ok(account) => account,
        Err(err) => return bad_request(format!("cannot load WARP account: {err}")),
    };
    *account_slot().write() = Some(account.clone());
    Json(json!({"account": account, "redacted": account.redacted()})).into_response()
}

/// Lists representative WARP edge endpoints for the WebUI selector.
async fn endpoints(
    State(state): State<Arc<ClashState>>,
    headers: HeaderMap,
    Query(query): Query<EndpointQuery>,
) -> Response {
    if !state.authorized_rest(&headers) {
        return deny();
    }
    let list = endpoint_candidates(query.ipv6, query.limit.min(512));
    Json(json!({"endpoints": list, "count": list.len()})).into_response()
}

/// Renders an ANOVEX `[[outbounds]]` block for a chosen account and endpoint.
async fn config(
    State(state): State<Arc<ClashState>>,
    headers: HeaderMap,
    Json(req): Json<ConfigRequest>,
) -> Response {
    if !state.authorized_rest(&headers) {
        return deny();
    }
    if !req.account.is_complete() {
        return bad_request("WARP account is incomplete");
    }
    if !req.endpoint.host.is_empty() && !req.endpoint.address().contains(':') {
        return bad_request("invalid WARP endpoint");
    }
    *account_slot().write() = Some(req.account.clone());
    let toml = render_toml(&req.tag, &req.account, &req.endpoint, Some(req.mtu));
    Json(json!({
        "toml": toml,
        "tag": req.tag,
        "endpoint": req.endpoint.address(),
        "mtu": req.mtu,
    }))
    .into_response()
}

pub fn router() -> AxumRouter<Arc<ClashState>> {
    AxumRouter::new()
        .route("/warp/status", get(status))
        .route("/warp/account", post(register))
        .route("/warp/account/load", post(load))
        .route("/warp/endpoints", get(endpoints))
        .route("/warp/config", post(config))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn endpoint_query_defaults_to_64() {
        let query: EndpointQuery = serde_json::from_value(json!({})).unwrap();
        assert_eq!(query.limit, 64);
        assert!(!query.ipv6);
    }

    #[test]
    fn config_request_defaults() {
        let account = WarpAccount {
            private_key: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".into(),
            peer_public_key: "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyAhIiM=".into(),
            ..Default::default()
        };
        let endpoint = WarpEndpoint {
            host: "162.159.192.1".into(),
            port: 2408,
            network: "ipv4".into(),
        };
        let req: ConfigRequest =
            serde_json::from_value(json!({"account": account, "endpoint": endpoint})).unwrap();
        assert_eq!(req.tag, "warp");
        assert_eq!(req.mtu, DEFAULT_MTU);
    }
}
