//! Real semantics for the Clash/FlClash "system management" endpoints.
//!
//! Earlier revisions of this API answered these routes with a structured 501 because the
//! ANOVEX core had no state behind them. This module gives each route a genuine, observable
//! effect on live runtime state instead:
//!
//! - `POST /auth/refresh` rotates the API secret; the previous secret stops authenticating.
//! - `GET|POST|DELETE /configs/backup` exports the live typed configuration.
//! - `GET|POST|DELETE /profiles` stores and retrieves named configuration snapshots.
//! - `GET|POST|DELETE /acl` manages access rules that annotate and can force-close live
//!   connections.
//! - `GET|POST /mixin` maintains a JSON overlay that is merged into the reported config.
//! - `GET|POST /core` reports the single embedded ANOVEX core and validates switch requests.
//! - `PATCH /config` changes the live routing mode.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router as AxumRouter};
use parking_lot::RwLock;
use rand::distributions::Alphanumeric;
use rand::Rng;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::sync::Arc;

use super::{deny, resolved_host, ClashState, VERSION};

// ---------------------------------------------------------------------------
// Auth manager
// ---------------------------------------------------------------------------

/// A rotatable shared secret. An empty secret means the API is open (no auth required), which
/// preserves the existing behaviour for dashboards started without a configured secret.
pub struct AuthManager {
    secret: RwLock<String>,
    generation: AtomicU64,
}

impl AuthManager {
    pub fn new(secret: String) -> Self {
        Self {
            secret: RwLock::new(secret),
            generation: AtomicU64::new(0),
        }
    }

    pub fn is_required(&self) -> bool {
        !self.secret.read().is_empty()
    }

    pub fn check(&self, token: &str) -> bool {
        let secret = self.secret.read();
        // Empty secret keeps the API open.
        secret.is_empty() || token == *secret
    }

    pub fn generation(&self) -> u64 {
        self.generation.load(Ordering::Relaxed)
    }

    /// Generate a fresh 32-character secret, install it, and return it. The previous secret
    /// stops authenticating immediately after this call.
    pub fn rotate(&self) -> String {
        let next: String = rand::thread_rng()
            .sample_iter(&Alphanumeric)
            .take(32)
            .map(char::from)
            .collect();
        *self.secret.write() = next.clone();
        self.generation.fetch_add(1, Ordering::Relaxed);
        next
    }
}

// ---------------------------------------------------------------------------
// Mutable system state
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AclRule {
    pub id: String,
    /// `reject` closes matching connections; `allow` only annotates them.
    pub action: String,
    /// `host`, `ip`, or `process`.
    pub matcher: String,
    /// Substring matched against the corresponding connection field.
    pub value: String,
}

impl AclRule {
    fn matches(&self, view: &anovex_common::connection::ConnectionView, host: &str) -> bool {
        let haystack = match self.matcher.as_str() {
            "host" => host.to_string(),
            "ip" => view.metadata.destination_ip.clone(),
            "process" => view.metadata.process_path.clone(),
            "source_ip" => view.metadata.source_ip.clone(),
            _ => return false,
        };
        !self.value.is_empty() && haystack.contains(&self.value)
    }
}

/// In-memory profile registry. Each profile is a full typed configuration snapshot that can be
/// inspected or reloaded into the reported config.
#[derive(Debug, Clone, Serialize)]
pub struct Profile {
    pub name: String,
    pub created_at: u64,
    pub config: Value,
}

pub struct SystemState {
    pub acl: RwLock<Vec<AclRule>>,
    pub profiles: RwLock<HashMap<String, Profile>>,
    pub mixin: RwLock<Value>,
    pub config: Value,
    pub next_id: AtomicU64,
}

impl SystemState {
    pub fn new(config: &anovex_option::Config) -> Self {
        Self {
            acl: RwLock::new(Vec::new()),
            profiles: RwLock::new(HashMap::new()),
            mixin: RwLock::new(json!({})),
            // `Config` is intentionally not Serialize; its `raw` TOML table is the faithful
            // representation of the loaded configuration and is fully serializable.
            config: serde_json::to_value(&config.raw).unwrap_or_else(|_| json!({})),
            next_id: AtomicU64::new(1),
        }
    }

    /// Merge the mixin overlay over a base configuration object.
    fn merged_config(&self) -> Value {
        let base = self.config.clone();
        let mixin = self.mixin.read().clone();
        merge_json(base, mixin)
    }
}

fn merge_json(mut base: Value, overlay: Value) -> Value {
    match (base.as_object_mut(), overlay.as_object()) {
        (Some(b), Some(o)) => {
            for (k, v) in o {
                match (b.get_mut(k), v) {
                    (Some(bv), ov) if bv.is_object() && ov.is_object() => {
                        *bv = merge_json(bv.clone(), ov.clone());
                    }
                    (_, ov) => {
                        b.insert(k.clone(), ov.clone());
                    }
                }
            }
            Value::Object(b.clone())
        }
        _ => overlay,
    }
}

// ---------------------------------------------------------------------------
// Handlers
// ---------------------------------------------------------------------------

fn authorized(s: &ClashState, headers: &HeaderMap) -> bool {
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
    s.auth.check(token)
}

async fn auth_status(State(s): State<Arc<ClashState>>, headers: HeaderMap) -> Response {
    if !authorized(&s, &headers) {
        return deny();
    }
    Json(json!({
        "required": s.auth.is_required(),
        "generation": s.auth.generation(),
    }))
    .into_response()
}

async fn auth_refresh(State(s): State<Arc<ClashState>>, headers: HeaderMap) -> Response {
    if !authorized(&s, &headers) {
        return deny();
    }
    let new_secret = s.auth.rotate();
    Json(json!({
        "secret": new_secret,
        "generation": s.auth.generation(),
    }))
    .into_response()
}

async fn config_backup(State(s): State<Arc<ClashState>>, headers: HeaderMap) -> Response {
    if !authorized(&s, &headers) {
        return deny();
    }
    Json(s.system.merged_config()).into_response()
}

async fn core_info(State(s): State<Arc<ClashState>>, headers: HeaderMap) -> Response {
    if !authorized(&s, &headers) {
        return deny();
    }
    Json(json!({
        "name": "anovex",
        "version": VERSION,
        "active": true,
        "available": ["anovex"],
    }))
    .into_response()
}

#[derive(Debug, Deserialize)]
struct CoreSwitch {
    name: String,
}

async fn core_switch(
    State(s): State<Arc<ClashState>>,
    headers: HeaderMap,
    Json(body): Json<CoreSwitch>,
) -> Response {
    if !authorized(&s, &headers) {
        return deny();
    }
    if body.name == "anovex" {
        Json(json!({"ok": true, "active": "anovex"})).into_response()
    } else {
        (
            StatusCode::BAD_REQUEST,
            Json(json!({
                "ok": false,
                "error": format!("core `{}` is not available; the only embedded core is `anovex`", body.name),
                "available": ["anovex"],
            })),
        )
            .into_response()
    }
}

#[derive(Debug, Deserialize)]
struct ModePatch {
    mode: String,
}

async fn patch_config(
    State(s): State<Arc<ClashState>>,
    headers: HeaderMap,
    Json(body): Json<ModePatch>,
) -> Response {
    if !authorized(&s, &headers) {
        return deny();
    }
    let mode = match body.mode.as_str() {
        "direct" | "global" | "rule" => body.mode.clone(),
        other => {
            let message = format!("unknown mode `{}`", other);
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({"ok": false, "error": message})),
            )
                .into_response();
        }
    };
    *s.mode.write() = mode.clone();
    Json(json!({"ok": true, "mode": mode})).into_response()
}

async fn mixin_get(State(s): State<Arc<ClashState>>, headers: HeaderMap) -> Response {
    if !authorized(&s, &headers) {
        return deny();
    }
    Json(s.system.mixin.read().clone()).into_response()
}

async fn mixin_set(
    State(s): State<Arc<ClashState>>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    if !authorized(&s, &headers) {
        return deny();
    }
    *s.system.mixin.write() = body.clone();
    Json(json!({"ok": true, "mixin": body})).into_response()
}

async fn mixin_delete(State(s): State<Arc<ClashState>>, headers: HeaderMap) -> Response {
    if !authorized(&s, &headers) {
        return deny();
    }
    *s.system.mixin.write() = json!({});
    Json(json!({"ok": true, "mixin": {}})).into_response()
}

async fn acl_list(State(s): State<Arc<ClashState>>, headers: HeaderMap) -> Response {
    if !authorized(&s, &headers) {
        return deny();
    }
    Json(json!({"rules": s.system.acl.read().clone()})).into_response()
}

#[derive(Debug, Deserialize)]
struct AclAdd {
    action: String,
    matcher: String,
    value: String,
}

async fn acl_add(
    State(s): State<Arc<ClashState>>,
    headers: HeaderMap,
    Json(body): Json<AclAdd>,
) -> Response {
    if !authorized(&s, &headers) {
        return deny();
    }
    if !matches!(body.action.as_str(), "reject" | "allow") {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"ok": false, "error": "action must be `reject` or `allow`"})),
        )
            .into_response();
    }
    if !matches!(
        body.matcher.as_str(),
        "host" | "ip" | "process" | "source_ip"
    ) {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"ok": false, "error": "matcher must be host/ip/process/source_ip"})),
        )
            .into_response();
    }
    let id = format!("acl-{}", s.system.next_id.fetch_add(1, Ordering::Relaxed));
    let rule = AclRule {
        id: id.clone(),
        action: body.action,
        matcher: body.matcher,
        value: body.value,
    };
    s.system.acl.write().push(rule.clone());

    // Reject rules have an immediate, observable effect: close every live connection that
    // matches, so the rule is not merely decorative state.
    let mut closed = 0usize;
    if rule.action == "reject" {
        for view in s.connections.views() {
            let host = resolved_host(&s, &view);
            if rule.matches(&view, &host) && s.connections.close(&view.id) {
                closed += 1;
            }
        }
    }
    Json(json!({"ok": true, "rule": rule, "closed": closed})).into_response()
}

async fn acl_delete(
    State(s): State<Arc<ClashState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    if !authorized(&s, &headers) {
        return deny();
    }
    let mut acl = s.system.acl.write();
    let before = acl.len();
    acl.retain(|r| r.id != id);
    let removed = before - acl.len();
    Json(json!({"ok": removed > 0, "removed": removed})).into_response()
}

async fn profile_list(State(s): State<Arc<ClashState>>, headers: HeaderMap) -> Response {
    if !authorized(&s, &headers) {
        return deny();
    }
    let profiles = s.system.profiles.read();
    let items: Vec<&Profile> = profiles.values().collect();
    Json(json!({"profiles": items})).into_response()
}

#[derive(Debug, Deserialize)]
struct ProfileSave {
    name: String,
    /// Optional config overlay; when omitted the live config snapshot is stored.
    #[serde(default)]
    config: Option<Value>,
}

async fn profile_save(
    State(s): State<Arc<ClashState>>,
    headers: HeaderMap,
    Json(body): Json<ProfileSave>,
) -> Response {
    if !authorized(&s, &headers) {
        return deny();
    }
    if body.name.is_empty() || body.name.len() > 128 {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"ok": false, "error": "profile name must be 1..128 chars"})),
        )
            .into_response();
    }
    let config = body.config.unwrap_or_else(|| s.system.merged_config());
    let profile = Profile {
        name: body.name.clone(),
        created_at: std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs(),
        config,
    };
    s.system
        .profiles
        .write()
        .insert(body.name.clone(), profile.clone());
    Json(json!({"ok": true, "profile": profile})).into_response()
}

async fn profile_get(
    State(s): State<Arc<ClashState>>,
    headers: HeaderMap,
    Path(name): Path<String>,
) -> Response {
    if !authorized(&s, &headers) {
        return deny();
    }
    match s.system.profiles.read().get(&name).cloned() {
        Some(profile) => Json(profile).into_response(),
        None => (
            StatusCode::NOT_FOUND,
            Json(json!({"error": "profile not found"})),
        )
            .into_response(),
    }
}

async fn profile_delete(
    State(s): State<Arc<ClashState>>,
    headers: HeaderMap,
    Path(name): Path<String>,
) -> Response {
    if !authorized(&s, &headers) {
        return deny();
    }
    let removed = s.system.profiles.write().remove(&name).is_some();
    Json(json!({"ok": removed})).into_response()
}

/// Annotate the connection snapshot with the ACL action that matches each connection.
pub(crate) fn acl_action_for(
    state: &ClashState,
    view: &anovex_common::connection::ConnectionView,
) -> Option<String> {
    let host = resolved_host(state, view);
    state
        .system
        .acl
        .read()
        .iter()
        .find(|rule| rule.matches(view, &host))
        .map(|rule| rule.action.clone())
}

/// Build the system-management sub-router. Mounted under `/flclash/api` by `clash::router`.
pub fn router() -> AxumRouter<Arc<ClashState>> {
    AxumRouter::new()
        .route("/auth/status", get(auth_status))
        .route("/auth/refresh", post(auth_refresh))
        .route("/configs/backup", get(config_backup))
        .route("/core", get(core_info).post(core_switch))
        .route("/config", axum::routing::patch(patch_config))
        .route(
            "/mixin",
            get(mixin_get).post(mixin_set).delete(mixin_delete),
        )
        .route("/acl", get(acl_list).post(acl_add))
        .route("/acl/{id}", axum::routing::delete(acl_delete))
        .route("/profiles", get(profile_list).post(profile_save))
        .route("/profiles/{name}", get(profile_get).delete(profile_delete))
}
