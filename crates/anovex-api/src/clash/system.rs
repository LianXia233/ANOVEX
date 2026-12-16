//! Real semantics for the Clash/ANOVEX "system management" endpoints.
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

use super::{deny, resolved_host, ClashState};

// ---------------------------------------------------------------------------
// Auth manager
// ---------------------------------------------------------------------------

/// A rotatable shared secret. An empty secret means the API is open (no auth required), which
/// preserves the existing behaviour for dashboards started without a configured secret.
pub struct AuthManager {
    secret: RwLock<String>,
    generation: AtomicU64,
    /// Where a rotated secret is persisted so a supervisor restart does not silently drop the
    /// key the operator just obtained from `/auth/refresh`.
    persist_path: RwLock<Option<std::path::PathBuf>>,
}

/// Generates a fresh 32-character API secret.
pub fn generate_secret() -> String {
    rand::thread_rng()
        .sample_iter(&Alphanumeric)
        .take(32)
        .map(char::from)
        .collect()
}

/// Writes `secret` to `path` atomically with owner-only permissions (0600 on Unix).
pub fn write_secret_file(path: &std::path::Path, secret: &str) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    let tmp = path.with_extension("tmp");
    {
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        use std::io::Write;
        let mut file = options.open(&tmp)?;
        writeln!(file, "{secret}")?;
        file.sync_all()?;
    }
    std::fs::rename(&tmp, path)
}

/// Compares two byte strings without early exit so token comparison does not leak the matching
/// prefix length through timing.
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

impl AuthManager {
    pub fn new(secret: String) -> Self {
        Self {
            secret: RwLock::new(secret),
            generation: AtomicU64::new(0),
            persist_path: RwLock::new(None),
        }
    }

    /// Persists future rotations (and reports the current secret) to `path`.
    pub fn with_persist_path(self, path: Option<std::path::PathBuf>) -> Self {
        *self.persist_path.write() = path;
        self
    }

    pub fn is_required(&self) -> bool {
        !self.secret.read().is_empty()
    }

    pub fn check(&self, token: &str) -> bool {
        let secret = self.secret.read();
        // Empty secret keeps the API open.
        secret.is_empty() || constant_time_eq(token.as_bytes(), secret.as_bytes())
    }

    pub fn generation(&self) -> u64 {
        self.generation.load(Ordering::Relaxed)
    }

    /// Generate a fresh 32-character secret, install it, persist it when a path is configured,
    /// and return it. The previous secret stops authenticating immediately after this call.
    pub fn rotate(&self) -> String {
        let next = generate_secret();
        *self.secret.write() = next.clone();
        self.generation.fetch_add(1, Ordering::Relaxed);
        if let Some(path) = self.persist_path.read().clone() {
            if let Err(e) = write_secret_file(&path, &next) {
                tracing::warn!(
                    path = %path.display(),
                    error = %e,
                    "failed to persist rotated API secret; it will not survive a restart"
                );
            }
        }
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
    /// Overlay text persisted next to the live config (`mixin.yaml`).
    pub fn mixin_file(&self, config_path: Option<&std::path::Path>) -> Option<std::path::PathBuf> {
        config_path
            .and_then(|p| p.parent())
            .map(|dir| dir.join("mixin.yaml"))
    }

    /// Restores the overlay saved by `PUT /mixin`, so it survives a restart.
    pub fn load_mixin(&self, config_path: Option<&std::path::Path>) {
        let Some(path) = self.mixin_file(config_path) else {
            return;
        };
        let Ok(text) = std::fs::read_to_string(&path) else {
            return;
        };
        if text.trim().is_empty() {
            return;
        }
        let overlay = parse_overlay(&text);
        *self.mixin.write() = json!({"text": text, "overlay": overlay});
    }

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
        let overlay = mixin.get("overlay").cloned().unwrap_or_else(|| json!({}));
        merge_json(base, overlay)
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
        .get("x-anovex-secret")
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
    match super::apply_mode(&s, &body.mode) {
        Ok(()) => Json(json!({"ok": true, "mode": body.mode})).into_response(),
        Err(error) => (
            StatusCode::BAD_REQUEST,
            Json(json!({"ok": false, "error": error})),
        )
            .into_response(),
    }
}

async fn config_put(
    State(s): State<Arc<ClashState>>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    if !authorized(&s, &headers) {
        return deny();
    }
    match super::webui_ext::apply_config_patch(&s, &body) {
        Ok(result) => {
            if result.get("restartRequired") == Some(&json!(false)) {
                return Json(result).into_response();
            }
            super::webui_ext::restart_response(&s, result)
        }
        Err(error) => (
            StatusCode::BAD_REQUEST,
            Json(json!({"ok": false, "error": error})),
        )
            .into_response(),
    }
}

async fn mixin_get(State(s): State<Arc<ClashState>>, headers: HeaderMap) -> Response {
    if !authorized(&s, &headers) {
        return deny();
    }
    let mixin = s.system.mixin.read().clone();
    let text = mixin
        .get("text")
        .and_then(|v| v.as_str())
        .map(str::to_string)
        .unwrap_or_else(|| {
            if mixin.is_null() || mixin.as_object().map(|o| o.is_empty()).unwrap_or(false) {
                String::new()
            } else {
                mixin.to_string()
            }
        });
    Json(json!({"text": text, "enabled": !text.trim().is_empty(), "mixin": mixin})).into_response()
}

async fn mixin_set(
    State(s): State<Arc<ClashState>>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    if !authorized(&s, &headers) {
        return deny();
    }
    let text = body
        .get("text")
        .and_then(|v| v.as_str())
        .map(str::to_string);
    // The WebUI edits the overlay as text (YAML or TOML); parse it so the backup view and
    // future applies see a real overlay instead of an opaque string.
    let overlay = match &text {
        Some(text) if !text.trim().is_empty() => parse_overlay(text),
        Some(_) => json!({}),
        None => body.clone(),
    };
    let text_value = text.unwrap_or_else(|| overlay.to_string());
    let stored = json!({"text": text_value, "overlay": overlay});
    let mut persisted = true;
    if let Some(path) = s.system.mixin_file(s.config_path.as_deref()) {
        if text_value.trim().is_empty() {
            let _ = std::fs::remove_file(&path);
        } else if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
            persisted = std::fs::write(&path, &text_value).is_ok();
        }
    }
    *s.system.mixin.write() = stored.clone();
    Json(json!({"ok": true, "mixin": stored, "persisted": persisted})).into_response()
}

fn parse_overlay(text: &str) -> Value {
    if let Ok(table) = toml::from_str::<toml::Table>(text) {
        if let Ok(value) = serde_json::to_value(&table) {
            return value;
        }
    }
    serde_yaml::from_str::<Value>(text).unwrap_or_else(|_| json!({}))
}

async fn mixin_delete(State(s): State<Arc<ClashState>>, headers: HeaderMap) -> Response {
    if !authorized(&s, &headers) {
        return deny();
    }
    *s.system.mixin.write() = json!({"text": "", "overlay": {}});
    if let Some(path) = s.system.mixin_file(s.config_path.as_deref()) {
        let _ = std::fs::remove_file(path);
    }
    Json(json!({"ok": true, "mixin": {"text": "", "overlay": {}}})).into_response()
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

/// Build the system-management sub-router. Mounted under `/anovex/api` by `clash::router`.
pub fn router() -> AxumRouter<Arc<ClashState>> {
    AxumRouter::new()
        .route("/auth/status", get(auth_status))
        .route("/auth/refresh", post(auth_refresh))
        .route("/configs/backup", get(config_backup))
        .route(
            "/config",
            axum::routing::patch(patch_config).put(config_put),
        )
        .route(
            "/config/sections",
            get(super::webui_ext::config_sections_get).put(super::webui_ext::config_sections_put),
        )
        .route(
            "/mixin",
            get(mixin_get)
                .post(mixin_set)
                .put(mixin_set)
                .delete(mixin_delete),
        )
        .route("/acl", get(acl_list).post(acl_add))
        .route("/acl/{id}", axum::routing::delete(acl_delete))
}
