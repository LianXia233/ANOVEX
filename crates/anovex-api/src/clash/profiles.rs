//! Subscription/profile store: conversion, persistence and config merging.
//!
//! Profiles are stored on disk (one directory per profile) so the WebUI's profile page has a
//! durable, rest-of-the-core-independent registry. Applying a profile merges its outbounds and
//! route into the *current* configuration, keeping the user's inbounds, DNS and API settings.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use base64::Engine;
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use toml::{Table, Value as Toml};
use url::Url;

use crate::clash::tasks::unix_now;

const GROUP_TYPES: &[&str] = &[
    "selector",
    "urltest",
    "fallback",
    "loadbalance",
    "direct",
    "block",
];

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ProfileMeta {
    pub id: String,
    pub name: String,
    #[serde(rename = "type")]
    pub kind: String,
    pub url: String,
    #[serde(rename = "userAgent")]
    pub user_agent: String,
    pub timeout: u64,
    pub retry: u64,
    pub interval: u64,
    #[serde(rename = "updatedAt")]
    pub updated_at: String,
    #[serde(default, rename = "updatedUnix")]
    pub updated_unix: u64,
    #[serde(rename = "expireDays")]
    pub expire_days: u64,
    #[serde(rename = "usedShare")]
    pub used_share: f64,
    pub used: String,
    pub total: String,
    pub proxies: usize,
    pub groups: usize,
    pub rules: usize,
    #[serde(rename = "singboxReady")]
    pub singbox_ready: bool,
}

impl ProfileMeta {
    pub fn to_json(&self, active: bool) -> Value {
        json!({
            "id": self.id,
            "name": self.name,
            "type": self.kind,
            "url": self.url,
            "userAgent": self.user_agent,
            "timeout": self.timeout,
            "retry": self.retry,
            "interval": self.interval,
            "updatedAt": self.updated_at,
            "expireDays": self.expire_days,
            "usedShare": self.used_share,
            "used": self.used,
            "total": self.total,
            "proxies": self.proxies,
            "groups": self.groups,
            "rules": self.rules,
            "active": active,
            "singboxReady": self.singbox_ready,
        })
    }
}

pub struct ProfileStore {
    dir: PathBuf,
    active: RwLock<Option<String>>,
}

impl ProfileStore {
    pub fn new(dir: PathBuf) -> Self {
        let _ = std::fs::create_dir_all(&dir);
        let active = std::fs::read_to_string(dir.join("active.json"))
            .ok()
            .and_then(|text| serde_json::from_str::<Value>(&text).ok())
            .and_then(|v| v.get("id").and_then(|id| id.as_str()).map(str::to_string));
        Self {
            dir,
            active: RwLock::new(active),
        }
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    pub fn active_id(&self) -> Option<String> {
        self.active.read().clone()
    }

    pub fn set_active(&self, id: Option<String>) {
        *self.active.write() = id.clone();
        let body = json!({"id": id});
        let _ = std::fs::write(
            self.dir.join("active.json"),
            serde_json::to_string_pretty(&body).unwrap_or_default(),
        );
    }

    fn meta_path(&self, id: &str) -> PathBuf {
        self.dir.join(format!("{id}.json"))
    }

    pub fn config_path(&self, id: &str) -> PathBuf {
        self.dir.join(format!("{id}.toml"))
    }

    pub fn raw_path(&self, id: &str) -> PathBuf {
        self.dir.join(format!("{id}.raw.txt"))
    }

    pub fn list(&self) -> Vec<Value> {
        let active = self.active_id();
        self.list_metas()
            .into_iter()
            .map(|m| m.to_json(active.as_deref() == Some(m.id.as_str())))
            .collect()
    }

    pub fn list_metas(&self) -> Vec<ProfileMeta> {
        let mut metas: Vec<ProfileMeta> = Vec::new();
        let Ok(entries) = std::fs::read_dir(&self.dir) else {
            return metas;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("json") {
                continue;
            }
            if path.file_name().and_then(|n| n.to_str()) == Some("active.json") {
                continue;
            }
            let Ok(text) = std::fs::read_to_string(&path) else {
                continue;
            };
            let Ok(meta) = serde_json::from_str::<ProfileMeta>(&text) else {
                continue;
            };
            if is_safe_id(&meta.id) {
                metas.push(meta);
            }
        }
        metas.sort_by(|a, b| b.updated_at.cmp(&a.updated_at));
        metas
    }

    pub fn meta_modified_unix(&self, id: &str) -> u64 {
        if !is_safe_id(id) {
            return 0;
        }
        std::fs::metadata(self.meta_path(id))
            .ok()
            .and_then(|m| m.modified().ok())
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_secs())
            .unwrap_or(0)
    }

    pub fn get(&self, id: &str) -> Option<ProfileMeta> {
        if !is_safe_id(id) {
            return None;
        }
        let text = std::fs::read_to_string(self.meta_path(id)).ok()?;
        serde_json::from_str(&text).ok()
    }

    pub fn get_json(&self, id: &str) -> Option<Value> {
        let meta = self.get(id)?;
        Some(meta.to_json(self.active_id().as_deref() == Some(id)))
    }

    pub fn save(&self, meta: &ProfileMeta, raw: &str, toml_text: &str) -> Result<(), String> {
        if !is_safe_id(&meta.id) {
            return Err("非法的配置 ID".into());
        }
        std::fs::create_dir_all(&self.dir).map_err(|e| e.to_string())?;
        std::fs::write(self.raw_path(&meta.id), raw).map_err(|e| e.to_string())?;
        std::fs::write(self.config_path(&meta.id), toml_text).map_err(|e| e.to_string())?;
        self.save_meta(meta)
    }

    pub fn save_meta(&self, meta: &ProfileMeta) -> Result<(), String> {
        if !is_safe_id(&meta.id) {
            return Err("非法的配置 ID".into());
        }
        std::fs::create_dir_all(&self.dir).map_err(|e| e.to_string())?;
        std::fs::write(
            self.meta_path(&meta.id),
            serde_json::to_string_pretty(meta).map_err(|e| e.to_string())?,
        )
        .map_err(|e| e.to_string())
    }

    pub fn delete(&self, id: &str) -> bool {
        if !is_safe_id(id) {
            return false;
        }
        let removed = std::fs::remove_file(self.meta_path(id)).is_ok();
        let _ = std::fs::remove_file(self.config_path(id));
        let _ = std::fs::remove_file(self.raw_path(id));
        if self.active_id().as_deref() == Some(id) {
            self.set_active(None);
        }
        removed
    }

    pub fn config_text(&self, id: &str) -> Option<String> {
        if !is_safe_id(id) {
            return None;
        }
        std::fs::read_to_string(self.config_path(id)).ok()
    }

    pub fn raw_text(&self, id: &str) -> Option<String> {
        if !is_safe_id(id) {
            return None;
        }
        std::fs::read_to_string(self.raw_path(id)).ok()
    }
}

pub(crate) fn is_safe_id(id: &str) -> bool {
    !id.is_empty()
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
}

#[derive(Debug, Clone)]
pub struct Converted {
    pub toml: String,
    pub format: &'static str,
    pub nodes: usize,
    pub groups: usize,
    pub rules: usize,
}

/// Converts any supported subscription payload (Clash YAML, sing-box JSON, base64 or a
/// share-link list) into a validated ANOVEX TOML configuration document.
pub fn convert_subscription(text: &str) -> Result<Converted, String> {
    convert_inner(text.trim(), 0)
}

fn convert_inner(text: &str, depth: usize) -> Result<Converted, String> {
    if depth > 2 {
        return Err("subscription nesting is too deep".into());
    }
    if text.is_empty() {
        return Err("订阅内容为空".into());
    }
    if text.starts_with('{') {
        let result = anovex_option::convert::json_to_toml(text)?;
        return finalize(result, "sing-box JSON");
    }
    if looks_like_yaml(text) {
        let result = anovex_option::mihomo::mihomo_to_toml(text)?;
        return finalize(result, "Clash YAML");
    }
    if !text.contains("://") {
        if let Some(decoded) = decode_base64_text(text) {
            if decoded.contains("://")
                || decoded.trim_start().starts_with('{')
                || looks_like_yaml(&decoded)
            {
                return convert_inner(decoded.trim(), depth + 1);
            }
        }
        return Err(
            "无法识别的订阅格式（不是 YAML/JSON，也不是分享链接或 base64 链接列表）".into(),
        );
    }
    let outbounds = parse_share_links(text)?;
    if outbounds.is_empty() {
        return Err("链接列表中没有可转换的节点".into());
    }
    let toml = config_from_outbounds(outbounds);
    finalize(
        anovex_option::convert::ConversionResult {
            toml,
            warnings: Vec::new(),
            errors: Vec::new(),
        },
        "share links",
    )
}

fn looks_like_yaml(text: &str) -> bool {
    text.lines().take(20).any(|line| {
        let line = line.trim_start();
        line.starts_with("proxies:")
            || line.starts_with("proxy-groups:")
            || line.starts_with("mixed-port:")
            || line.starts_with("socks-port:")
            || line.starts_with("port:")
    })
}

fn decode_base64_text(text: &str) -> Option<String> {
    let compact: String = text.chars().filter(|c| !c.is_whitespace()).collect();
    if compact.len() < 16 {
        return None;
    }
    for engine in [
        base64::engine::general_purpose::STANDARD,
        base64::engine::general_purpose::URL_SAFE,
        base64::engine::general_purpose::STANDARD_NO_PAD,
        base64::engine::general_purpose::URL_SAFE_NO_PAD,
    ] {
        if let Ok(bytes) = engine.decode(compact.as_bytes()) {
            if let Ok(decoded) = String::from_utf8(bytes) {
                return Some(decoded);
            }
        }
    }
    None
}

fn finalize(
    result: anovex_option::convert::ConversionResult,
    format: &'static str,
) -> Result<Converted, String> {
    if !result.errors.is_empty() {
        return Err(format!("转换失败: {}", result.errors.join("; ")));
    }
    // Subscription / import output is not operator-authored: parse it without `${VAR}`
    // expansion so attacker-chosen node names, passwords and URLs cannot pull this process's
    // environment into the profile file or abort the import on an unset variable.
    let config = anovex_option::Config::parse_untrusted(&result.toml)
        .map_err(|e| format!("生成的配置无法解析: {e}"))?;
    config
        .validate()
        .map_err(|e| format!("生成的配置校验失败: {e}"))?;
    let parsed: Table = toml::from_str(&result.toml).map_err(|e| e.to_string())?;
    let outbounds = parsed
        .get("outbounds")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();
    let nodes = outbounds
        .iter()
        .filter(|ob| {
            ob.get("type")
                .and_then(|t| t.as_str())
                .map(|t| !GROUP_TYPES.contains(&t))
                .unwrap_or(false)
        })
        .count();
    let groups = outbounds.len().saturating_sub(nodes);
    let rules = parsed
        .get("route")
        .and_then(|r| r.get("rules"))
        .and_then(|r| r.as_array())
        .map(|r| r.len())
        .unwrap_or(0);
    Ok(Converted {
        toml: result.toml,
        format,
        nodes,
        groups,
        rules,
    })
}

fn config_from_outbounds(outbounds: Vec<Table>) -> String {
    let tags: Vec<String> = outbounds
        .iter()
        .filter_map(|ob| ob.get("tag").and_then(|t| t.as_str()).map(str::to_string))
        .collect();
    let mut root = Table::new();
    let mut log = Table::new();
    log.insert("level".into(), Toml::String("info".into()));
    root.insert("log".into(), Toml::Table(log));

    let mut inbound = Table::new();
    inbound.insert("tag".into(), Toml::String("mixed-in".into()));
    inbound.insert("type".into(), Toml::String("mixed".into()));
    inbound.insert("listen".into(), Toml::String("127.0.0.1".into()));
    inbound.insert("listen_port".into(), Toml::Integer(7890));
    root.insert("inbounds".into(), Toml::Array(vec![Toml::Table(inbound)]));

    let mut list: Vec<Toml> = outbounds.into_iter().map(Toml::Table).collect();
    let final_tag = if tags.len() >= 2 {
        let mut selector = Table::new();
        selector.insert("tag".into(), Toml::String("PROXY".into()));
        selector.insert("type".into(), Toml::String("selector".into()));
        selector.insert(
            "outbounds".into(),
            Toml::Array(tags.iter().cloned().map(Toml::String).collect()),
        );
        selector.insert("default".into(), Toml::String(tags[0].clone()));
        list.push(Toml::Table(selector));

        let mut urltest = Table::new();
        urltest.insert("tag".into(), Toml::String("AUTO".into()));
        urltest.insert("type".into(), Toml::String("urltest".into()));
        urltest.insert(
            "outbounds".into(),
            Toml::Array(tags.iter().cloned().map(Toml::String).collect()),
        );
        urltest.insert(
            "url".into(),
            Toml::String("https://www.gstatic.com/generate_204".into()),
        );
        urltest.insert("interval".into(), Toml::String("60s".into()));
        urltest.insert("tolerance".into(), Toml::Integer(50));
        list.push(Toml::Table(urltest));
        "PROXY".to_string()
    } else {
        tags.first().cloned().unwrap_or_else(|| "direct".into())
    };
    for tag in ["direct", "block"] {
        let mut ob = Table::new();
        ob.insert("tag".into(), Toml::String(tag.into()));
        ob.insert("type".into(), Toml::String(tag.into()));
        list.push(Toml::Table(ob));
    }
    root.insert("outbounds".into(), Toml::Array(list));

    let mut route = Table::new();
    route.insert("final".into(), Toml::String(final_tag));
    root.insert("route".into(), Toml::Table(route));

    let mut clash_api = Table::new();
    clash_api.insert(
        "external_controller".into(),
        Toml::String("127.0.0.1:9090".into()),
    );
    let mut experimental = Table::new();
    experimental.insert("clash_api".into(), Toml::Table(clash_api));
    root.insert("experimental".into(), Toml::Table(experimental));

    toml::to_string_pretty(&root).unwrap_or_default()
}

/// Merges the outbounds/route of a converted profile into the live configuration, keeping
/// inbounds, DNS, API and logging settings untouched.
pub fn merge_into_base(base_text: &str, profile_toml: &str) -> Result<String, String> {
    let mut base: Table =
        toml::from_str(base_text).map_err(|e| format!("现有配置解析失败: {e}"))?;
    let profile: Table = toml::from_str(profile_toml).map_err(|e| format!("配置解析失败: {e}"))?;
    let outbounds = profile
        .get("outbounds")
        .cloned()
        .ok_or_else(|| "配置缺少 outbounds".to_string())?;
    if outbounds.as_array().map(|a| a.is_empty()).unwrap_or(true) {
        return Err("配置没有可用节点".into());
    }
    let mut outbounds = outbounds;
    let has_selector = outbounds
        .as_array()
        .map(|list| {
            list.iter()
                .any(|ob| ob.get("type").and_then(|t| t.as_str()) == Some("selector"))
        })
        .unwrap_or(false);
    if !has_selector {
        // Subscription groups can be url-test only; add a manual selector so the WebUI proxy
        // page can switch nodes and the route keeps a stable entry point.
        let node_tags: Vec<String> = outbounds
            .as_array()
            .map(|list| {
                list.iter()
                    .filter(|ob| {
                        ob.get("type")
                            .and_then(|t| t.as_str())
                            .map(|t| !GROUP_TYPES.contains(&t))
                            .unwrap_or(false)
                    })
                    .filter_map(|ob| ob.get("tag").and_then(|t| t.as_str()).map(str::to_string))
                    .collect()
            })
            .unwrap_or_default();
        if !node_tags.is_empty() {
            if let Some(list) = outbounds.as_array_mut() {
                let mut selector = Table::new();
                selector.insert("tag".into(), Toml::String("PROXY".into()));
                selector.insert("type".into(), Toml::String("selector".into()));
                selector.insert(
                    "outbounds".into(),
                    Toml::Array(node_tags.iter().cloned().map(Toml::String).collect()),
                );
                selector.insert("default".into(), Toml::String(node_tags[0].clone()));
                list.push(Toml::Table(selector));
            }
        }
    }
    base.insert("outbounds".into(), outbounds);
    if let Some(route) = profile.get("route") {
        let mut route = route.clone();
        if !has_selector {
            if let Some(table) = route.as_table_mut() {
                table.insert("final".into(), Toml::String("PROXY".into()));
            }
        }
        base.insert("route".into(), route);
    } else if !has_selector {
        let mut route = Table::new();
        route.insert("final".into(), Toml::String("PROXY".into()));
        base.insert("route".into(), Toml::Table(route));
    }

    // Sync subscription-delivered `proxy_server_nameserver` (and clear any stale
    // `proxy_server_nameserver` left over from a previously applied subscription).
    if let Some(base_dns) = base.get_mut("dns").and_then(|v| v.as_table_mut()) {
        let new_psn = profile
            .get("dns")
            .and_then(|d| d.get("proxy_server_nameserver"))
            .and_then(|v| v.as_array())
            .filter(|a| !a.is_empty())
            .cloned();
        if let Some(psn) = new_psn {
            base_dns.insert("proxy_server_nameserver".into(), Toml::Array(psn));
        } else {
            base_dns.remove("proxy_server_nameserver");
        }
        // Self-developed Real-IP DNS engine: strip any legacy fakeip server/rules.
        if let Some(servers) = base_dns.get_mut("servers").and_then(|v| v.as_array_mut()) {
            servers.retain(|s| s.get("type").and_then(|v| v.as_str()) != Some("fakeip"));
        }
        if let Some(rules) = base_dns.get_mut("rules").and_then(|v| v.as_array_mut()) {
            rules.retain(|r| r.get("server").and_then(|v| v.as_str()) != Some("fakeip"));
        }
    } else if let Some(prof_dns) = profile.get("dns") {
        base.insert("dns".into(), prof_dns.clone());
    }

    let text = toml::to_string_pretty(&base).map_err(|e| e.to_string())?;
    let config =
        anovex_option::Config::parse_str(&text).map_err(|e| format!("合并后配置无效: {e}"))?;
    config
        .validate()
        .map_err(|e| format!("合并后配置校验失败: {e}"))?;
    Ok(text)
}

// ---------------------------------------------------------------------------
// Share-link parsing (ss / vmess / vless / trojan / hysteria2 / tuic / anytls)
// ---------------------------------------------------------------------------

fn parse_share_links(text: &str) -> Result<Vec<Table>, String> {
    let mut out = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let lower = line.to_ascii_lowercase();
        let parsed = if lower.starts_with("vmess://") {
            parse_vmess(line)
        } else if lower.starts_with("vless://") {
            parse_uri(line, "vless")
        } else if lower.starts_with("trojan://") {
            parse_uri(line, "trojan")
        } else if lower.starts_with("ss://") {
            parse_ss(line)
        } else if lower.starts_with("hysteria2://") || lower.starts_with("hy2://") {
            parse_uri(line, "hysteria2")
        } else if lower.starts_with("tuic://") {
            parse_uri(line, "tuic")
        } else if lower.starts_with("anytls://") {
            parse_uri(line, "anytls")
        } else {
            None
        };
        if let Some(table) = parsed {
            out.push(table);
        }
    }
    // Share links often omit or repeat names; duplicate TOML outbound tags would fail
    // validation, so make every tag unique while preserving the first occurrence.
    let mut seen: HashMap<String, usize> = HashMap::new();
    for table in &mut out {
        let base = table
            .get("tag")
            .and_then(|t| t.as_str())
            .unwrap_or("node")
            .to_string();
        let count = seen.entry(base.clone()).or_insert(0);
        *count += 1;
        if *count > 1 {
            table.insert("tag".into(), tstr(format!("{base} ({count})")));
        }
    }
    Ok(out)
}

fn tstr(value: impl Into<String>) -> Toml {
    Toml::String(value.into())
}

fn tbool(value: bool) -> Toml {
    Toml::Boolean(value)
}

fn tint(value: u64) -> Toml {
    Toml::Integer(value as i64)
}

fn parse_bool(value: Option<&String>) -> bool {
    value
        .map(|v| matches!(v.to_ascii_lowercase().as_str(), "1" | "true" | "yes" | "on"))
        .unwrap_or(false)
}

fn parse_vmess(line: &str) -> Option<Table> {
    let encoded = line.strip_prefix("vmess://")?;
    let decoded = decode_base64_text(encoded)?;
    let js: Value = serde_json::from_str(&decoded).ok()?;
    let server = js.get("add")?.as_str()?.to_string();
    let port = js
        .get("port")
        .and_then(|v| {
            v.as_str()
                .and_then(|s| s.parse::<u64>().ok())
                .or_else(|| v.as_u64())
        })
        .unwrap_or(443);
    let uuid = js.get("id")?.as_str()?.to_string();
    let name = js.get("ps").and_then(|v| v.as_str()).unwrap_or("vmess");
    let mut ob = Table::new();
    ob.insert("tag".into(), tstr(name));
    ob.insert("type".into(), tstr("vmess"));
    ob.insert("server".into(), tstr(server.clone()));
    ob.insert("server_port".into(), tint(port));
    ob.insert("uuid".into(), tstr(uuid));
    let security = match js.get("scy").and_then(|v| v.as_str()).unwrap_or("") {
        "" | "auto" => "aes-128-gcm",
        other => other,
    };
    ob.insert("security".into(), tstr(security));
    ob.insert(
        "alter_id".into(),
        tint(
            js.get("aid")
                .and_then(|v| {
                    v.as_str()
                        .and_then(|s| s.parse().ok())
                        .or_else(|| v.as_u64())
                })
                .unwrap_or(0),
        ),
    );
    let tls_on = js
        .get("tls")
        .and_then(|v| v.as_str())
        .map(|v| v.eq_ignore_ascii_case("tls"))
        .unwrap_or(false);
    if tls_on {
        let sni = js
            .get("sni")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .or_else(|| {
                js.get("host")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.is_empty())
            })
            .unwrap_or(server.as_str());
        let mut tls = Table::new();
        tls.insert("enabled".into(), tbool(true));
        tls.insert("server_name".into(), tstr(sni));
        tls.insert(
            "insecure".into(),
            tbool(parse_bool(
                js.get("allowInsecure")
                    .and_then(|v| v.as_str().map(str::to_string))
                    .as_ref(),
            )),
        );
        ob.insert("tls".into(), Toml::Table(tls));
    }
    let net = js.get("net").and_then(|v| v.as_str()).unwrap_or("tcp");
    let host = js.get("host").and_then(|v| v.as_str()).unwrap_or("");
    let path = js.get("path").and_then(|v| v.as_str()).unwrap_or("/");
    if let Some(transport) = transport_table(net, path, host, "") {
        ob.insert("transport".into(), Toml::Table(transport));
    }
    Some(ob)
}

fn transport_table(net: &str, path: &str, host: &str, service: &str) -> Option<Table> {
    let mut t = Table::new();
    match net.to_ascii_lowercase().as_str() {
        "ws" => {
            t.insert("type".into(), tstr("ws"));
            t.insert(
                "path".into(),
                tstr(if path.is_empty() { "/" } else { path }),
            );
            if !host.is_empty() {
                let mut headers = Table::new();
                headers.insert("Host".into(), tstr(host));
                t.insert("headers".into(), Toml::Table(headers));
            }
            Some(t)
        }
        "grpc" => {
            t.insert("type".into(), tstr("grpc"));
            t.insert(
                "service_name".into(),
                tstr(if service.is_empty() { path } else { service }),
            );
            Some(t)
        }
        "h2" | "http" => {
            t.insert("type".into(), tstr("http2"));
            t.insert(
                "path".into(),
                tstr(if path.is_empty() { "/" } else { path }),
            );
            if !host.is_empty() {
                t.insert("host".into(), tstr(host));
            }
            Some(t)
        }
        "httpupgrade" => {
            t.insert("type".into(), tstr("httpupgrade"));
            t.insert(
                "path".into(),
                tstr(if path.is_empty() { "/" } else { path }),
            );
            if !host.is_empty() {
                t.insert("host".into(), tstr(host));
            }
            Some(t)
        }
        _ => None,
    }
}

fn parse_uri(line: &str, kind: &str) -> Option<Table> {
    let url = Url::parse(line).ok()?;
    let host = url.host_str()?.to_string();
    let port = url.port().unwrap_or(443);
    let query: std::collections::HashMap<String, String> = url
        .query_pairs()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
    let tag = if url.fragment().unwrap_or("").is_empty() {
        kind.to_string()
    } else {
        percent_decode(url.fragment().unwrap_or(""))
    };
    let mut ob = Table::new();
    ob.insert("tag".into(), tstr(tag));
    ob.insert("type".into(), tstr(kind));
    ob.insert("server".into(), tstr(host.clone()));
    ob.insert("server_port".into(), tint(port as u64));

    let username = percent_decode(url.username());
    let password = percent_decode(url.password().unwrap_or(""));
    match kind {
        "vless" => {
            ob.insert("uuid".into(), tstr(username));
            if let Some(flow) = query.get("flow").filter(|v| !v.is_empty()) {
                ob.insert("flow".into(), tstr(flow.clone()));
            }
        }
        "trojan" => {
            ob.insert("password".into(), tstr(username));
        }
        "hysteria2" => {
            ob.insert("password".into(), tstr(username));
            let obfs_pw = query
                .get("obfs-password")
                .or_else(|| query.get("obfs_password"))
                .filter(|v| !v.is_empty())
                .cloned()
                .or_else(|| {
                    query
                        .get("obfs")
                        .filter(|v| !v.is_empty() && *v != "salamander" && *v != "none")
                        .cloned()
                });
            if let Some(pw) = obfs_pw {
                ob.insert("obfs".into(), tstr(pw));
            }
            if let Some(mport) = query.get("mport").filter(|v| !v.is_empty()) {
                let ports: Vec<Toml> = mport
                    .split(',')
                    .map(|s| s.trim())
                    .filter(|s| !s.is_empty())
                    .map(tstr)
                    .collect();
                if !ports.is_empty() {
                    ob.insert("server_ports".into(), Toml::Array(ports));
                }
            }
        }
        "tuic" => {
            ob.insert("uuid".into(), tstr(username));
            ob.insert("password".into(), tstr(password));
            if let Some(cc) = query.get("congestion_control") {
                ob.insert("congestion_control".into(), tstr(cc.clone()));
            }
        }
        "anytls" => {
            ob.insert("password".into(), tstr(username));
        }
        _ => {}
    }

    let security = query.get("security").map(|s| s.to_ascii_lowercase());
    let is_reality = security.as_deref() == Some("reality");
    let insecure = parse_bool(query.get("allowInsecure").or_else(|| query.get("insecure")));
    let sni = query
        .get("sni")
        .or_else(|| query.get("peer"))
        .or_else(|| query.get("servername"))
        .cloned();
    if kind != "vless" || security.as_deref() == Some("tls") || is_reality || sni.is_some() {
        let mut tls = Table::new();
        tls.insert("enabled".into(), tbool(true));
        tls.insert(
            "server_name".into(),
            tstr(sni.clone().unwrap_or_else(|| host.clone())),
        );
        tls.insert("insecure".into(), tbool(insecure));
        if let Some(alpn) = query.get("alpn") {
            tls.insert(
                "alpn".into(),
                Toml::Array(
                    alpn.split(',')
                        .filter(|s| !s.is_empty())
                        .map(tstr)
                        .collect(),
                ),
            );
        }
        if kind == "vless" {
            if let Some(fp) = query
                .get("fp")
                .or_else(|| query.get("fingerprint"))
                .filter(|s| {
                    matches!(
                        s.to_ascii_lowercase().as_str(),
                        "chrome" | "firefox" | "safari"
                    )
                })
            {
                let mut utls = Table::new();
                utls.insert("enabled".into(), tbool(true));
                utls.insert("fingerprint".into(), tstr(fp.to_ascii_lowercase()));
                tls.insert("utls".into(), Toml::Table(utls));
            }
            if is_reality {
                if let Some(pbk) = query.get("pbk").filter(|s| !s.is_empty()) {
                    let mut reality = Table::new();
                    reality.insert("enabled".into(), tbool(true));
                    reality.insert("public_key".into(), tstr(pbk.clone()));
                    if let Some(sid) = query.get("sid").filter(|s| !s.is_empty()) {
                        reality.insert("short_id".into(), tstr(sid.clone()));
                    }
                    tls.insert("reality".into(), Toml::Table(reality));
                }
            }
        }
        ob.insert("tls".into(), Toml::Table(tls));
    }
    let net = query
        .get("type")
        .or_else(|| query.get("net"))
        .map(String::as_str)
        .unwrap_or("tcp");
    let path = query.get("path").cloned().unwrap_or_else(|| "/".into());
    let host_header = query.get("host").cloned().unwrap_or_default();
    let service = query.get("serviceName").cloned().unwrap_or_default();
    if let Some(transport) = transport_table(net, &path, &host_header, &service) {
        ob.insert("transport".into(), Toml::Table(transport));
    }
    Some(ob)
}

fn parse_ss(line: &str) -> Option<Table> {
    let (raw, fragment) = match line.split_once('#') {
        Some((raw, fragment)) => (raw, fragment),
        None => (line, ""),
    };
    let raw = raw.strip_prefix("ss://")?;
    let (method, password, host, port) = if let Some((cred, netloc)) = raw.rsplit_once('@') {
        let decoded = decode_base64_text(cred).unwrap_or_else(|| percent_decode(cred));
        let (method, password) = decoded.split_once(':')?;
        let host_port = netloc
            .split('?')
            .next()
            .unwrap_or(netloc)
            .trim_end_matches('/');
        let (host, port) = split_host_port(host_port)?;
        (method.to_string(), password.to_string(), host, port)
    } else {
        let decoded = decode_base64_text(raw)?;
        let (cred, netloc) = decoded.rsplit_once('@')?;
        let (method, password) = cred.split_once(':')?;
        let (host, port) = split_host_port(netloc)?;
        (method.to_string(), password.to_string(), host, port)
    };
    let tag = if fragment.is_empty() {
        "ss".to_string()
    } else {
        percent_decode(fragment)
    };
    let mut ob = Table::new();
    ob.insert("tag".into(), tstr(tag));
    ob.insert("type".into(), tstr("shadowsocks"));
    ob.insert("server".into(), tstr(host));
    ob.insert("server_port".into(), tint(port));
    ob.insert("method".into(), tstr(method));
    ob.insert("password".into(), tstr(password));
    Some(ob)
}

fn split_host_port(netloc: &str) -> Option<(String, u64)> {
    let netloc = netloc.split('#').next().unwrap_or(netloc);
    if let Some(rest) = netloc.strip_prefix('[') {
        let (host, tail) = rest.split_once(']')?;
        let port = tail.strip_prefix(':').unwrap_or("443").parse().ok()?;
        return Some((host.to_string(), port));
    }
    match netloc.rsplit_once(':') {
        Some((host, port)) => Some((host.to_string(), port.parse().ok()?)),
        None => Some((netloc.to_string(), 443)),
    }
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            // Decode on the byte slice, never on `&str`: a `%` followed by a multi-byte UTF-8
            // sequence would slice at a non-char boundary and panic the daemon (panic=abort).
            let hi = (bytes[i + 1] as char).to_digit(16);
            let lo = (bytes[i + 2] as char).to_digit(16);
            if let (Some(hi), Some(lo)) = (hi, lo) {
                out.push((hi as u8) * 16 + lo as u8);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Builds a fresh profile id (timestamp + random suffix) without extra dependencies.
pub fn new_profile_id() -> String {
    use rand::RngCore;
    let mut bytes = [0u8; 4];
    rand::thread_rng().fill_bytes(&mut bytes);
    format!("{:x}{:08x}", unix_now(), u32::from_le_bytes(bytes))
}

/// ISO-like timestamp the WebUI can render directly.
pub fn now_label() -> String {
    let secs = unix_now();
    // Minimal UTC formatter: YYYY-MM-DDTHH:MM:SSZ.
    let days = secs / 86_400;
    let rem = secs % 86_400;
    let (y, m, d) = civil_from_days(days as i64);
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        y,
        m,
        d,
        rem / 3600,
        (rem % 3600) / 60,
        rem % 60
    )
}

fn civil_from_days(days: i64) -> (i64, u32, u32) {
    // Howard Hinnant's algorithm.
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (if m <= 2 { y + 1 } else { y }, m as u32, d as u32)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ss_links_get_unique_tags() {
        let cred = base64::engine::general_purpose::STANDARD.encode("aes-128-gcm:pw");
        let text = format!(
            "ss://{cred}@127.0.0.1:1080#HK-01\nss://{cred}@127.0.0.1:1081\nss://{cred}@127.0.0.1:1082\n"
        );
        let converted = convert_subscription(&text).expect("ss subscription converts");
        assert!(
            converted.toml.contains("tag = \"HK-01\""),
            "{}",
            converted.toml
        );
        assert_eq!(converted.nodes, 3);
        // Two links had no fragment: the fallback tag must be de-duplicated.
        assert!(
            converted.toml.contains("tag = \"ss\""),
            "{}",
            converted.toml
        );
        assert!(
            converted.toml.contains("tag = \"ss (2)\""),
            "{}",
            converted.toml
        );
    }

    #[test]
    fn subscription_parses_vmess_scy_hy2_obfs_and_ss_plugin_query() {
        let cred = base64::engine::general_purpose::STANDARD.encode("aes-128-gcm:pw");
        let vmess_json = serde_json::json!({
            "add": "127.0.0.1",
            "port": "443",
            "id": "11111111-1111-1111-1111-111111111111",
            "scy": "chacha20-poly1305",
            "ps": "VMess-ChaCha"
        });
        let vmess_b64 = base64::engine::general_purpose::STANDARD.encode(vmess_json.to_string());
        let text = format!(
            "ss://{cred}@127.0.0.1:1080/?plugin=v2ray-plugin#SS-Plugin\n\
             hysteria2://secret@127.0.0.1:8443?obfs=salamander&obfs-password=salam-pw&sni=hy2.example#HY2\n\
             vmess://{vmess_b64}\n"
        );
        let converted = convert_subscription(&text).expect("mixed protocols convert");
        assert_eq!(converted.nodes, 3);
        assert!(
            converted.toml.contains("obfs = \"salam-pw\""),
            "{}",
            converted.toml
        );
        assert!(
            converted.toml.contains("security = \"chacha20-poly1305\""),
            "{}",
            converted.toml
        );
    }

    #[test]
    fn percent_decode_handles_multibyte_text_and_malformed_escapes() {
        assert_eq!(super::percent_decode("a%20b"), "a b");
        assert_eq!(super::percent_decode("%E4%B8%AD%E6%96%87"), "中文");
        // `%` followed by a multi-byte character must stay literal instead of panicking.
        assert_eq!(super::percent_decode("%中文"), "%中文");
        assert_eq!(super::percent_decode("100%"), "100%");
        assert_eq!(super::percent_decode("%zz"), "%zz");
    }
}
