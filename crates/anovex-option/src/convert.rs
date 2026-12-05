//! Conversion from the reference project's (sing-box) JSON configuration to TOML.
//!
//! Conversion is explicit about anything it cannot carry over: unknown protocol types,
//! removed features and deprecated fields are reported as warnings/errors instead of
//! being silently dropped.

use serde_json::{Map, Value as Json};
use toml::Value as Toml;

#[derive(Debug, Clone, Default)]
pub struct ConversionResult {
    pub toml: String,
    pub warnings: Vec<String>,
    pub errors: Vec<String>,
}

const REMOVED_INBOUNDS: &[&str] = &["shadowsocksr"];
const REMOVED_OUTBOUNDS: &[&str] = &["shadowsocksr", "dns"];

pub fn json_to_toml(json_text: &str) -> Result<ConversionResult, String> {
    let json: Json = serde_json::from_str(json_text).map_err(|e| format!("invalid JSON: {e}"))?;
    let Json::Object(root) = json else {
        return Err("top-level JSON value must be an object".to_string());
    };

    let mut result = ConversionResult::default();
    let mut out = toml::Table::new();
    let mut migrated_outbounds: Vec<Toml> = Vec::new();

    for (key, value) in root {
        match key.as_str() {
            "inbounds" => {
                let converted = convert_endpoint_array(&key, value, REMOVED_INBOUNDS, &mut result)?;
                out.insert(key, converted);
            }
            "outbounds" => {
                let converted =
                    convert_endpoint_array(&key, value, REMOVED_OUTBOUNDS, &mut result)?;
                out.insert(key, converted);
            }
            "endpoints" => {
                convert_endpoints_to_outbounds(value, &mut migrated_outbounds, &mut result)?;
            }
            "dns" => {
                let converted = convert_dns(value, &mut result)?;
                out.insert(key, converted);
            }
            "route" => {
                let converted = convert_route(value, &mut result)?;
                out.insert(key, converted);
            }
            _ => {
                let converted = convert_value(&value, &key, &mut result)?;
                out.insert(key, converted);
            }
        }
    }

    if !migrated_outbounds.is_empty() {
        match out.get_mut("outbounds") {
            Some(Toml::Array(arr)) => arr.extend(migrated_outbounds),
            _ => {
                out.insert("outbounds".into(), Toml::Array(migrated_outbounds));
            }
        }
    }

    let toml = toml::to_string_pretty(&out).map_err(|e| format!("failed to encode TOML: {e}"))?;
    result.toml = toml;
    Ok(result)
}

fn convert_dns(value: Json, result: &mut ConversionResult) -> Result<Toml, String> {
    let Json::Object(mut dns) = value else {
        return convert_value(&value, "dns", result);
    };
    if dns.contains_key("strategy") {
        result.warnings.push(
            "dns.strategy is deprecated in the reference project; anovex keeps it as a global preference".into(),
        );
    }
    let legacy_fakeip = dns.remove("fakeip");
    let Toml::Table(mut table) = convert_value(&Json::Object(dns), "dns", result)? else {
        unreachable!("object converts to table");
    };

    if let Some(Json::Object(fakeip)) = legacy_fakeip {
        let enabled = fakeip
            .get("enabled")
            .and_then(|v| v.as_bool())
            .unwrap_or(true);
        if enabled {
            let mut server = toml::Table::new();
            server.insert("tag".into(), Toml::String("fakeip".into()));
            server.insert("type".into(), Toml::String("fakeip".into()));
            if let Some(r4) = fakeip.get("inet4_range").and_then(|v| v.as_str()) {
                server.insert("inet4_range".into(), Toml::String(r4.to_string()));
            }
            if let Some(r6) = fakeip.get("inet6_range").and_then(|v| v.as_str()) {
                server.insert("inet6_range".into(), Toml::String(r6.to_string()));
            }
            let servers = table
                .entry("servers")
                .or_insert_with(|| Toml::Array(Vec::new()));
            if let Toml::Array(arr) = servers {
                let already_has_fakeip = arr.iter().any(|item| {
                    item.as_table()
                        .and_then(|t| t.get("type"))
                        .and_then(|v| v.as_str())
                        == Some("fakeip")
                });
                if !already_has_fakeip {
                    arr.push(Toml::Table(server));
                    result.warnings.push(
                        "dns.fakeip was migrated to a `type = \"fakeip\"` entry in `dns.servers`"
                            .into(),
                    );
                }
            }
        }
    }

    Ok(Toml::Table(table))
}

fn convert_route(value: Json, result: &mut ConversionResult) -> Result<Toml, String> {
    let Json::Object(mut route) = value else {
        return convert_value(&value, "route", result);
    };
    for legacy in ["geoip", "geosite"] {
        if route.contains_key(legacy) {
            result.warnings.push(format!(
                "route.{legacy} database is not supported; convert it to a `rule_set` entry"
            ));
        }
    }
    if route.remove("rule_set_ipcidr_match_source").is_some() {
        result.warnings.push(
            "route.rule_set_ipcidr_match_source was removed: set `rule_set_ip_cidr_match_source = true` on individual rules instead"
                .into(),
        );
    }
    convert_value(&Json::Object(route), "route", result)
}

fn convert_endpoint_array(
    key: &str,
    value: Json,
    removed: &[&str],
    result: &mut ConversionResult,
) -> Result<Toml, String> {
    let Json::Array(items) = value else {
        return Err(format!("`{key}` must be an array"));
    };
    let mut converted = Vec::with_capacity(items.len());
    for (idx, item) in items.into_iter().enumerate() {
        let Json::Object(mut map) = item else {
            return Err(format!("`{key}[{idx}]` must be an object"));
        };
        let ty = map
            .get("type")
            .and_then(|v| v.as_str())
            .unwrap_or_default()
            .to_string();
        if removed.contains(&ty.as_str()) {
            result.errors.push(format!(
                "{key}[{idx}] (`{ty}`) was removed in the reference project and cannot be converted"
            ));
            continue;
        }
        if !is_supported_type(&ty, key) {
            result.warnings.push(format!(
                "{key}[{idx}] (`{ty}`) is emitted as-is but is not implemented by this anovex build"
            ));
        }
        if key == "outbounds" && ty == "wireguard" {
            normalize_legacy_wireguard_outbound(&mut map);
        }
        converted.push(convert_value(
            &Json::Object(map),
            &format!("{key}[{idx}]"),
            result,
        )?);
    }
    Ok(Toml::Array(converted))
}

fn normalize_legacy_wireguard_outbound(map: &mut Map<String, Json>) {
    if !map.contains_key("peer_endpoint") {
        if let (Some(server), Some(port)) = (
            map.remove("server")
                .and_then(|v| v.as_str().map(str::to_string)),
            map.remove("server_port").and_then(|v| v.as_u64()),
        ) {
            let endpoint = if server.contains(':') {
                format!("[{server}]:{port}")
            } else {
                format!("{server}:{port}")
            };
            map.insert("peer_endpoint".into(), Json::String(endpoint));
        }
    }
    if let Some(psk) = map.remove("pre_shared_key") {
        map.entry("peer_preshared_key").or_insert(psk);
    }
}

fn convert_endpoints_to_outbounds(
    value: Json,
    outbounds: &mut Vec<Toml>,
    result: &mut ConversionResult,
) -> Result<(), String> {
    let Json::Array(items) = value else {
        return Err("`endpoints` must be an array".to_string());
    };
    for (idx, item) in items.into_iter().enumerate() {
        let Json::Object(map) = item else {
            return Err(format!("`endpoints[{idx}]` must be an object"));
        };
        let ty = map.get("type").and_then(|v| v.as_str()).unwrap_or_default();
        if ty != "wireguard" {
            result.warnings.push(format!(
                "endpoints[{idx}] (`{ty}`) is not supported and was skipped"
            ));
            continue;
        }

        let mut ob = toml::Table::new();
        ob.insert("type".into(), Toml::String("wireguard".into()));
        if let Some(tag) = map.get("tag").and_then(|v| v.as_str()) {
            ob.insert("tag".into(), Toml::String(tag.to_string()));
        }
        if let Some(pk) = map.get("private_key").and_then(|v| v.as_str()) {
            ob.insert("private_key".into(), Toml::String(pk.to_string()));
        }
        if let Some(addr) = map.get("address") {
            ob.insert(
                "local_address".into(),
                convert_value(addr, &format!("endpoints[{idx}].address"), result)?,
            );
        }
        if let Some(mtu) = map.get("mtu").and_then(|v| v.as_i64()) {
            ob.insert("mtu".into(), Toml::Integer(mtu));
        }
        if let Some(peers) = map.get("peers").and_then(|v| v.as_array()) {
            if peers.len() > 1 {
                result.warnings.push(format!(
                    "endpoints[{idx}] (wireguard) has {} peers; only the first peer is converted",
                    peers.len()
                ));
            }
            if let Some(Json::Object(peer)) = peers.first() {
                if let Some(pubk) = peer.get("public_key").and_then(|v| v.as_str()) {
                    ob.insert("peer_public_key".into(), Toml::String(pubk.to_string()));
                }
                if let (Some(addr), Some(port)) = (
                    peer.get("address").and_then(|v| v.as_str()),
                    peer.get("port").and_then(|v| v.as_u64()),
                ) {
                    let endpoint = if addr.contains(':') {
                        format!("[{addr}]:{port}")
                    } else {
                        format!("{addr}:{port}")
                    };
                    ob.insert("peer_endpoint".into(), Toml::String(endpoint));
                }
                if let Some(psk) = peer.get("pre_shared_key").and_then(|v| v.as_str()) {
                    ob.insert("peer_preshared_key".into(), Toml::String(psk.to_string()));
                }
            }
        }
        outbounds.push(Toml::Table(ob));
    }
    Ok(())
}

fn is_supported_type(ty: &str, section: &str) -> bool {
    let inbounds = [
        "socks",
        "http",
        "mixed",
        "direct",
        "tun",
        "shadowsocks",
        "trojan",
        "vless",
        "vmess",
        "naive",
        "anytls",
        "hysteria2",
        "tuic",
        "redirect",
        "tproxy",
    ];
    let outbounds = [
        "direct",
        "block",
        "socks",
        "http",
        "shadowsocks",
        "vmess",
        "vless",
        "trojan",
        "naive",
        "anytls",
        "hysteria2",
        "tuic",
        "shadowtls",
        "ssh",
        "tor",
        "wireguard",
        "selector",
        "urltest",
        "fallback",
        "loadbalance",
    ];
    let list: &[&str] = if section == "inbounds" {
        &inbounds
    } else {
        &outbounds
    };
    list.contains(&ty)
}

fn convert_value(value: &Json, path: &str, result: &mut ConversionResult) -> Result<Toml, String> {
    match value {
        Json::Null => {
            result
                .warnings
                .push(format!("`{path}` is null and was skipped"));
            Ok(Toml::String(String::new()))
        }
        Json::Bool(b) => Ok(Toml::Boolean(*b)),
        Json::Number(n) => {
            if let Some(i) = n.as_i64() {
                Ok(Toml::Integer(i))
            } else if let Some(f) = n.as_f64() {
                Ok(Toml::Float(f))
            } else {
                Err(format!("`{path}` has an unsupported number"))
            }
        }
        Json::String(s) => Ok(Toml::String(s.clone())),
        Json::Array(items) => {
            let mut out = Vec::with_capacity(items.len());
            for (idx, item) in items.iter().enumerate() {
                if item.is_null() {
                    result
                        .warnings
                        .push(format!("`{path}[{idx}]` is null and was skipped"));
                    continue;
                }
                out.push(convert_value(item, &format!("{path}[{idx}]"), result)?);
            }
            Ok(Toml::Array(out))
        }
        Json::Object(map) => {
            let mut out = toml::Table::new();
            for (k, v) in map {
                if v.is_null() {
                    result
                        .warnings
                        .push(format!("`{path}.{k}` is null and was skipped"));
                    continue;
                }
                out.insert(k.clone(), convert_value(v, &format!("{path}.{k}"), result)?);
            }
            Ok(Toml::Table(out))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn converts_minimal_config() {
        let json = r#"{
            "log": {"level": "debug"},
            "dns": {"servers": [{"tag": "remote", "address": "https://dns.google/dns-query"}], "final": "remote"},
            "inbounds": [{"type": "socks", "tag": "in", "listen_port": 1080}],
            "outbounds": [{"type": "direct", "tag": "direct"}, {"type": "block", "tag": "block"}],
            "route": {"final": "direct", "rules": [{"domain_suffix": [".example.com"], "outbound": "block"}]}
        }"#;
        let res = json_to_toml(json).unwrap();
        assert!(res.errors.is_empty());
        assert!(res.toml.contains("listen_port = 1080"));
        assert!(res.toml.contains("[[outbounds]]"));
        // The result must be loadable by our own parser.
        let cfg = crate::Config::parse_str(&res.toml).unwrap();
        assert_eq!(cfg.inbounds.len(), 1);
        // User server preserved verbatim; built-in public DNS force-injected by tag.
        let remote = cfg.dns.servers.iter().find(|s| s.tag == "remote").unwrap();
        assert_eq!(
            remote.address.as_deref(),
            Some("https://dns.google/dns-query")
        );
        assert!(cfg.dns.servers.iter().any(|s| s.tag.contains("-global-")));
    }

    #[test]
    fn reports_removed_protocol() {
        let json = r#"{"outbounds":[{"type":"shadowsocksr","tag":"ssr"}]}"#;
        let res = json_to_toml(json).unwrap();
        assert_eq!(res.errors.len(), 1);
    }

    #[test]
    fn converts_modern_protocols_fakeip_and_wireguard_endpoint() {
        let json = r#"{
            "dns": {
                "servers": [{"tag": "remote", "address": "https://1.1.1.1/dns-query"}],
                "fakeip": {"enabled": true, "inet4_range": "198.18.0.0/15"},
                "final": "remote"
            },
            "inbounds": [
                {"type": "vless", "tag": "vless-in", "listen_port": 443, "users": [{"uuid": "11111111-1111-1111-1111-111111111111"}]},
                {"type": "socks", "tag": "socks-in", "listen_port": 1080}
            ],
            "endpoints": [
                {
                    "type": "wireguard",
                    "tag": "wg-out",
                    "address": ["10.0.0.2/32"],
                    "private_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                    "peers": [{
                        "address": "198.51.100.1",
                        "port": 51820,
                        "public_key": "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB="
                    }]
                }
            ],
            "outbounds": [
                {"type": "hysteria2", "tag": "hy2-out", "server": "198.51.100.2", "server_port": 8443, "password": "pw", "tls": {"enabled": true}},
                {"type": "direct", "tag": "direct"}
            ],
            "route": {
                "final": "direct"
            }
        }"#;
        let res = json_to_toml(json).unwrap();
        assert!(res.errors.is_empty(), "errors: {:?}", res.errors);
        assert!(
            !res.warnings
                .iter()
                .any(|w| w.contains("is not implemented")),
            "unexpected not-implemented warning: {:?}",
            res.warnings
        );
        let cfg = crate::Config::parse_str(&res.toml).expect("converted TOML must validate");
        assert!(cfg.dns.servers.iter().any(|s| s.tag == "fakeip"));
        assert!(cfg.outbounds.iter().any(|o| o.tag == "wg-out"));
        assert_eq!(cfg.inbounds.len(), 2);
    }
}
