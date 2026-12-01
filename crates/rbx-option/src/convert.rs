//! Conversion from the reference project's JSON configuration to TOML.
//!
//! Conversion is explicit about anything it cannot carry over: unknown protocol types,
//! removed features and deprecated fields are reported as warnings/errors instead of
//! being silently dropped.

use serde_json::Value as Json;
use toml::Value as Toml;

#[derive(Debug, Clone, Default)]
pub struct ConversionResult {
    pub toml: String,
    pub warnings: Vec<String>,
    pub errors: Vec<String>,
}

const REMOVED_INBOUNDS: &[&str] = &["shadowsocksr"];
const REMOVED_OUTBOUNDS: &[&str] = &["shadowsocksr", "wireguard", "dns"];

pub fn json_to_toml(json_text: &str) -> Result<ConversionResult, String> {
    let json: Json = serde_json::from_str(json_text).map_err(|e| format!("invalid JSON: {e}"))?;
    let Json::Object(root) = json else {
        return Err("top-level JSON value must be an object".to_string());
    };

    let mut result = ConversionResult::default();
    let mut out = toml::Table::new();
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
            "dns" => {
                if let Json::Object(dns) = &value {
                    if dns.contains_key("strategy") {
                        result.warnings.push(
                            "dns.strategy is deprecated in the reference project; rustbox keeps it as a global preference".into(),
                        );
                    }
                    if dns.contains_key("fakeip") {
                        result.warnings.push(
                            "dns.fakeip: rustbox uses a dedicated `type = \"fakeip\"` server instead of the global fakeip block".into(),
                        );
                    }
                }
                let converted = convert_value(&value, &key, &mut result)?;
                out.insert(key, converted);
            }
            "route" => {
                if let Json::Object(route) = &value {
                    for legacy in ["geoip", "geosite"] {
                        if route.contains_key(legacy) {
                            result.warnings.push(format!(
                                "route.{legacy} database is not supported; convert it to a `rule_set` entry"
                            ));
                        }
                    }
                    if route.contains_key("rule_set_ipcidr_match_source") {
                        result.warnings.push(
                            "route.rule_set_ipcidr_match_source was renamed to rule_set_ip_cidr_match_source".into(),
                        );
                    }
                }
                let converted = convert_value(&value, &key, &mut result)?;
                out.insert(key, converted);
            }
            _ => {
                let converted = convert_value(&value, &key, &mut result)?;
                out.insert(key, converted);
            }
        }
    }

    let toml = toml::to_string_pretty(&out).map_err(|e| format!("failed to encode TOML: {e}"))?;
    result.toml = toml;
    Ok(result)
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
        let Json::Object(map) = item else {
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
                "{key}[{idx}] (`{ty}`) is emitted as-is but is not implemented by this rustbox build"
            ));
        }
        converted.push(convert_value(
            &Json::Object(map),
            &format!("{key}[{idx}]"),
            result,
        )?);
    }
    Ok(Toml::Array(converted))
}

fn is_supported_type(ty: &str, section: &str) -> bool {
    let inbounds = ["socks", "http", "mixed", "direct", "tun"];
    let outbounds = [
        "direct",
        "block",
        "socks",
        "http",
        "shadowsocks",
        "vmess",
        "vless",
        "trojan",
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
        assert_eq!(cfg.dns.servers.len(), 1);
    }

    #[test]
    fn reports_removed_protocol() {
        let json = r#"{"outbounds":[{"type":"shadowsocksr","tag":"ssr"}]}"#;
        let res = json_to_toml(json).unwrap();
        assert_eq!(res.errors.len(), 1);
    }
}
