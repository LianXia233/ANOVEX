//! Conversion from MetaCubeX/mihomo (Clash.Meta) YAML to anovex TOML.
//!
//! The converter is deliberately explicit about everything it cannot carry over: unsupported
//! proxy types, Clash-only features (proxy-providers, fallback-filter, sniffing, fake-ip
//! DNS hijacking semantics, .mrs binary providers, ...) and lossy mappings are reported as
//! warnings; structurally invalid input is reported as an error. Nothing is dropped silently.
//!
//! Supported surface:
//! * listeners: `mixed-port`, `port`, `socks-port`, `allow-lan`/`bind-address`, `tun`
//! * proxies: ss, vmess, vless, trojan, hysteria2, tuic, socks5, http, wireguard, ssh
//!   (ssr / snell / hysteria v1 / mieru are reported and skipped)
//! * transports: ws, grpc, h2, http (on vmess/vless/trojan)
//! * proxy-groups: select, url-test, fallback, load-balance
//! * rule-providers: http (`remote`), file (`local`), inline (`inline`) with `yaml`/`text`/`srs`
//! * rules: DOMAIN, DOMAIN-SUFFIX, DOMAIN-KEYWORD, DOMAIN-REGEX, IP-CIDR(6), GEOIP, GEOSITE,
//!   SRC-IP-CIDR, DST-PORT, SRC-PORT, NETWORK, PROCESS-NAME, PROCESS-PATH, RULE-SET,
//!   AND, OR, NOT (including nested logical rules), MATCH. Subscription GEOIP/GEOSITE split rules are
//!   reported and ignored by default; anovex injects its own local GeoIP.dat/GeoSite.dat split rules.
//! * dns: nameserver, proxy-server-nameserver, fallback, nameserver-policy, fake-ip,
//!   default-nameserver (bootstrap is unnecessary because our upstreams are URL/IP based)
//! * log-level, mode, external-controller, secret, find-process-mode

use std::collections::{BTreeMap, HashMap, HashSet};

use serde_yaml::{Mapping, Value as Yaml};
use toml::{Table, Value as Toml};

use crate::convert::ConversionResult;

/// WebUI / Clash API default listener used when a converted config does not specify one.
pub use crate::config::DEFAULT_WEBUI_CONTROLLER;

/// Parses a mihomo/Clash YAML document and renders an anovex TOML configuration.
pub fn mihomo_to_toml(text: &str) -> Result<ConversionResult, String> {
    let root: Yaml = serde_yaml::from_str(text).map_err(|e| format!("invalid YAML: {e}"))?;
    let Yaml::Mapping(root) = root else {
        return Err("top-level YAML value must be a mapping".to_string());
    };
    let root = resolve_merge(&root);

    let mut result = ConversionResult::default();
    let mut out = Table::new();
    let mut used_tags: HashSet<String> = HashSet::new();
    used_tags.insert("direct".into());
    used_tags.insert("block".into());

    // ---- inbounds -------------------------------------------------------
    let allow_lan = map_bool(&root, "allow-lan").unwrap_or(false);
    let listen = match map_str(&root, "bind-address") {
        Some("*") => "0.0.0.0".to_string(),
        Some(ip) => ip.to_string(),
        None => {
            if allow_lan {
                "0.0.0.0".to_string()
            } else {
                "127.0.0.1".to_string()
            }
        }
    };
    let mut inbounds: Vec<Toml> = Vec::new();
    if let Some(port) = map_u16(&root, "mixed-port") {
        inbounds.push(inbound_table("mixed-in", "mixed", &listen, port));
    }
    if let Some(port) = map_u16(&root, "port") {
        inbounds.push(inbound_table("http-in", "http", &listen, port));
    }
    if let Some(port) = map_u16(&root, "socks-port") {
        inbounds.push(inbound_table("socks-in", "socks", &listen, port));
    }
    for legacy in ["redir-port", "tproxy-port"] {
        if map_u16(&root, legacy).is_some() {
            result.warnings.push(format!(
                "`{legacy}` (transparent proxy) is not converted; use the TUN inbound or Linux redirect rules"
            ));
        }
    }
    if let Some(Yaml::Mapping(tun)) = map_get(&root, "tun") {
        let tun = resolve_merge(tun);
        if map_bool(&tun, "enable").unwrap_or(false) {
            let mut table = Table::new();
            table.insert("tag".into(), tstr("tun-in"));
            table.insert("type".into(), tstr("tun"));
            let device = map_str(&tun, "device")
                .or_else(|| map_str(&tun, "interface-name"))
                .unwrap_or("anovex0");
            table.insert("interface_name".into(), tstr(device));
            if let Some(mtu) = map_u16(&tun, "mtu") {
                table.insert("mtu".into(), Toml::Integer(i64::from(mtu)));
            }
            if let Some(v) = map_str(&tun, "inet4-address") {
                table.insert("inet4_address".into(), tstr(first_csv(v)));
            }
            if let Some(v) = map_str(&tun, "inet6-address") {
                table.insert("inet6_address".into(), tstr(first_csv(v)));
            }
            for unsupported in [
                "auto-route",
                "strict-route",
                "auto-redirect",
                "dns-hijack",
                "sniff",
                "stack",
            ] {
                if map_get(&tun, unsupported).is_some() {
                    result.warnings.push(format!(
                        "tun.{unsupported} is not converted (userspace TUN needs manually configured routes/stack); \
                         configure it outside anovex if required"
                    ));
                }
            }
            result.warnings.push(
                "tun inbound is only available on Linux; keep it disabled on Windows/Android"
                    .into(),
            );
            inbounds.push(Toml::Table(table));
        }
    }
    if inbounds.is_empty() {
        result.warnings.push(
            "no listener found (mixed-port / port / socks-port / tun); the kernel would start without an inbound"
                .into(),
        );
    }
    if !inbounds.is_empty() {
        out.insert("inbounds".into(), Toml::Array(inbounds));
    }

    // ---- outbounds: proxies --------------------------------------------
    let mut outbounds: Vec<Toml> = Vec::new();
    let mut tag_by_name: HashMap<String, String> = HashMap::new();
    if let Some(proxies) = map_get(&root, "proxies") {
        for (idx, proxy) in seq(proxies).iter().enumerate() {
            let Yaml::Mapping(proxy) = proxy else {
                result
                    .warnings
                    .push(format!("proxies[{idx}] is not a mapping; skipped"));
                continue;
            };
            let proxy = resolve_merge(proxy);
            let Some(name) = map_str(&proxy, "name") else {
                result
                    .warnings
                    .push(format!("proxies[{idx}] has no `name`; skipped"));
                continue;
            };
            let mut tag = sanitize_tag(name);
            if matches!(tag.as_str(), "direct" | "block") {
                tag = format!("{tag}-node");
            }
            if !used_tags.insert(tag.clone()) {
                result.warnings.push(format!(
                    "proxy `{name}`: tag `{tag}` already exists; skipped"
                ));
                continue;
            }
            match proxy_table(&tag, &proxy, &mut result.warnings) {
                Some(table) => {
                    tag_by_name.insert(name.to_string(), tag.clone());
                    outbounds.push(Toml::Table(table));
                }
                None => {
                    used_tags.remove(&tag);
                }
            }
        }
    }

    // ---- outbounds: proxy groups ---------------------------------------
    // Pre-scan group names so members can reference groups declared later, and so rules can
    // target a group by its Clash name.
    let mut group_by_name: HashMap<String, String> = HashMap::new();
    if let Some(list) = map_get(&root, "proxy-groups") {
        for (idx, group) in seq(list).iter().enumerate() {
            let Yaml::Mapping(group) = group else {
                continue;
            };
            let group = resolve_merge(group);
            let Some(name) = map_str(&group, "name") else {
                continue;
            };
            let mut tag = sanitize_tag(name);
            if matches!(tag.as_str(), "direct" | "block") {
                tag = format!("{tag}-group");
            }
            if used_tags.contains(&tag) {
                tag = format!("{tag}-g{idx}");
            }
            if used_tags.insert(tag.clone()) {
                group_by_name.insert(name.to_string(), tag);
            } else {
                result.warnings.push(format!(
                    "proxy-group `{name}`: duplicate tag `{tag}`; skipped"
                ));
            }
        }
    }
    if let Some(groups) = map_get(&root, "proxy-groups") {
        for (idx, group) in seq(groups).iter().enumerate() {
            let Yaml::Mapping(group) = group else {
                result
                    .warnings
                    .push(format!("proxy-groups[{idx}] is not a mapping; skipped"));
                continue;
            };
            let group = resolve_merge(group);
            let Some(name) = map_str(&group, "name") else {
                result
                    .warnings
                    .push(format!("proxy-groups[{idx}] has no `name`; skipped"));
                continue;
            };
            let Some(tag) = group_by_name.get(name).cloned() else {
                continue;
            };
            if map_get(&group, "use").is_some() {
                result.warnings.push(format!(
                    "proxy-group `{name}`: `use` (proxy-providers) requires fetching the provider; \
                     import the provider subscription separately"
                ));
            }
            if map_get(&group, "include-all").is_some()
                || map_get(&group, "include-all-proxies").is_some()
            {
                result.warnings.push(format!(
                    "proxy-group `{name}`: include-all* is not converted; list members explicitly"
                ));
            }
            let mut members: Vec<String> = Vec::new();
            if let Some(list) = map_get(&group, "proxies") {
                for member in seq(list) {
                    let Some(raw) = member.as_str() else { continue };
                    if let Some(mapped) = map_target(raw, &tag_by_name, &group_by_name, &mut result)
                    {
                        if !members.contains(&mapped) {
                            members.push(mapped);
                        }
                    }
                }
            }
            if members.is_empty() {
                result.warnings.push(format!(
                    "proxy-group `{name}` has no usable members; skipped"
                ));
                continue;
            }
            let kind = map_str(&group, "type")
                .unwrap_or("select")
                .to_ascii_lowercase();
            let mut table = Table::new();
            table.insert("tag".into(), tstr(&tag));
            match kind.as_str() {
                "select" => {
                    table.insert("type".into(), tstr("selector"));
                    table.insert("outbounds".into(), str_array(&members));
                    table.insert("default".into(), tstr(&members[0]));
                }
                "url-test" | "urltest" => {
                    table.insert("type".into(), tstr("urltest"));
                    table.insert("outbounds".into(), str_array(&members));
                    let url =
                        map_str(&group, "url").unwrap_or("https://www.gstatic.com/generate_204");
                    table.insert("url".into(), tstr(url));
                    if let Some(interval) = map_u64(&group, "interval") {
                        table.insert("interval".into(), tstr(format!("{interval}s")));
                    }
                    if let Some(tolerance) = map_u16(&group, "tolerance") {
                        table.insert("tolerance".into(), Toml::Integer(i64::from(tolerance)));
                    }
                }
                "fallback" => {
                    table.insert("type".into(), tstr("fallback"));
                    table.insert("outbounds".into(), str_array(&members));
                }
                "load-balance" => {
                    table.insert("type".into(), tstr("loadbalance"));
                    table.insert("outbounds".into(), str_array(&members));
                    if let Some(strategy) = map_str(&group, "strategy") {
                        if strategy != "round-robin" {
                            result.warnings.push(format!(
                                "proxy-group `{name}`: load-balance strategy `{strategy}` is not supported; \
                                 anovex always round-robins"
                            ));
                        }
                    }
                }
                other => {
                    result.warnings.push(format!(
                        "proxy-group `{name}`: group type `{other}` is not implemented; skipped"
                    ));
                    continue;
                }
            }
            outbounds.push(Toml::Table(table));
        }
    }

    // direct/block are always present so converted rules can reference them.
    outbounds.push(simple_outbound("direct", "direct"));
    outbounds.push(simple_outbound("block", "block"));
    if !outbounds.is_empty() {
        out.insert("outbounds".into(), Toml::Array(outbounds));
    }

    // ---- dns ------------------------------------------------------------
    if let Some(Yaml::Mapping(dns)) = map_get(&root, "dns") {
        let dns = resolve_merge(dns);
        let enabled = map_bool(&dns, "enable").unwrap_or(true);
        if enabled {
            if let Some(table) = dns_table(&dns, &mut result.warnings) {
                out.insert("dns".into(), Toml::Table(table));
            }
        }
    }

    // ---- route / rule-providers & rules ---------------------------------
    let mut route = Table::new();
    let (rule_sets, provider_tags) = build_rule_sets(&root, &mut result.warnings);
    if !rule_sets.is_empty() {
        route.insert("rule_set".into(), Toml::Array(rule_sets));
    }
    let mut rules: Vec<Toml> = Vec::new();
    let mut final_target: Option<String> = None;
    if let Some(list) = map_get(&root, "rules") {
        for (idx, rule) in seq(list).iter().enumerate() {
            let Some(raw) = rule.as_str() else {
                result
                    .warnings
                    .push(format!("rules[{idx}] is not a string; skipped"));
                continue;
            };
            match convert_rule(
                raw,
                &tag_by_name,
                &group_by_name,
                &provider_tags,
                &mut result,
            ) {
                RuleOutcome::Rule(table) => {
                    if table_has_geo_matcher(&table) {
                        result.warnings.push(format!(
                            "rules[{idx}] `{raw}`: subscription geo split ignored; \
                             anovex always uses its own GeoIP.dat/GeoSite.dat split rules"
                        ));
                    } else {
                        rules.push(Toml::Table(table));
                    }
                }
                RuleOutcome::Final(target) => final_target = Some(target),
                RuleOutcome::Skip => {}
            }
        }
    }
    let core_rules = core_domestic_split_rules();
    rules.splice(0..0, core_rules);
    result.warnings.push(
        "domestic/foreign split uses anovex built-in GeoIP.dat/GeoSite.dat rules; \
         subscription GEOIP/GEOSITE rules are ignored"
            .into(),
    );
    if let Some(mode) = map_str(&root, "mode") {
        match mode.to_ascii_lowercase().as_str() {
            "direct" => final_target = Some("direct".into()),
            "global" => {
                if let Some(first) = tag_by_name
                    .values()
                    .next()
                    .or_else(|| group_by_name.values().next())
                {
                    final_target = Some(first.clone());
                }
            }
            "rule" => {}
            other => result
                .warnings
                .push(format!("unknown mode `{other}`; keeping rule mode")),
        }
    }
    let final_tag = final_target.unwrap_or_else(|| {
        result.warnings.push(
            "no MATCH rule: `route.final` defaults to `direct`; adjust it to your proxy group"
                .into(),
        );
        "direct".into()
    });
    route.insert("final".into(), tstr(&final_tag));
    route.insert("geoip".into(), geo_db_table(CORE_GEOIP_PATH));
    route.insert("geosite".into(), geo_db_table(CORE_GEOSITE_PATH));
    if !rules.is_empty() {
        route.insert("rules".into(), Toml::Array(rules));
    }
    if let Some(mode) = map_str(&root, "find-process-mode") {
        if mode != "off" {
            route.insert("find_process".into(), Toml::Boolean(true));
            result.warnings.push(
                "find-process-mode enables process matching (Linux /proc only; unsupported on Windows/Android)"
                    .into(),
            );
        }
    }
    out.insert("route".into(), Toml::Table(route));

    // ---- experimental: built-in WebUI / Clash API ----------------------
    let mut experimental = Table::new();
    let mut clash = Table::new();
    let controller = map_str(&root, "external-controller")
        .filter(|s| !s.is_empty())
        .unwrap_or(DEFAULT_WEBUI_CONTROLLER);
    clash.insert("external_controller".into(), tstr(controller));
    if let Some(secret) = map_str(&root, "secret") {
        clash.insert("secret".into(), tstr(secret));
    }
    if map_get(&root, "external-ui").is_some() {
        result
            .warnings
            .push("external-ui is ignored: anovex ships its own built-in WebUI at /anovex/".into());
    }
    experimental.insert("clash_api".into(), Toml::Table(clash));
    out.insert("experimental".into(), Toml::Table(experimental));

    // ---- log ------------------------------------------------------------
    if let Some(level) = map_str(&root, "log-level") {
        let mapped = match level.to_ascii_lowercase().as_str() {
            "silent" => "error".to_string(),
            "warning" => "warn".to_string(),
            other => other.to_string(),
        };
        let mut log = Table::new();
        log.insert("level".into(), tstr(mapped));
        out.insert("log".into(), Toml::Table(log));
    }

    for feature in [
        "proxy-providers",
        "sniffer",
        "tcp-concurrent",
        "unified-delay",
        "global-client-fingerprint",
        "geodata-mode",
        "geox-url",
        "keep-alive-interval",
    ] {
        if map_get(&root, feature).is_some() {
            result.warnings.push(format!(
                "`{feature}` is not converted (no anovex equivalent)"
            ));
        }
    }

    let toml = toml::to_string_pretty(&out).map_err(|e| format!("failed to encode TOML: {e}"))?;
    result.toml = toml;
    Ok(result)
}

// ---------------------------------------------------------------------------
// outbound builders
// ---------------------------------------------------------------------------

fn proxy_table(tag: &str, proxy: &Mapping, warnings: &mut Vec<String>) -> Option<Table> {
    let kind = map_str(proxy, "type")?.to_ascii_lowercase();
    let name = map_str(proxy, "name").unwrap_or(tag);
    let mut table = Table::new();
    table.insert("tag".into(), tstr(tag));
    let server = map_str(proxy, "server").unwrap_or("");
    let port = map_u16(proxy, "port");

    match kind.as_str() {
        "ss" => {
            if map_get(proxy, "plugin").is_some() {
                warnings.push(format!(
                    "proxy `{name}`: shadowsocks SIP003 plugin is not implemented; skipped"
                ));
                return None;
            }
            let method = map_str(proxy, "cipher")?;
            table.insert("type".into(), tstr("shadowsocks"));
            table.insert("server".into(), tstr(server));
            table.insert("server_port".into(), tport(port, 8388));
            table.insert("method".into(), tstr(method));
            table.insert(
                "password".into(),
                tstr(map_str(proxy, "password").unwrap_or("")),
            );
        }
        "vmess" => {
            let alter_id = map_u64(proxy, "alterId").unwrap_or(0);
            if alter_id != 0 {
                warnings.push(format!(
                    "proxy `{name}`: vmess alterId={alter_id} (legacy MD5 auth) is not implemented; converted with alter_id=0"
                ));
            }
            table.insert("type".into(), tstr("vmess"));
            table.insert("server".into(), tstr(server));
            table.insert("server_port".into(), tport(port, 443));
            table.insert("uuid".into(), tstr(map_str(proxy, "uuid").unwrap_or("")));
            if let Some(cipher) = map_str(proxy, "cipher") {
                if matches!(cipher, "aes-128-gcm" | "auto" | "none") {
                    table.insert("security".into(), tstr("aes-128-gcm"));
                } else {
                    warnings.push(format!(
                        "proxy `{name}`: vmess cipher `{cipher}` is not implemented (aes-128-gcm only); converted as aes-128-gcm"
                    ));
                    table.insert("security".into(), tstr("aes-128-gcm"));
                }
            }
            apply_tls(&mut table, proxy, false, Some(server), warnings, name);
            if map_str(proxy, "network").is_some_and(|n| !n.eq_ignore_ascii_case("tcp")) {
                warnings.push(format!(
                    "proxy `{name}`: VMess only supports plain TLS in anovex; transport dropped"
                ));
            }
        }
        "vless" => {
            table.insert("type".into(), tstr("vless"));
            table.insert("server".into(), tstr(server));
            table.insert("server_port".into(), tport(port, 443));
            table.insert("uuid".into(), tstr(map_str(proxy, "uuid").unwrap_or("")));
            if let Some(flow) = map_str(proxy, "flow") {
                if flow.is_empty() || flow == "xtls-rprx-vision" {
                    if flow == "xtls-rprx-vision" {
                        table.insert("flow".into(), tstr(flow));
                    }
                } else {
                    warnings.push(format!(
                        "proxy `{name}`: unknown vless flow `{flow}`; dropped"
                    ));
                }
            }
            let has_reality = map_get(proxy, "reality-opts").is_some();
            apply_tls(
                &mut table,
                proxy,
                map_bool(proxy, "tls").unwrap_or(false) || has_reality,
                Some(server),
                warnings,
                name,
            );
            if has_reality {
                // Map mihomo's `reality-opts` onto anovex's `tls.reality` + `tls.utls`.
                // REALITY requires uTLS ClientHello mimicry, so default to chrome when the
                // proxy did not specify a fingerprint.
                let tls = table
                    .entry("tls".to_string())
                    .or_insert_with(|| Toml::Table(Table::new()));
                if let Toml::Table(tls) = tls {
                    let mut reality = Table::new();
                    reality.insert("enabled".into(), Toml::Boolean(true));
                    if let Some(Yaml::Mapping(opts)) = map_get(proxy, "reality-opts") {
                        let opts = resolve_merge(opts);
                        if let Some(pk) = map_str(&opts, "public-key").filter(|s| !s.is_empty()) {
                            reality.insert("public_key".into(), tstr(pk));
                        }
                        if let Some(sid) = map_str(&opts, "short-id") {
                            reality.insert("short_id".into(), tstr(sid));
                        }
                    }
                    tls.insert("reality".into(), Toml::Table(reality));
                    if !tls.contains_key("server_name") {
                        if let Some(sni) =
                            map_str(proxy, "servername").or_else(|| map_str(proxy, "sni"))
                        {
                            tls.insert("server_name".into(), tstr(sni));
                        }
                    }
                    let fingerprint = map_str(proxy, "client-fingerprint")
                        .filter(|s| !s.is_empty())
                        .unwrap_or("chrome");
                    let mut utls = Table::new();
                    utls.insert("enabled".into(), Toml::Boolean(true));
                    utls.insert("fingerprint".into(), tstr(fingerprint));
                    tls.insert("utls".into(), Toml::Table(utls));
                }
            }
            apply_transport(&mut table, proxy, warnings, name);
        }
        "anytls" => {
            // AnyTls is fully implemented in the core (option → protocol → runtime); the
            // mihomo converter simply lacked this arm. Map the standard fields like trojan.
            if map_str(proxy, "client-fingerprint").is_some() {
                warnings.push(format!(
                    "proxy `{name}`: client-fingerprint (uTLS) is not exposed per outbound; ignored"
                ));
            }
            table.insert("type".into(), tstr("anytls"));
            table.insert("server".into(), tstr(server));
            table.insert("server_port".into(), tport(port, 443));
            table.insert(
                "password".into(),
                tstr(map_str(proxy, "password").unwrap_or("")),
            );
            apply_tls(&mut table, proxy, true, Some(server), warnings, name);
        }
        "trojan" => {
            table.insert("type".into(), tstr("trojan"));
            table.insert("server".into(), tstr(server));
            table.insert("server_port".into(), tport(port, 443));
            table.insert(
                "password".into(),
                tstr(map_str(proxy, "password").unwrap_or("")),
            );
            apply_tls(&mut table, proxy, true, Some(server), warnings, name);
            apply_transport(&mut table, proxy, warnings, name);
        }
        "hysteria2" => {
            if map_get(proxy, "obfs").is_some() || map_get(proxy, "obfs-password").is_some() {
                warnings.push(format!(
                    "proxy `{name}`: hysteria2 obfs (salamander) is not implemented; obfuscation dropped"
                ));
            }
            table.insert("type".into(), tstr("hysteria2"));
            table.insert("server".into(), tstr(server));
            table.insert("server_port".into(), tport(port, 443));
            table.insert(
                "password".into(),
                tstr(map_str(proxy, "password").unwrap_or("")),
            );
            // anovex parses hysteria2 up/down rates only to reject them (congestion control is
            // not implemented), so emitting them would produce a config that fails validation.
            // Report the drop explicitly instead.
            for key in ["up", "down"] {
                if let Some(val) = proxy.get(key) {
                    warnings.push(format!(
                        "proxy `{name}`: hysteria2 {key} = `{val:?}` is not supported (bandwidth limits are not implemented); dropped"
                    ));
                }
            }
            apply_tls(&mut table, proxy, true, Some(server), warnings, name);
        }
        "tuic" => {
            table.insert("type".into(), tstr("tuic"));
            table.insert("server".into(), tstr(server));
            table.insert("server_port".into(), tport(port, 443));
            table.insert("uuid".into(), tstr(map_str(proxy, "uuid").unwrap_or("")));
            table.insert(
                "password".into(),
                tstr(map_str(proxy, "password").unwrap_or("")),
            );
            if let Some(cc) = map_str(proxy, "congestion-controller") {
                table.insert("congestion_control".into(), tstr(cc));
            }
            if let Some(mode) = map_str(proxy, "udp-relay-mode") {
                table.insert("udp_relay_mode".into(), tstr(mode));
            }
            if let Some(hb) = map_u64(proxy, "heartbeat-interval") {
                table.insert("heartbeat".into(), tstr(format!("{hb}s")));
            }
            if map_bool(proxy, "reduce-rtt").unwrap_or(false) {
                warnings.push(format!(
                    "proxy `{name}`: tuic reduce-rtt (0-RTT) is not implemented; ignored"
                ));
            }
            apply_tls(&mut table, proxy, true, Some(server), warnings, name);
        }
        "socks5" | "socks" => {
            table.insert("type".into(), tstr("socks"));
            table.insert("server".into(), tstr(server));
            table.insert("server_port".into(), tport(port, 1080));
            if let Some(user) = map_str(proxy, "username") {
                table.insert("username".into(), tstr(user));
            }
            if let Some(password) = map_str(proxy, "password") {
                table.insert("password".into(), tstr(password));
            }
        }
        "http" => {
            table.insert("type".into(), tstr("http"));
            table.insert("server".into(), tstr(server));
            table.insert("server_port".into(), tport(port, 8080));
            if let Some(user) = map_str(proxy, "username") {
                table.insert("username".into(), tstr(user));
            }
            if let Some(password) = map_str(proxy, "password") {
                table.insert("password".into(), tstr(password));
            }
            if map_bool(proxy, "tls").unwrap_or(false) {
                apply_tls(&mut table, proxy, true, Some(server), warnings, name);
            }
        }
        "wireguard" => {
            table.insert("type".into(), tstr("wireguard"));
            table.insert(
                "private_key".into(),
                tstr(map_str(proxy, "private-key").unwrap_or("")),
            );
            table.insert(
                "peer_public_key".into(),
                tstr(map_str(proxy, "public-key").unwrap_or("")),
            );
            table.insert(
                "peer_endpoint".into(),
                tstr(format!("{server}:{}", port.unwrap_or(51820))),
            );
            if let Some(psk) = map_str(proxy, "preshared-key") {
                table.insert("peer_preshared_key".into(), tstr(psk));
            }
            let ips: Vec<String> = match map_get(proxy, "ip") {
                Some(Yaml::Sequence(items)) => items
                    .iter()
                    .filter_map(|v| v.as_str().map(ToString::to_string))
                    .collect(),
                Some(other) => other
                    .as_str()
                    .map(|s| s.split(',').map(|v| v.trim().to_string()).collect())
                    .unwrap_or_default(),
                None => Vec::new(),
            };
            if !ips.is_empty() {
                table.insert("local_address".into(), str_array(&ips));
            }
            if let Some(mtu) = map_u64(proxy, "mtu") {
                table.insert("mtu".into(), Toml::Integer(mtu as i64));
            }
        }
        "ssh" => {
            table.insert("type".into(), tstr("ssh"));
            table.insert("server".into(), tstr(server));
            table.insert("server_port".into(), tport(port, 22));
            if let Some(user) = map_str(proxy, "username") {
                table.insert("user".into(), tstr(user));
            }
            if let Some(password) = map_str(proxy, "password") {
                table.insert("password".into(), tstr(password));
            }
            if let Some(path) = map_str(proxy, "private-key") {
                table.insert("private_key_path".into(), tstr(path));
            }
            if let Some(passphrase) = map_str(proxy, "private-key-passphrase") {
                table.insert("private_key_passphrase".into(), tstr(passphrase));
            }
        }
        other => {
            warnings.push(format!(
                "proxy `{name}`: type `{other}` is not implemented in anovex; skipped"
            ));
            return None;
        }
    }
    Some(table)
}

fn apply_tls(
    table: &mut Table,
    proxy: &Mapping,
    default_enabled: bool,
    default_sni: Option<&str>,
    warnings: &mut Vec<String>,
    name: &str,
) {
    let enabled = map_bool(proxy, "tls").unwrap_or(default_enabled);
    let sni = map_str(proxy, "servername").or_else(|| map_str(proxy, "sni"));
    let insecure = map_bool(proxy, "skip-cert-verify").unwrap_or(false);
    let alpn: Vec<String> = map_get(proxy, "alpn")
        .map(|v| {
            seq(v)
                .iter()
                .filter_map(|s| s.as_str().map(ToString::to_string))
                .collect()
        })
        .unwrap_or_default();
    if !enabled && sni.is_none() && alpn.is_empty() {
        return;
    }
    let mut tls = Table::new();
    tls.insert(
        "enabled".into(),
        Toml::Boolean(enabled || sni.is_some() || !alpn.is_empty()),
    );
    if let Some(sni) = sni.or(default_sni).filter(|s| !s.is_empty()) {
        tls.insert("server_name".into(), tstr(sni));
    }
    if insecure {
        tls.insert("insecure".into(), Toml::Boolean(true));
    }
    if !alpn.is_empty() {
        tls.insert("alpn".into(), str_array(&alpn));
    }
    if map_get(proxy, "client-fingerprint").is_some() && map_get(proxy, "reality-opts").is_none() {
        warnings.push(format!(
            "proxy `{name}`: client-fingerprint (uTLS) is not exposed per outbound; ignored"
        ));
    }
    table.insert("tls".into(), Toml::Table(tls));
}

fn apply_transport(table: &mut Table, proxy: &Mapping, warnings: &mut Vec<String>, name: &str) {
    let network = map_str(proxy, "network")
        .unwrap_or("tcp")
        .to_ascii_lowercase();
    let mut transport = Table::new();
    match network.as_str() {
        "tcp" | "" => return,
        "ws" => {
            transport.insert("type".into(), tstr("ws"));
            if let Some(Yaml::Mapping(opts)) = map_get(proxy, "ws-opts") {
                let opts = resolve_merge(opts);
                if let Some(path) = map_str(&opts, "path") {
                    transport.insert("path".into(), tstr(path));
                }
                if let Some(Yaml::Mapping(headers)) = map_get(&opts, "headers") {
                    let mut map = BTreeMap::new();
                    for (k, v) in headers {
                        if let (Some(key), Some(value)) = (k.as_str(), v.as_str()) {
                            if key.eq_ignore_ascii_case("host") {
                                transport.insert("host".into(), tstr(value));
                            }
                            map.insert(key.to_string(), value.to_string());
                        }
                    }
                    if !map.is_empty() {
                        transport.insert(
                            "headers".into(),
                            Toml::Table(
                                map.into_iter().map(|(k, v)| (k, Toml::String(v))).collect(),
                            ),
                        );
                    }
                }
                if map_u64(&opts, "max-early-data").is_some() {
                    warnings.push(format!(
                        "proxy `{name}`: ws max-early-data is not implemented; ignored"
                    ));
                }
            }
        }
        "grpc" => {
            transport.insert("type".into(), tstr("grpc"));
            if let Some(Yaml::Mapping(opts)) = map_get(proxy, "grpc-opts") {
                if let Some(service) = map_str(opts, "grpc-service-name") {
                    transport.insert("service_name".into(), tstr(service));
                }
            }
        }
        "h2" => {
            transport.insert("type".into(), tstr("http2"));
            if let Some(Yaml::Mapping(opts)) = map_get(proxy, "h2-opts") {
                if let Some(Yaml::Sequence(hosts)) = map_get(opts, "host") {
                    if let Some(host) = hosts.first().and_then(|v| v.as_str()) {
                        transport.insert("host".into(), tstr(host));
                    }
                }
                if let Some(path) = map_str(opts, "path") {
                    transport.insert("path".into(), tstr(path));
                }
            }
        }
        "http" => {
            transport.insert("type".into(), tstr("http"));
            if let Some(Yaml::Mapping(opts)) = map_get(proxy, "http-opts") {
                if let Some(path) = map_get(opts, "path") {
                    if let Some(path) = seq(path).first().and_then(|v| v.as_str()) {
                        transport.insert("path".into(), tstr(path));
                    }
                }
                if let Some(Yaml::Mapping(headers)) = map_get(opts, "headers") {
                    for (k, v) in headers {
                        if k.as_str().is_some_and(|k| k.eq_ignore_ascii_case("host")) {
                            if let Some(host) = v.as_str().map(ToString::to_string).or_else(|| {
                                seq(v)
                                    .first()
                                    .and_then(|x| x.as_str())
                                    .map(ToString::to_string)
                            }) {
                                transport.insert("host".into(), tstr(&host));
                            }
                        }
                    }
                }
                if let Some(method) = map_str(opts, "method") {
                    transport.insert("method".into(), tstr(method));
                }
            }
        }
        other => {
            warnings.push(format!(
                "proxy `{name}`: transport `{other}` is not implemented; falling back to plain TCP"
            ));
            return;
        }
    }
    table.insert("transport".into(), Toml::Table(transport));
}

fn simple_outbound(tag: &str, kind: &str) -> Toml {
    let mut table = Table::new();
    table.insert("tag".into(), tstr(tag));
    table.insert("type".into(), tstr(kind));
    Toml::Table(table)
}

fn inbound_table(tag: &str, kind: &str, listen: &str, port: u16) -> Toml {
    let mut table = Table::new();
    table.insert("tag".into(), tstr(tag));
    table.insert("type".into(), tstr(kind));
    table.insert("listen".into(), tstr(listen));
    table.insert("listen_port".into(), Toml::Integer(i64::from(port)));
    Toml::Table(table)
}

// ---------------------------------------------------------------------------
// DNS
// ---------------------------------------------------------------------------

fn dns_table(dns: &Mapping, warnings: &mut Vec<String>) -> Option<Table> {
    let mut table = Table::new();
    let mut servers: Vec<Toml> = Vec::new();
    let mut groups: Vec<Toml> = Vec::new();
    let mut rules: Vec<Toml> = Vec::new();
    let mut tag_by_url: HashMap<String, String> = HashMap::new();

    let add_servers = |list: Option<&Yaml>,
                       prefix: &str,
                       servers: &mut Vec<Toml>,
                       tag_by_url: &mut HashMap<String, String>,
                       warnings: &mut Vec<String>| {
        let Some(list) = list else { return };
        for (idx, item) in seq(list).iter().enumerate() {
            let Some(raw) = item.as_str() else { continue };
            let url = raw.split('#').next().unwrap_or(raw).trim();
            if url.is_empty() {
                continue;
            }
            if url.starts_with("dhcp://") || url == "system" || url == "local" {
                warnings.push(format!(
                    "dns nameserver `{raw}` needs a platform resolver and is not converted"
                ));
                continue;
            }
            let tag = format!("{prefix}-{idx}");
            let mut server = Table::new();
            server.insert("tag".into(), tstr(&tag));
            server.insert("address".into(), tstr(url));
            servers.push(Toml::Table(server));
            tag_by_url.insert(url.to_string(), tag);
        }
    };

    add_servers(
        map_get(dns, "nameserver"),
        "ns",
        &mut servers,
        &mut tag_by_url,
        warnings,
    );
    add_servers(
        map_get(dns, "direct-nameserver"),
        "direct",
        &mut servers,
        &mut tag_by_url,
        warnings,
    );
    add_servers(
        map_get(dns, "fallback"),
        "fb",
        &mut servers,
        &mut tag_by_url,
        warnings,
    );

    if let Some(list) = map_get(dns, "proxy-server-nameserver") {
        let urls: Vec<String> = seq(list)
            .iter()
            .filter_map(|v| {
                v.as_str()
                    .map(|s| s.split('#').next().unwrap_or(s).to_string())
            })
            .filter(|s| !s.is_empty())
            .collect();
        if !urls.is_empty() {
            table.insert("proxy_server_nameserver".into(), str_array(&urls));
        }
    }

    if map_get(dns, "fallback-filter").is_some() {
        warnings.push(
            "dns.fallback-filter (geoip/ipcidr pollution filtering) is not converted; use dns rules"
                .into(),
        );
    }
    if let Some(list) = map_get(dns, "default-nameserver") {
        if !seq(list).is_empty() {
            warnings.push(
                "dns.default-nameserver (bootstrap) is not needed: anovex upstreams use URL/IP forms"
                    .into(),
            );
        }
    }

    // Default to Real-IP DNS + inbound sniff (TLS SNI / HTTP Host); fake-ip is opt-in via WebUI.
    if map_str(dns, "enhanced-mode").is_some_and(|m| m.eq_ignore_ascii_case("fake-ip")) {
        warnings.push(
            "dns.enhanced-mode=fake-ip: 默认已切换为 Real-IP + 入站 Sniff 模式；如需 fake-ip 可在 WebUI 设置页手动开启"
                .into(),
        );
    }

    // nameserver-policy -> dns rules targeting an existing or synthesized upstream.
    let has_direct_0 = servers.iter().any(|s| {
        s.as_table()
            .and_then(|t| t.get("tag"))
            .and_then(|v| v.as_str())
            == Some("direct-0")
    });
    if has_direct_0
        && !rules.iter().any(|r| {
            r.as_table()
                .and_then(|t| t.get("geosite"))
                .and_then(|v| v.as_array())
                .is_some_and(|arr| arr.iter().any(|x| x.as_str() == Some("cn")))
        })
    {
        let mut cn_rule = Table::new();
        cn_rule.insert("geosite".into(), str_array(&["cn".into()]));
        cn_rule.insert("server".into(), tstr("direct-0"));
        rules.insert(0, Toml::Table(cn_rule));
    }

    if let Some(Yaml::Mapping(policy)) = map_get(dns, "nameserver-policy") {
        for (idx, (key, value)) in policy.iter().enumerate() {
            let Some(pattern) = key.as_str() else {
                continue;
            };
            let list: Vec<String> = match value {
                Yaml::String(s) => s.split(',').map(|v| v.trim().to_string()).collect(),
                Yaml::Sequence(items) => items
                    .iter()
                    .filter_map(|v| v.as_str())
                    .flat_map(|s| {
                        s.split(',')
                            .map(|x| x.trim().to_string())
                            .collect::<Vec<_>>()
                    })
                    .collect(),
                _ => continue,
            };
            let list: Vec<String> = list.into_iter().filter(|s| !s.is_empty()).collect();
            if list.is_empty() {
                continue;
            }
            let mut members: Vec<String> = Vec::new();
            for url in &list {
                if let Some(tag) = tag_by_url.get(url) {
                    members.push(tag.clone());
                } else {
                    let tag = format!("policy-srv-{idx}");
                    let mut server = Table::new();
                    server.insert("tag".into(), tstr(&tag));
                    server.insert("address".into(), tstr(url));
                    servers.push(Toml::Table(server));
                    tag_by_url.insert(url.clone(), tag.clone());
                    members.push(tag);
                }
            }
            let target = if members.len() == 1 {
                members[0].clone()
            } else {
                let tag = format!("policy-{idx}");
                let mut group = Table::new();
                group.insert("tag".into(), tstr(&tag));
                group.insert("servers".into(), str_array(&members));
                groups.push(Toml::Table(group));
                tag
            };
            let mut rule = Table::new();
            let (prefix, value) = pattern.split_once(':').unwrap_or(("", pattern));
            match prefix.to_ascii_lowercase().as_str() {
                "geosite" => {
                    rule.insert("geosite".into(), str_array(&[value.to_string()]));
                }
                "geosite-keyword" | "geosite-regex" => {
                    warnings.push(format!(
                        "dns nameserver-policy `{pattern}` is not convertible; skipped"
                    ));
                    continue;
                }
                _ => {
                    let domain = pattern.trim_start_matches("+.").trim_start_matches("*.");
                    if pattern.starts_with("+.") || pattern.starts_with("*.") {
                        rule.insert("domain_suffix".into(), str_array(&[domain.to_string()]));
                    } else {
                        rule.insert("domain".into(), str_array(&[domain.to_string()]));
                    }
                }
            }
            rule.insert("server".into(), tstr(&target));
            rules.push(Toml::Table(rule));
        }
        if !servers.is_empty() {
            table.insert("servers".into(), Toml::Array(servers));
        }
    } else if !servers.is_empty() {
        table.insert("servers".into(), Toml::Array(servers));
    }

    if !groups.is_empty() {
        table.insert("groups".into(), Toml::Array(groups));
    }
    if !rules.is_empty() {
        table.insert("rules".into(), Toml::Array(rules));
    }
    if map_bool(dns, "ipv6").unwrap_or(true) {
        if !table.contains_key("strategy") {
            table.insert("strategy".into(), tstr("prefer_ipv4"));
        }
    } else {
        table.insert("strategy".into(), tstr("ipv4_only"));
    }
    Some(table)
}

// ---------------------------------------------------------------------------
// rule-providers & rules
// ---------------------------------------------------------------------------

fn build_rule_sets(
    root: &Mapping,
    warnings: &mut Vec<String>,
) -> (Vec<Toml>, HashMap<String, String>) {
    let mut rule_sets = Vec::new();
    let mut tag_by_name = HashMap::new();
    let Some(Yaml::Mapping(providers)) = map_get(root, "rule-providers") else {
        return (rule_sets, tag_by_name);
    };
    let providers = resolve_merge(providers);
    let mut used_tags: HashSet<String> = HashSet::new();

    for (k, v) in &providers {
        let Some(name) = k.as_str() else {
            continue;
        };
        let Yaml::Mapping(cfg) = v else {
            warnings.push(format!("rule-provider `{name}` is not a mapping; skipped"));
            continue;
        };
        let cfg = resolve_merge(cfg);
        let ptype = map_str(&cfg, "type").unwrap_or("http").to_ascii_lowercase();
        let behavior = map_str(&cfg, "behavior")
            .unwrap_or("classical")
            .to_ascii_lowercase();
        if !matches!(behavior.as_str(), "domain" | "ipcidr" | "classical") {
            warnings.push(format!(
                "rule-provider `{name}`: unsupported behavior `{behavior}`; skipped"
            ));
            continue;
        }
        let format_raw = map_str(&cfg, "format")
            .unwrap_or("yaml")
            .to_ascii_lowercase();
        let format = match format_raw.as_str() {
            "yaml" | "yml" => "yaml",
            "text" | "txt" => "text",
            "srs" | "binary" => "binary",
            "source" | "json" => "source",
            "mrs" => {
                warnings.push(format!(
                    "rule-provider `{name}`: Mihomo `.mrs` binary format is not supported (use `yaml`, `text`, or sing-box `.srs`); skipped"
                ));
                continue;
            }
            other => {
                warnings.push(format!(
                    "rule-provider `{name}`: unsupported format `{other}`; skipped"
                ));
                continue;
            }
        };

        let mut tag = sanitize_tag(name);
        if !used_tags.insert(tag.clone()) {
            tag = format!("{tag}-{}", used_tags.len());
            used_tags.insert(tag.clone());
        }

        let mut table = Table::new();
        table.insert("tag".into(), tstr(&tag));
        match ptype.as_str() {
            "http" => {
                let Some(url) = map_str(&cfg, "url") else {
                    warnings.push(format!(
                        "rule-provider `{name}`: `http` provider missing `url`; skipped"
                    ));
                    continue;
                };
                table.insert("type".into(), tstr("remote"));
                table.insert("url".into(), tstr(url));
                table.insert("format".into(), tstr(format));
                if format == "yaml" || format == "text" {
                    table.insert("behavior".into(), tstr(&behavior));
                }
                if let Some(secs) = map_u64(&cfg, "interval").filter(|s| *s > 0) {
                    table.insert("update_interval".into(), tstr(format!("{secs}s")));
                }
            }
            "file" => {
                let Some(path) = map_str(&cfg, "path") else {
                    warnings.push(format!(
                        "rule-provider `{name}`: `file` provider missing `path`; skipped"
                    ));
                    continue;
                };
                table.insert("type".into(), tstr("local"));
                table.insert("path".into(), tstr(path));
                table.insert("format".into(), tstr(format));
                if format == "yaml" || format == "text" {
                    table.insert("behavior".into(), tstr(&behavior));
                }
            }
            "inline" => {
                let Some(payload) = map_get(&cfg, "payload") else {
                    warnings.push(format!(
                        "rule-provider `{name}`: `inline` provider missing `payload`; skipped"
                    ));
                    continue;
                };
                let items: Vec<String> = seq(payload)
                    .iter()
                    .filter_map(|v| v.as_str().map(str::to_string))
                    .collect();
                let inline_rules = build_inline_provider_rules(name, &behavior, &items, warnings);
                if inline_rules.is_empty() {
                    warnings.push(format!(
                        "rule-provider `{name}`: `inline` payload produced no convertible rules; skipped"
                    ));
                    continue;
                }
                table.insert("type".into(), tstr("inline"));
                table.insert("rules".into(), Toml::Array(inline_rules));
            }
            other => {
                warnings.push(format!(
                    "rule-provider `{name}`: unknown type `{other}`; skipped"
                ));
                continue;
            }
        }
        tag_by_name.insert(name.to_string(), tag);
        rule_sets.push(Toml::Table(table));
    }

    (rule_sets, tag_by_name)
}

fn build_inline_provider_rules(
    provider_name: &str,
    behavior: &str,
    items: &[String],
    warnings: &mut Vec<String>,
) -> Vec<Toml> {
    let mut rules = Vec::new();
    match behavior {
        "domain" => {
            let mut exact = Vec::new();
            let mut suffix = Vec::new();
            for raw in items {
                let item = raw.trim();
                if item.is_empty() {
                    continue;
                }
                if let Some(rest) = item.strip_prefix("+.").or_else(|| item.strip_prefix('.')) {
                    if !rest.is_empty() {
                        suffix.push(rest.to_string());
                    }
                } else {
                    exact.push(item.to_string());
                }
            }
            let mut t = Table::new();
            if !exact.is_empty() {
                t.insert("domain".into(), str_array(&exact));
            }
            if !suffix.is_empty() {
                t.insert("domain_suffix".into(), str_array(&suffix));
            }
            if !t.is_empty() {
                rules.push(Toml::Table(t));
            }
        }
        "ipcidr" => {
            let cidrs: Vec<String> = items
                .iter()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
            if !cidrs.is_empty() {
                let mut t = Table::new();
                t.insert("ip_cidr".into(), str_array(&cidrs));
                rules.push(Toml::Table(t));
            }
        }
        "classical" => {
            let empty_providers = HashMap::new();
            for item in items {
                let trimmed = item.trim();
                if trimmed.is_empty() {
                    continue;
                }
                if let Some(t) = build_rule_condition(trimmed, &empty_providers, warnings, false, 0)
                {
                    rules.push(Toml::Table(t));
                } else {
                    warnings.push(format!(
                        "rule-provider `{provider_name}`: skipped entry `{trimmed}`"
                    ));
                }
            }
        }
        _ => {}
    }
    rules
}

enum RuleOutcome {
    Rule(Table),
    Final(String),
    Skip,
}

/// Splits a comma-separated rule string at parenthesis depth 0 so logical payloads such as
/// `AND,((DOMAIN-SUFFIX,google.com),(DST-PORT,443)),PROXY` keep their inner commas intact.
/// Maximum nesting depth accepted for mihomo logical rules (`AND,((OR,((...))))`).
///
/// Rule strings arrive from a remote subscription, so the nesting is attacker-controlled while
/// the YAML scalar itself is size-bounded by the parser. Without a cap, a few thousand levels
/// inside one rule overflow the tokio worker stack, and `panic = "abort"` turns that into a
/// process-wide crash. Real-world logical rules never exceed two or three levels.
const MAX_LOGICAL_RULE_DEPTH: usize = 32;

fn split_top_level_rule(raw: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut depth = 0usize;
    let mut start = 0usize;
    for (idx, ch) in raw.char_indices() {
        match ch {
            '(' => depth += 1,
            ')' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => {
                parts.push(raw[start..idx].trim());
                start = idx + 1;
            }
            _ => {}
        }
    }
    parts.push(raw[start..].trim());
    parts
}

fn strip_outer_parens(s: &str) -> &str {
    let trimmed = s.trim();
    if !(trimmed.starts_with('(') && trimmed.ends_with(')')) {
        return trimmed;
    }
    let mut depth = 0usize;
    for (idx, ch) in trimmed.char_indices() {
        match ch {
            '(' => depth += 1,
            ')' => {
                depth = depth.saturating_sub(1);
                if depth == 0 && idx == trimmed.len() - 1 {
                    return trimmed[1..trimmed.len() - 1].trim();
                } else if depth == 0 {
                    return trimmed;
                }
            }
            _ => {}
        }
    }
    trimmed
}

fn convert_rule(
    raw: &str,
    proxies: &HashMap<String, String>,
    groups: &HashMap<String, String>,
    providers: &HashMap<String, String>,
    result: &mut ConversionResult,
) -> RuleOutcome {
    let parts = split_top_level_rule(raw);
    if parts.is_empty() || parts[0].is_empty() {
        return RuleOutcome::Skip;
    }
    let kind = parts[0].to_ascii_uppercase();
    if kind == "MATCH" {
        let target = parts.get(1).copied().unwrap_or("DIRECT");
        return match map_target(target, proxies, groups, result) {
            Some(tag) => RuleOutcome::Final(tag),
            None => RuleOutcome::Skip,
        };
    }
    let Some(value) = parts.get(1).copied() else {
        result
            .warnings
            .push(format!("rule `{raw}` is missing its payload; skipped"));
        return RuleOutcome::Skip;
    };
    let Some(target) = parts.get(2).copied() else {
        result
            .warnings
            .push(format!("rule `{raw}` is missing its target; skipped"));
        return RuleOutcome::Skip;
    };

    let mut table = if matches!(kind.as_str(), "AND" | "OR" | "NOT") {
        let Some(t) = build_logical_rule(&kind, value, providers, &mut result.warnings, raw, 0)
        else {
            return RuleOutcome::Skip;
        };
        t
    } else {
        let no_resolve = parts
            .get(3)
            .is_some_and(|p| p.eq_ignore_ascii_case("no-resolve"));
        let Some(t) = build_leaf_condition(
            &kind,
            value,
            no_resolve,
            providers,
            &mut result.warnings,
            raw,
        ) else {
            return RuleOutcome::Skip;
        };
        t
    };

    match map_target(target, proxies, groups, result) {
        Some(tag) => {
            table.insert("outbound".into(), tstr(&tag));
            RuleOutcome::Rule(table)
        }
        None => RuleOutcome::Skip,
    }
}

fn build_logical_rule(
    op: &str,
    expr: &str,
    providers: &HashMap<String, String>,
    warnings: &mut Vec<String>,
    raw_context: &str,
    depth: usize,
) -> Option<Table> {
    if depth > MAX_LOGICAL_RULE_DEPTH {
        warnings.push(format!(
            "rule `{raw_context}`: logical rule nesting deeper than {MAX_LOGICAL_RULE_DEPTH}; skipped"
        ));
        return None;
    }
    let inner = strip_outer_parens(expr);
    let children_raw = split_top_level_rule(inner);
    let mut children = Vec::new();
    for child in children_raw {
        let stripped = strip_outer_parens(child);
        if stripped.is_empty() {
            continue;
        }
        match build_rule_condition(stripped, providers, warnings, true, depth + 1) {
            Some(t) => children.push(Toml::Table(t)),
            None => {
                warnings.push(format!(
                    "rule `{raw_context}`: unsupported nested condition `{stripped}`; logical rule skipped"
                ));
                return None;
            }
        }
    }
    if children.is_empty() {
        warnings.push(format!(
            "rule `{raw_context}`: logical rule has no valid sub-rules; skipped"
        ));
        return None;
    }

    let mut table = Table::new();
    table.insert("type".into(), tstr("logical"));
    match op {
        "AND" => {
            table.insert("mode".into(), tstr("and"));
        }
        "OR" => {
            table.insert("mode".into(), tstr("or"));
        }
        "NOT" => {
            table.insert("mode".into(), tstr("and"));
            table.insert("invert".into(), Toml::Boolean(true));
        }
        _ => return None,
    }
    table.insert("rules".into(), Toml::Array(children));
    Some(table)
}

fn build_rule_condition(
    raw: &str,
    providers: &HashMap<String, String>,
    warnings: &mut Vec<String>,
    allow_logical: bool,
    depth: usize,
) -> Option<Table> {
    let parts = split_top_level_rule(raw);
    let kind = parts.first()?.to_ascii_uppercase();
    let value = *parts.get(1)?;
    if allow_logical && matches!(kind.as_str(), "AND" | "OR" | "NOT") {
        return build_logical_rule(&kind, value, providers, warnings, raw, depth);
    }
    let no_resolve = parts
        .get(2)
        .is_some_and(|p| p.eq_ignore_ascii_case("no-resolve"));
    build_leaf_condition(&kind, value, no_resolve, providers, warnings, raw)
}

fn build_leaf_condition(
    kind: &str,
    value: &str,
    no_resolve: bool,
    providers: &HashMap<String, String>,
    warnings: &mut Vec<String>,
    raw: &str,
) -> Option<Table> {
    let mut table = Table::new();
    match kind {
        "DOMAIN" => {
            table.insert("domain".into(), str_array(&[value.to_string()]));
        }
        "DOMAIN-SUFFIX" => {
            table.insert("domain_suffix".into(), str_array(&[value.to_string()]));
        }
        "DOMAIN-KEYWORD" => {
            table.insert("domain_keyword".into(), str_array(&[value.to_string()]));
        }
        "DOMAIN-REGEX" => {
            table.insert("domain_regex".into(), str_array(&[value.to_string()]));
        }
        "GEOSITE" => {
            table.insert("geosite".into(), str_array(&[value.to_string()]));
        }
        "GEOIP" => {
            if no_resolve {
                warnings.push(format!(
                    "rule `{raw}`: `no-resolve` is ignored (anovex always matches the destination IP)"
                ));
            }
            table.insert("geoip".into(), str_array(&[value.to_string()]));
        }
        "IP-CIDR" | "IP-CIDR6" | "IP-SUFFIX" => {
            table.insert("ip_cidr".into(), str_array(&[value.to_string()]));
            if no_resolve {
                warnings.push(format!(
                    "rule `{raw}`: `no-resolve` is ignored (the matcher uses the resolved IP)"
                ));
            }
        }
        "SRC-IP-CIDR" | "SRC-IP-CIDR6" => {
            table.insert("source_ip_cidr".into(), str_array(&[value.to_string()]));
        }
        "DST-PORT" => {
            let Some(port) = value.parse::<u16>().ok() else {
                warnings.push(format!("rule `{raw}` has an invalid port; skipped"));
                return None;
            };
            table.insert(
                "port".into(),
                Toml::Array(vec![Toml::Integer(i64::from(port))]),
            );
        }
        "SRC-PORT" => {
            let Some(port) = value.parse::<u16>().ok() else {
                warnings.push(format!("rule `{raw}` has an invalid port; skipped"));
                return None;
            };
            table.insert(
                "source_port".into(),
                Toml::Array(vec![Toml::Integer(i64::from(port))]),
            );
        }
        "NETWORK" => {
            if !matches!(value.to_ascii_lowercase().as_str(), "tcp" | "udp") {
                warnings.push(format!(
                    "rule `{raw}`: network `{value}` is not convertible; skipped"
                ));
                return None;
            }
            table.insert("network".into(), str_array(&[value.to_ascii_lowercase()]));
        }
        "PROCESS-NAME" => {
            table.insert("process_name".into(), str_array(&[value.to_string()]));
            warnings.push(format!(
                "rule `{raw}`: process matching requires Linux /proc; inert on Windows/Android"
            ));
        }
        "PROCESS-PATH" => {
            table.insert("process_path".into(), str_array(&[value.to_string()]));
            warnings.push(format!(
                "rule `{raw}`: process matching requires Linux /proc; inert on Windows/Android"
            ));
        }
        "RULE-SET" => {
            let Some(tag) = providers.get(value) else {
                warnings.push(format!(
                    "rule `{raw}`: rule-provider `{value}` is not defined or was skipped; rule skipped"
                ));
                return None;
            };
            table.insert("rule_set".into(), str_array(std::slice::from_ref(tag)));
        }
        "IN-TYPE" | "IN-USER" | "IN-NAME" | "SUB-RULE" | "SRC-GEOIP" | "SRC-PORT-RANGE"
        | "DST-PORT-RANGE" | "PROCESS-NAME-REGEX" | "PROCESS-PATH-REGEX" => {
            warnings.push(format!(
                "rule `{raw}`: rule type `{kind}` is not convertible; skipped"
            ));
            return None;
        }
        other => {
            warnings.push(format!(
                "rule `{raw}`: unknown rule type `{other}`; skipped"
            ));
            return None;
        }
    }
    Some(table)
}

fn map_target(
    raw: &str,
    proxies: &HashMap<String, String>,
    groups: &HashMap<String, String>,
    result: &mut ConversionResult,
) -> Option<String> {
    let upper = raw.to_ascii_uppercase();
    let mapped = match upper.as_str() {
        "DIRECT" => "direct".to_string(),
        "REJECT" | "REJECT-DROP" => "block".to_string(),
        "PASS" => {
            result
                .warnings
                .push("rule target `PASS` is not supported; using `direct`".into());
            "direct".to_string()
        }
        _ => {
            if let Some(tag) = proxies.get(raw) {
                tag.clone()
            } else if let Some(tag) = groups.get(raw) {
                tag.clone()
            } else {
                result.warnings.push(format!(
                    "rule target `{raw}` is not a known proxy/group; rule skipped"
                ));
                return None;
            }
        }
    };
    Some(mapped)
}

// ---------------------------------------------------------------------------
// YAML helpers
// ---------------------------------------------------------------------------

/// Resolves YAML merge keys (`<<: *anchor`) into a plain mapping; explicit keys win.
fn resolve_merge(mapping: &Mapping) -> Mapping {
    let mut out = Mapping::new();
    if let Some(merge) = map_get(mapping, "<<") {
        let sources: Vec<&Mapping> = match merge {
            Yaml::Mapping(sub) => vec![sub],
            Yaml::Sequence(items) => items
                .iter()
                .filter_map(|item| match item {
                    Yaml::Mapping(sub) => Some(sub),
                    _ => None,
                })
                .collect(),
            _ => Vec::new(),
        };
        for source in sources {
            let resolved = resolve_merge(source);
            for (key, value) in resolved {
                out.insert(key, value);
            }
        }
    }
    for (key, value) in mapping {
        if key.as_str() == Some("<<") {
            continue;
        }
        out.insert(key.clone(), value.clone());
    }
    out
}

fn map_get<'a>(mapping: &'a Mapping, key: &str) -> Option<&'a Yaml> {
    mapping
        .iter()
        .find(|(k, _)| k.as_str() == Some(key))
        .map(|(_, v)| v)
}

fn map_str<'a>(mapping: &'a Mapping, key: &str) -> Option<&'a str> {
    map_get(mapping, key).and_then(Yaml::as_str)
}

fn map_bool(mapping: &Mapping, key: &str) -> Option<bool> {
    map_get(mapping, key).and_then(Yaml::as_bool)
}

fn map_u64(mapping: &Mapping, key: &str) -> Option<u64> {
    let value = map_get(mapping, key)?;
    if let Some(n) = value.as_u64() {
        return Some(n);
    }
    value.as_str()?.trim().parse().ok()
}

fn map_u16(mapping: &Mapping, key: &str) -> Option<u16> {
    map_u64(mapping, key).and_then(|n| u16::try_from(n).ok())
}

fn seq(value: &Yaml) -> &[Yaml] {
    match value {
        Yaml::Sequence(items) => items,
        _ => &[],
    }
}

fn tstr(value: impl AsRef<str>) -> Toml {
    Toml::String(value.as_ref().to_string())
}

fn tport(port: Option<u16>, default: u16) -> Toml {
    Toml::Integer(i64::from(port.unwrap_or(default)))
}

fn str_array(values: &[String]) -> Toml {
    Toml::Array(values.iter().map(|v| Toml::String(v.clone())).collect())
}

fn sanitize_tag(name: &str) -> String {
    name.trim().to_string()
}

fn first_csv(value: &str) -> String {
    value
        .split(',')
        .map(str::trim)
        .next()
        .unwrap_or(value)
        .to_string()
}

const CORE_GEOIP_PATH: &str = "GeoIP.dat";
const CORE_GEOSITE_PATH: &str = "GeoSite.dat";

/// Domestic/foreign split must come from anovex's own GeoIP.dat/GeoSite.dat database,
/// never from per-subscription GEOIP/GEOSITE rules. Detect both plain and nested rules.
fn table_has_geo_matcher(table: &Table) -> bool {
    if ["geoip", "geosite", "source_geoip"]
        .iter()
        .any(|key| table.contains_key(*key))
    {
        return true;
    }
    table
        .get("rules")
        .and_then(Toml::as_array)
        .is_some_and(|rules| {
            rules
                .iter()
                .filter_map(Toml::as_table)
                .any(table_has_geo_matcher)
        })
}

fn direct_rule(key: &str, values: &[&str]) -> Toml {
    let mut table = Table::new();
    table.insert(
        key.to_string(),
        str_array(&values.iter().map(|v| (*v).to_string()).collect::<Vec<_>>()),
    );
    table.insert("outbound".into(), tstr("direct"));
    Toml::Table(table)
}

fn core_domestic_split_rules() -> Vec<Toml> {
    vec![
        direct_rule("geoip", &["private"]),
        direct_rule("geosite", &["private"]),
        direct_rule("geosite", &["cn"]),
        direct_rule("geoip", &["cn"]),
    ]
}

fn geo_db_table(path: &str) -> Toml {
    let mut table = Table::new();
    table.insert("path".into(), tstr(path));
    Toml::Table(table)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Config;

    const SAMPLE: &str = r#"
mixed-port: 7890
allow-lan: false
mode: rule
log-level: warning
external-controller: 127.0.0.1:19090
secret: test-secret
find-process-mode: strict

dns:
  enable: true
  nameserver:
    - https://223.5.5.5/dns-query
    - tls://8.8.8.8:853
  proxy-server-nameserver:
    - https://1.1.1.1/dns-query
  nameserver-policy:
    "+.corp.example": 10.0.0.53
    "geosite:cn": 223.5.5.5

proxies:
  - name: ss-node
    type: ss
    server: node.example.test
    port: 8388
    cipher: aes-256-gcm
    password: ss-pass
  - name: vm-node
    type: vmess
    server: vm.example.test
    port: 443
    uuid: 11111111-1111-1111-1111-111111111111
    alterId: 0
    cipher: auto
    tls: true
    servername: cdn.example.test
    network: ws
    ws-opts:
      path: /ws
      headers:
        Host: cdn.example.test
  - name: vless-node
    type: vless
    server: vless.example.test
    port: 443
    uuid: 33333333-3333-3333-3333-333333333333
    tls: true
    servername: cdn.example.test
    network: ws
    ws-opts:
      path: /ws
      headers:
        Host: cdn.example.test
  - name: trojan-node
    type: trojan
    server: trojan.example.test
    port: 443
    password: tj-pass
    sni: trojan.example.test
    skip-cert-verify: true
  - name: hy2-node
    type: hysteria2
    server: hy2.example.test
    port: 443
    password: hy2-pass
    up: 50
    down: 200
  - name: tuic-node
    type: tuic
    server: tuic.example.test
    port: 443
    uuid: 22222222-2222-2222-2222-222222222222
    password: tuic-pass
    congestion-controller: bbr
    udp-relay-mode: native
  - name: unsupported-ssr
    type: ssr
    server: ssr.example.test
    port: 8388

proxy-groups:
  - name: PROXY
    type: select
    proxies: [ss-node, vm-node, trojan-node, DIRECT]
  - name: AUTO
    type: url-test
    proxies: [ss-node, hy2-node]
    url: https://www.gstatic.com/generate_204
    interval: 300
    tolerance: 50
  - name: LB
    type: load-balance
    proxies: [tuic-node, ss-node]
    strategy: round-robin

rules:
  - DOMAIN-SUFFIX,example.com,PROXY
  - DOMAIN,exact.example.net,AUTO
  - IP-CIDR,198.51.100.0/24,DIRECT,no-resolve
  - GEOIP,CN,DIRECT
  - PROCESS-NAME,curl.exe,DIRECT
  - MATCH,PROXY
"#;

    #[test]
    fn vless_reality_and_vision_flow_are_converted() {
        let yaml = r#"
mixed-port: 7890
proxies:
  - name: reality-node
    type: vless
    server: 203.0.113.10
    port: 443
    uuid: 11111111-1111-1111-1111-111111111111
    tls: true
    flow: xtls-rprx-vision
    servername: www.example.com
    client-fingerprint: firefox
    reality-opts:
      public-key: AbCdEfGhIjKlMnOpQrStUvWxYz0123456789_-abcdef
      short-id: 0123abcd
rules:
  - MATCH,DIRECT
"#;
        let result = mihomo_to_toml(yaml).expect("conversion succeeds");
        assert!(result.errors.is_empty(), "errors: {:?}", result.errors);
        let config = Config::parse_str(&result.toml).expect("converted TOML must parse");
        let outbound = config
            .outbounds
            .iter()
            .find(|o| o.tag == "reality-node")
            .expect("vless outbound present");
        let crate::outbound::OutboundKind::Vless(v) = &outbound.kind else {
            panic!("expected vless outbound");
        };
        assert_eq!(v.flow.as_deref(), Some("xtls-rprx-vision"));
        let tls = v.tls.as_ref().expect("tls options");
        assert_eq!(tls.server_name.as_deref(), Some("www.example.com"));
        let reality = tls.reality.as_ref().expect("reality options");
        assert!(reality.enabled);
        assert_eq!(
            reality.public_key.as_deref(),
            Some("AbCdEfGhIjKlMnOpQrStUvWxYz0123456789_-abcdef")
        );
        assert_eq!(reality.short_id.as_deref(), Some("0123abcd"));
        let utls = tls.utls.as_ref().expect("utls options");
        assert_eq!(utls.fingerprint.as_deref(), Some("firefox"));
        // Validation must accept the converted config end to end.
        config.validate().expect("converted config validates");
    }

    #[test]
    fn converts_mihomo_config_that_parses_and_validates() {
        let result = mihomo_to_toml(SAMPLE).expect("conversion succeeds");
        assert!(result.errors.is_empty(), "errors: {:?}", result.errors);
        assert!(
            result.warnings.iter().any(|w| w.contains("ssr")),
            "unsupported proxy must be reported: {:?}",
            result.warnings
        );

        let config = Config::parse_str(&result.toml).expect("converted TOML must be valid");
        let tags: Vec<&str> = config.outbounds.iter().map(|o| o.tag.as_str()).collect();
        for expected in [
            "ss-node",
            "vm-node",
            "vless-node",
            "trojan-node",
            "hy2-node",
            "tuic-node",
            "PROXY",
            "AUTO",
            "LB",
            "direct",
            "block",
        ] {
            assert!(
                tags.contains(&expected),
                "missing outbound `{expected}`: {tags:?}"
            );
        }
        assert!(!tags.contains(&"unsupported-ssr"), "ssr must be skipped");

        // Inbound comes from mixed-port.
        assert_eq!(config.inbounds.len(), 1);
        assert!(config.inbounds[0].tag == "mixed-in");

        // Core geo split is injected first; the subscription GEOIP rule is ignored.
        assert_eq!(config.route.rules.len(), 8);
        assert_eq!(config.route.final_outbound.as_deref(), Some("PROXY"));
        assert_eq!(
            config.route.geoip.as_ref().and_then(|g| g.path.as_deref()),
            Some("GeoIP.dat")
        );
        assert_eq!(
            config
                .route
                .geosite
                .as_ref()
                .and_then(|g| g.path.as_deref()),
            Some("GeoSite.dat")
        );
        assert!(result
            .warnings
            .iter()
            .any(|w| w.contains("subscription geo split ignored")));
        assert!(result
            .warnings
            .iter()
            .any(|w| w.contains("anovex built-in GeoIP.dat/GeoSite.dat")));
        for rule in config.route.rules.iter().take(4) {
            assert_eq!(rule.outbound.as_deref(), Some("direct"));
            assert!(
                rule.geoip.is_some() || rule.geosite.is_some(),
                "core split rule must be geo-based: {rule:?}"
            );
        }
        assert!(
            !config.route.rules.iter().any(|r| r
                .geoip
                .as_ref()
                .is_some_and(|values| values.iter().any(|v| v == "CN"))),
            "subscription GEOIP,CN must be ignored"
        );

        // DNS: upstreams, node-domain resolver, and policy-derived rules.
        // Subscription servers are preserved; built-in public DNS is force-injected by tag.
        for (tag, _) in crate::dns::DEFAULT_PUBLIC_DNS_SERVERS {
            assert!(
                config.dns.servers.iter().any(|s| s.tag == *tag),
                "built-in public DNS `{tag}` must be force-injected"
            );
        }
        assert_eq!(
            config.dns.proxy_server_nameserver[0].upstream(),
            Some("https://1.1.1.1/dns-query")
        );
        assert!(!config.dns.rules.is_empty());
        let dns_tags: Vec<&str> = config.dns.servers.iter().map(|s| s.tag.as_str()).collect();
        for rule in &config.dns.rules {
            let server = rule.server.as_deref().expect("dns rule target");
            assert!(
                dns_tags.contains(&server),
                "dns rule references a missing server `{server}`: {dns_tags:?}"
            );
        }

        // WebUI / Clash API is always wired.
        let clash = config
            .experimental
            .clash_api
            .as_ref()
            .expect("clash api present");
        assert_eq!(
            clash.external_controller.as_deref(),
            Some("127.0.0.1:19090")
        );
        assert_eq!(clash.secret.as_deref(), Some("test-secret"));

        // Process matching opt-in.
        assert!(config.route.find_process);
    }

    #[test]
    fn subscription_geo_split_rules_are_replaced_by_core_rules() {
        let yaml = r#"
mixed-port: 7890
mode: rule
proxies:
  - name: node
    type: ss
    server: node.example.test
    port: 8388
    cipher: aes-256-gcm
    password: pass
proxy-groups:
  - name: PROXY
    type: select
    proxies: [node]
rules:
  - GEOIP,CN,DIRECT
  - GEOSITE,cn,PROXY
  - DOMAIN-SUFFIX,example.test,PROXY
  - MATCH,PROXY
"#;
        let result = mihomo_to_toml(yaml).expect("conversion succeeds");
        assert!(result.errors.is_empty(), "errors: {:?}", result.errors);
        assert!(result
            .warnings
            .iter()
            .any(|w| w.contains("rules[0]") && w.contains("subscription geo split ignored")));
        assert!(result
            .warnings
            .iter()
            .any(|w| w.contains("rules[1]") && w.contains("subscription geo split ignored")));

        let config = Config::parse_str(&result.toml).expect("converted TOML must be valid");
        assert_eq!(config.route.rules.len(), 5); // 4 core split rules + 1 domain rule
        assert_eq!(config.route.final_outbound.as_deref(), Some("PROXY"));
        assert!(
            !config.route.rules.iter().any(|r| {
                r.outbound.as_deref() != Some("direct")
                    && r.geosite
                        .as_ref()
                        .is_some_and(|values| values.iter().any(|v| v == "cn"))
            }),
            "subscription GEOSITE,cn must be ignored (core direct rule is allowed)"
        );
        assert!(
            !config.route.rules.iter().any(|r| r
                .geoip
                .as_ref()
                .is_some_and(|values| values.iter().any(|v| v == "CN"))),
            "subscription GEOIP,CN must be ignored"
        );
        assert_eq!(
            config.route.geoip.as_ref().and_then(|g| g.path.as_deref()),
            Some("GeoIP.dat")
        );
        assert_eq!(
            config
                .route
                .geosite
                .as_ref()
                .and_then(|g| g.path.as_deref()),
            Some("GeoSite.dat")
        );
    }

    #[test]
    fn ws_transport_and_tls_are_mapped() {
        let result = mihomo_to_toml(SAMPLE).unwrap();
        let config = Config::parse_str(&result.toml).unwrap();
        let vless = config
            .outbounds
            .iter()
            .find(|o| o.tag == "vless-node")
            .expect("vless outbound");
        let crate::OutboundKind::Vless(opts) = &vless.kind else {
            panic!("expected vless");
        };
        let tls = opts.tls.as_ref().expect("tls");
        assert!(tls.enabled);
        assert_eq!(tls.server_name.as_deref(), Some("cdn.example.test"));
        let transport = opts.transport.as_ref().expect("transport");
        assert_eq!(transport.transport_type, "ws");
        assert_eq!(transport.path.as_deref(), Some("/ws"));
        assert_eq!(transport.host.as_deref(), Some("cdn.example.test"));

        // VMess transports are explicitly unsupported and reported, not silently emitted.
        assert!(result
            .warnings
            .iter()
            .any(|w| w.contains("VMess only supports plain TLS")));
    }

    #[test]
    fn merge_keys_are_resolved() {
        let yaml = r#"
proxies:
  - &base
    type: ss
    server: 198.51.100.10
    port: 8388
    cipher: aes-128-gcm
    password: pass
  - <<: *base
    name: merged
proxy-groups:
  - name: G
    type: select
    proxies: [merged]
rules:
  - MATCH,G
"#;
        let result = mihomo_to_toml(yaml).expect("merge keys convert");
        assert!(result.warnings.iter().any(|w| w.contains("no `name`")));
        let config = Config::parse_str(&result.toml).expect("valid config");
        assert!(config.outbounds.iter().any(|o| o.tag == "merged"));
        assert_eq!(config.route.final_outbound.as_deref(), Some("G"));
    }

    #[test]
    fn fake_ip_and_tun_are_converted_with_warnings() {
        let yaml = r#"
mixed-port: 7890
tun:
  enable: true
  device: utun9
  auto-route: true
dns:
  enable: true
  enhanced-mode: fake-ip
  fake-ip-range: 198.18.0.1/16
  nameserver: [223.5.5.5]
rules:
  - MATCH,DIRECT
"#;
        let result = mihomo_to_toml(yaml).unwrap();
        assert!(result.warnings.iter().any(|w| w.contains("tun.auto-route")));
        assert!(result
            .warnings
            .iter()
            .any(|w| w.contains("only available on Linux")));
        assert!(result.toml.contains("tag = \"tun-in\""));
        assert!(!result.toml.contains("type = \"fakeip\""));
        assert!(!result.toml.contains("server = \"fakeip\""));
        #[cfg(target_os = "linux")]
        {
            let config = Config::parse_str(&result.toml).expect("valid config");
            assert!(config.inbounds.iter().any(|i| i.tag == "tun-in"));
            assert!(!config.dns.servers.iter().any(|s| s.tag == "fakeip"));
        }
    }

    #[test]
    fn invalid_yaml_is_an_error() {
        assert!(mihomo_to_toml("proxies: [").is_err());
        assert!(mihomo_to_toml("- just\n- a\n- list").is_err());
    }

    #[test]
    fn rule_providers_and_logical_rules_are_converted() {
        let yaml = r#"
mixed-port: 7890
proxies:
  - name: hk
    type: ss
    server: 198.51.100.1
    port: 8388
    cipher: aes-256-gcm
    password: secret
proxy-groups:
  - name: PROXY
    type: select
    proxies: [hk, DIRECT]
rule-providers:
  reject_remote:
    type: http
    behavior: domain
    format: yaml
    url: https://example.com/reject.yaml
    interval: 3600
  lan_file:
    type: file
    behavior: ipcidr
    format: text
    path: ./ruleset/lan.txt
  inline_ads:
    type: inline
    behavior: domain
    payload:
      - "+.ads.example"
      - "tracker.example"
  mrs_unsupported:
    type: http
    behavior: domain
    format: mrs
    url: https://example.com/ads.mrs
rules:
  - RULE-SET,reject_remote,REJECT
  - RULE-SET,lan_file,DIRECT,no-resolve
  - RULE-SET,inline_ads,REJECT
  - AND,((DOMAIN-SUFFIX,google.com),(DST-PORT,443)),PROXY
  - OR,((DOMAIN,a.example),(IP-CIDR,10.0.0.0/8,no-resolve)),DIRECT
  - NOT,((GEOIP,CN)),PROXY
  - AND,((NETWORK,udp),(NOT,((DST-PORT,443)))),REJECT
  - MATCH,PROXY
"#;
        let result = mihomo_to_toml(yaml).expect("conversion succeeds");
        assert!(
            result
                .warnings
                .iter()
                .any(|w| w.contains(".mrs") && w.contains("mrs_unsupported")),
            "expected explicit warning for .mrs provider: {:?}",
            result.warnings
        );

        let config = Config::parse_str(&result.toml).expect("converted TOML must validate");
        assert_eq!(config.route.rule_set.len(), 3);
        let rs_remote = config
            .route
            .rule_set
            .iter()
            .find(|r| r.tag == "reject_remote")
            .expect("reject_remote rule_set");
        assert_eq!(rs_remote.set_type, "remote");
        assert_eq!(rs_remote.format.as_deref(), Some("yaml"));
        assert_eq!(rs_remote.behavior.as_deref(), Some("domain"));

        let rs_file = config
            .route
            .rule_set
            .iter()
            .find(|r| r.tag == "lan_file")
            .expect("lan_file rule_set");
        assert_eq!(rs_file.set_type, "local");
        assert_eq!(rs_file.format.as_deref(), Some("text"));
        assert_eq!(rs_file.behavior.as_deref(), Some("ipcidr"));

        let rs_inline = config
            .route
            .rule_set
            .iter()
            .find(|r| r.tag == "inline_ads")
            .expect("inline_ads rule_set");
        assert_eq!(rs_inline.set_type, "inline");
        assert!(!rs_inline.rules.as_ref().unwrap().is_empty());

        // 4 core split rules + 3 RULE-SET + 3 remaining logical rules = 10 route rules.
        // The NOT(GEOIP,CN) subscription rule is ignored as a geo split rule.
        assert_eq!(config.route.rules.len(), 10);
        assert!(result
            .warnings
            .iter()
            .any(|w| w.contains("rules[5]") && w.contains("subscription geo split ignored")));
        assert!(config.route.rules[7].is_logical());
        assert_eq!(config.route.rules[7].mode.as_deref(), Some("and"));
        assert_eq!(config.route.rules[8].mode.as_deref(), Some("or"));
        // Nested NOT inside AND (the standalone NOT(GEOIP,CN) rule was dropped).
        let nested_and = &config.route.rules[9];
        assert_eq!(nested_and.mode.as_deref(), Some("and"));
        let sub_rules = nested_and.rules.as_ref().unwrap();
        assert_eq!(sub_rules.len(), 2);
        assert!(sub_rules[1].is_logical());
        assert!(sub_rules[1].invert);
    }

    #[test]
    fn anytls_proxy_is_converted_not_skipped() {
        // AnyTls is implemented in option/protocol/runtime; the converter must map it
        // instead of dropping it with an "anytls is not implemented" warning.
        let yaml = r#"
proxies:
  - name: at-node
    type: anytls
    server: at.example.test
    port: 443
    password: at-pass
    tls: true
    servername: at.example.test
    client-fingerprint: chrome
proxy-groups:
  - name: PROXY
    type: select
    proxies: [at-node]
rules:
  - MATCH,PROXY
"#;
        let result = mihomo_to_toml(yaml).expect("anytls yaml must convert");
        let omitted = result
            .warnings
            .iter()
            .find(|w| w.contains("anytls") && w.contains("skipped"));
        assert!(
            omitted.is_none(),
            "anytls must not be skipped: {:?}",
            result.warnings
        );
        assert!(
            result.toml.contains("type = \"anytls\""),
            "converted TOML must carry an anytls outbound:\n{}",
            result.toml
        );
        let config = Config::parse_str(&result.toml).expect("converted TOML must validate");
        let at = config
            .outbounds
            .iter()
            .find(|o| o.tag == "at-node")
            .expect("anytls outbound present");
        assert_eq!(at.outbound_type(), "anytls");
    }
}
