//! Compiled rule: match conditions plus the action to take.

use std::collections::HashSet;

use regex::Regex;

use crate::domain::DomainMatcher;
use crate::ip::IpMatcher;
use crate::port::PortSet;
use crate::{MatchContext, RuleSetStore};

/// Strips the `geoip:` / `geosite:` prefixes and lowercases geo tags so rule references
/// line up with database keys regardless of how they were written in the config.
fn normalize_geo_tags(values: Option<&[String]>) -> Option<Vec<String>> {
    values.map(|values| {
        values
            .iter()
            .map(|v| {
                v.strip_prefix("geoip:")
                    .or_else(|| v.strip_prefix("geosite:"))
                    .unwrap_or(v)
                    .to_ascii_lowercase()
            })
            .collect()
    })
}

#[derive(Debug, thiserror::Error)]
pub enum RuleError {
    #[error("invalid rule: {0}")]
    Invalid(String),
    #[error("unsupported rule feature: {0}")]
    Unsupported(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RuleAction {
    Route {
        outbound: String,
        override_address: Option<String>,
        override_port: Option<u16>,
    },
    Reject {
        method: String,
    },
    HijackDns,
    Sniff,
    Resolve,
    Bypass,
    DnsServer {
        server: String,
        disable_cache: bool,
    },
    DnsReject,
    DnsPredefined,
    NoAction,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuleKind {
    Route,
    Dns,
}

#[derive(Debug, Clone)]
pub struct CompiledRule {
    pub matcher: Matcher,
    pub invert: bool,
    pub action: RuleAction,
    /// Source index, useful for logs and diagnostics.
    pub index: usize,
}

#[derive(Debug, Clone)]
pub enum Matcher {
    True,
    Fields(Box<FieldMatcher>),
    And(Vec<Matcher>),
    Or(Vec<Matcher>),
}

#[derive(Debug, Clone, Default)]
pub struct FieldMatcher {
    pub domains: DomainMatcher,
    pub ip_cidr: IpMatcher,
    pub source_ip_cidr: IpMatcher,
    pub ports: PortSet,
    pub source_ports: PortSet,
    pub inbounds: Option<HashSet<String>>,
    pub networks: Option<Vec<String>>,
    pub protocols: Option<Vec<String>>,
    pub process_names: Option<HashSet<String>>,
    pub process_paths: Option<HashSet<String>>,
    pub process_path_regex: Vec<Regex>,
    pub users: Option<HashSet<String>>,
    pub user_ids: Option<Vec<i32>>,
    pub query_types: Option<Vec<u16>>,
    pub ip_version: Option<u8>,
    pub ip_is_private: bool,
    pub source_ip_is_private: bool,
    pub rule_sets: Vec<String>,
    pub rule_set_ip_cidr_match_source: bool,
    pub geoips: Option<Vec<String>>,
    pub geosites: Option<Vec<String>>,
    pub source_geoips: Option<Vec<String>>,
    pub clash_mode: Option<String>,
    pub auth_users: Option<Vec<String>>,
    pub has_condition: bool,
}

impl Default for DomainMatcher {
    fn default() -> Self {
        DomainMatcher::build(&[], &[], &[], &[]).expect("empty matcher is always valid")
    }
}

impl Matcher {
    pub fn matches(&self, ctx: &MatchContext<'_>) -> bool {
        match self {
            Matcher::True => true,
            Matcher::And(children) => children.iter().all(|c| c.matches(ctx)),
            Matcher::Or(children) => children.iter().any(|c| c.matches(ctx)),
            Matcher::Fields(fields) => fields.matches(ctx),
        }
    }
}

impl FieldMatcher {
    pub fn matches(&self, ctx: &MatchContext<'_>) -> bool {
        if !self.has_condition {
            return false;
        }
        if !self.domains.is_empty() {
            match ctx.domain {
                Some(domain) if self.domains.matches(domain) => {}
                _ => return false,
            }
        }
        if !self.ip_cidr.is_empty() {
            match ctx.dest_ip {
                Some(ip) if self.ip_cidr.matches(ip) => {}
                _ => return false,
            }
        }
        if !self.source_ip_cidr.is_empty() {
            match ctx.source_ip {
                Some(ip) if self.source_ip_cidr.matches(ip) => {}
                _ => return false,
            }
        }
        if let Some(tags) = &self.geoips {
            match (ctx.geo, ctx.dest_ip) {
                (Some(db), Some(ip)) if db.geoip_matches(tags, ip) => {}
                _ => return false,
            }
        }
        if let Some(tags) = &self.source_geoips {
            match (ctx.geo, ctx.source_ip) {
                (Some(db), Some(ip)) if db.geoip_matches(tags, ip) => {}
                _ => return false,
            }
        }
        if let Some(tags) = &self.geosites {
            match (ctx.geo, ctx.domain) {
                (Some(db), Some(domain)) if db.geosite_matches(tags, domain) => {}
                _ => return false,
            }
        }
        if !self.ports.is_empty() {
            match ctx.dest_port {
                Some(port) if self.ports.matches(port) => {}
                _ => return false,
            }
        }
        if !self.source_ports.is_empty() {
            match ctx.source_port {
                Some(port) if self.source_ports.matches(port) => {}
                _ => return false,
            }
        }
        if let Some(inbounds) = &self.inbounds {
            match ctx.inbound {
                Some(tag) if inbounds.contains(tag) => {}
                _ => return false,
            }
        }
        if let Some(networks) = &self.networks {
            match ctx.network {
                Some(network) if networks.iter().any(|n| n == network) => {}
                _ => return false,
            }
        }
        if let Some(protocols) = &self.protocols {
            match ctx.protocol {
                Some(protocol) if protocols.iter().any(|p| p == protocol) => {}
                _ => return false,
            }
        }
        if let Some(names) = &self.process_names {
            match ctx.process_name {
                Some(name) if names.contains(name) => {}
                _ => return false,
            }
        }
        if let Some(paths) = &self.process_paths {
            match ctx.process_path {
                Some(path) if paths.contains(path) => {}
                _ => return false,
            }
        }
        if !self.process_path_regex.is_empty() {
            match ctx.process_path {
                Some(path) if self.process_path_regex.iter().any(|re| re.is_match(path)) => {}
                _ => return false,
            }
        }
        if let Some(users) = &self.users {
            match ctx.user {
                Some(user) if users.contains(user) => {}
                _ => return false,
            }
        }
        if let Some(ids) = &self.user_ids {
            match ctx.user_id {
                Some(uid) if ids.contains(&(uid as i32)) => {}
                _ => return false,
            }
        }
        if let Some(types) = &self.query_types {
            match ctx.query_type {
                Some(qtype) if types.contains(&qtype) => {}
                _ => return false,
            }
        }
        if let Some(version) = self.ip_version {
            match ctx.dest_ip {
                Some(ip) if (ip.is_ipv4() && version == 4) || (ip.is_ipv6() && version == 6) => {}
                None => match ctx.query_type {
                    Some(qtype)
                        if (qtype == 1 && version == 4) || (qtype == 28 && version == 6) => {}
                    _ => return false,
                },
                _ => return false,
            }
        }
        if self.ip_is_private {
            match ctx.dest_ip {
                Some(ip) if crate::ip::is_private_ip(ip) => {}
                _ => return false,
            }
        }
        if self.source_ip_is_private {
            match ctx.source_ip {
                Some(ip) if crate::ip::is_private_ip(ip) => {}
                _ => return false,
            }
        }
        if let Some(mode) = &self.clash_mode {
            match ctx.clash_mode {
                Some(current) if current == mode => {}
                _ => return false,
            }
        }
        if let Some(auth_users) = &self.auth_users {
            match ctx.auth_user {
                Some(user) if auth_users.iter().any(|u| u == user) => {}
                _ => return false,
            }
        }
        if !self.rule_sets.is_empty() {
            let Some(store) = ctx.rule_sets else {
                return false;
            };
            let matched = self.rule_sets.iter().any(|tag| {
                let Some(set) = store.get_set(tag) else {
                    return false;
                };
                if self.rule_set_ip_cidr_match_source {
                    if let (Some(ip), Some(ip_set)) = (ctx.source_ip, set.ip_matcher()) {
                        if ip_set.matches(ip) {
                            return true;
                        }
                    }
                }
                set.matches(ctx)
            });
            if !matched {
                return false;
            }
        }
        true
    }
}

impl CompiledRule {
    pub fn matches(&self, ctx: &MatchContext<'_>) -> bool {
        let matched = self.matcher.matches(ctx);
        if self.invert {
            !matched
        } else {
            matched
        }
    }
}

/// Compiles a configuration rule into a matcher. Referenced rule sets are validated during
/// configuration loading; missing sets simply never match at runtime.
pub fn compile_rule(
    rule: &anovex_option::rule::Rule,
    kind: RuleKind,
    index: usize,
    store: &dyn RuleSetStore,
) -> Result<CompiledRule, RuleError> {
    let matcher = compile_matcher(rule, kind, store)?;
    let action = compile_action(rule, kind)?;
    Ok(CompiledRule {
        matcher,
        invert: rule.invert,
        action,
        index,
    })
}

fn compile_matcher(
    rule: &anovex_option::rule::Rule,
    kind: RuleKind,
    store: &dyn RuleSetStore,
) -> Result<Matcher, RuleError> {
    if rule.is_logical() {
        let mode = rule.mode.as_deref().unwrap_or("and");
        let nested = rule
            .rules
            .as_deref()
            .ok_or_else(|| RuleError::Invalid("logical rule requires nested rules".into()))?;
        if nested.is_empty() {
            return Err(RuleError::Invalid(
                "logical rule requires nested rules".into(),
            ));
        }
        let mut children = Vec::with_capacity(nested.len());
        for child in nested.iter() {
            children.push(compile_matcher(child, kind, store)?);
        }
        return Ok(match mode {
            "or" => Matcher::Or(children),
            _ => Matcher::And(children),
        });
    }
    if !rule.rule_type.is_empty() && rule.rule_type != "default" {
        return Err(RuleError::Invalid(format!(
            "unknown rule type `{}`",
            rule.rule_type
        )));
    }
    let domains = DomainMatcher::build(
        rule.domain.as_deref().unwrap_or_default(),
        rule.domain_suffix.as_deref().unwrap_or_default(),
        rule.domain_keyword.as_deref().unwrap_or_default(),
        rule.domain_regex.as_deref().unwrap_or_default(),
    )
    .map_err(RuleError::Invalid)?;

    let ip_cidr = IpMatcher::build(rule.ip_cidr.as_deref().unwrap_or_default())
        .map_err(RuleError::Invalid)?;
    let source_ip_cidr = IpMatcher::build(rule.source_ip_cidr.as_deref().unwrap_or_default())
        .map_err(RuleError::Invalid)?;
    let ports = PortSet::build(
        rule.port.as_deref().unwrap_or_default(),
        rule.port_range.as_deref().unwrap_or_default(),
    )
    .map_err(RuleError::Invalid)?;
    let source_ports = PortSet::build(
        rule.source_port.as_deref().unwrap_or_default(),
        rule.source_port_range.as_deref().unwrap_or_default(),
    )
    .map_err(RuleError::Invalid)?;

    let mut process_path_regex = Vec::new();
    for pattern in rule.process_path_regex.as_deref().unwrap_or_default() {
        process_path_regex.push(
            Regex::new(pattern)
                .map_err(|e| RuleError::Invalid(format!("invalid regex `{pattern}`: {e}")))?,
        );
    }

    if let Some(types) = rule.query_type.as_deref() {
        for t in types {
            // Validate early so a bad record type fails at load time.
            if t.trim().is_empty() {
                return Err(RuleError::Invalid("empty query_type".into()));
            }
        }
    }

    let query_types = rule.query_type.as_deref().map(|types| {
        types
            .iter()
            .filter_map(|t| crate::query_type_code(t))
            .collect::<Vec<u16>>()
    });

    if let Some(tags) = rule.rule_set.as_deref() {
        for tag in tags {
            if store.get_set(tag).is_none() {
                // Not fatal: rule sets may be downloaded asynchronously after startup.
                tracing::debug!(
                    rule_set = tag,
                    "rule set not loaded yet; rule will not match until it is"
                );
            }
        }
    }

    let has_condition = !domains.is_empty()
        || !ip_cidr.is_empty()
        || !source_ip_cidr.is_empty()
        || !ports.is_empty()
        || !source_ports.is_empty()
        || rule.inbound.is_some()
        || rule.network.is_some()
        || rule.protocol.is_some()
        || rule.process_name.is_some()
        || rule.process_path.is_some()
        || !process_path_regex.is_empty()
        || rule.user.is_some()
        || rule.user_id.is_some()
        || rule.query_type.is_some()
        || rule.ip_version.is_some()
        || rule.ip_is_private
        || rule.source_ip_is_private
        || rule.rule_set.is_some()
        || rule.geoip.is_some()
        || rule.geosite.is_some()
        || rule.source_geoip.is_some()
        || rule.clash_mode.is_some()
        || rule.auth_user.is_some();

    if !has_condition {
        return Err(RuleError::Invalid(
            "rule requires at least one match condition".into(),
        ));
    }

    if rule.package_name.is_some() || rule.package_name_regex.is_some() {
        return Err(RuleError::Unsupported(
            "package name matching is Android-only".into(),
        ));
    }
    if rule.wifi_ssid.is_some() || rule.wifi_bssid.is_some() || rule.network_type.is_some() {
        return Err(RuleError::Unsupported(
            "Wi-Fi/network type matching is not available".into(),
        ));
    }
    if rule.network_is_expensive || rule.network_is_constrained {
        return Err(RuleError::Unsupported(
            "network cost matching is not available".into(),
        ));
    }
    if kind == RuleKind::Dns && rule.protocol.is_some() {
        return Err(RuleError::Invalid(
            "protocol matching is not valid in DNS rules".into(),
        ));
    }

    Ok(Matcher::Fields(Box::new(FieldMatcher {
        domains,
        ip_cidr,
        source_ip_cidr,
        ports,
        source_ports,
        inbounds: rule.inbound.as_deref().map(|v| v.iter().cloned().collect()),
        networks: rule.network.clone(),
        protocols: rule.protocol.clone(),
        process_names: rule
            .process_name
            .as_deref()
            .map(|v| v.iter().cloned().collect()),
        process_paths: rule
            .process_path
            .as_deref()
            .map(|v| v.iter().cloned().collect()),
        process_path_regex,
        users: rule.user.as_deref().map(|v| v.iter().cloned().collect()),
        user_ids: rule.user_id.clone(),
        query_types,
        ip_version: rule.ip_version.map(|v| v as u8),
        ip_is_private: rule.ip_is_private,
        source_ip_is_private: rule.source_ip_is_private,
        rule_sets: rule.rule_set.clone().unwrap_or_default(),
        rule_set_ip_cidr_match_source: rule.rule_set_ip_cidr_match_source,
        geoips: normalize_geo_tags(rule.geoip.as_deref()),
        geosites: normalize_geo_tags(rule.geosite.as_deref()),
        source_geoips: normalize_geo_tags(rule.source_geoip.as_deref()),
        clash_mode: rule.clash_mode.clone(),
        auth_users: rule.auth_user.clone(),
        has_condition,
    })))
}

fn compile_action(
    rule: &anovex_option::rule::Rule,
    kind: RuleKind,
) -> Result<RuleAction, RuleError> {
    let action = rule.action.as_deref().unwrap_or("");
    match kind {
        RuleKind::Dns => {
            if let Some(server) = &rule.server {
                return Ok(RuleAction::DnsServer {
                    server: server.clone(),
                    disable_cache: rule.disable_cache,
                });
            }
            match action {
                "reject" => Ok(RuleAction::DnsReject),
                "predefined" => Ok(RuleAction::DnsPredefined),
                "" => Ok(RuleAction::NoAction),
                other => Err(RuleError::Invalid(format!(
                    "action `{other}` is not valid for DNS rules"
                ))),
            }
        }
        RuleKind::Route => match action {
            "route" | "" if rule.outbound.is_some() => Ok(RuleAction::Route {
                outbound: rule.outbound.clone().unwrap_or_default(),
                override_address: rule.override_address.clone(),
                override_port: rule.override_port,
            }),
            "reject" => Ok(RuleAction::Reject {
                method: rule
                    .reject_method
                    .clone()
                    .unwrap_or_else(|| "default".into()),
            }),
            "hijack-dns" => Ok(RuleAction::HijackDns),
            "sniff" => Ok(RuleAction::Sniff),
            "resolve" => Ok(RuleAction::Resolve),
            "bypass" => Ok(RuleAction::Bypass),
            "" => Ok(RuleAction::NoAction),
            other => Err(RuleError::Invalid(format!("unknown action `{other}`"))),
        },
    }
}
