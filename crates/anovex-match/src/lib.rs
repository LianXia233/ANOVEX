//! Matching engine shared by routing and DNS: compiled rules, rule sets and context.

pub mod domain;
pub mod geo;
pub mod ip;
pub mod port;
pub mod rule;
pub mod ruleset;
pub mod srs;

use std::net::IpAddr;
use std::sync::Arc;

pub use domain::DomainMatcher;
pub use geo::{GeoDatabase, GeoError};
pub use ip::IpMatcher;
pub use port::PortSet;
pub use rule::{
    compile_rule, CompiledRule, FieldMatcher, Matcher, RuleAction, RuleError, RuleKind,
};
pub use ruleset::{parse_source, CompiledRuleSet, RuleSetError, RuleSetLoader, RuleSetTable};

/// Everything a rule can inspect about a connection or DNS query.
#[derive(Default, Clone)]
pub struct MatchContext<'a> {
    pub domain: Option<&'a str>,
    pub dest_ip: Option<IpAddr>,
    pub dest_port: Option<u16>,
    pub source_ip: Option<IpAddr>,
    pub source_port: Option<u16>,
    pub inbound: Option<&'a str>,
    pub network: Option<&'a str>,
    pub protocol: Option<&'a str>,
    pub user: Option<&'a str>,
    pub auth_user: Option<&'a str>,
    pub process_name: Option<&'a str>,
    pub process_path: Option<&'a str>,
    /// Real UID of the process that owns the connection (from `/proc/<pid>/status`).
    pub user_id: Option<u32>,
    pub query_type: Option<u16>,
    pub clash_mode: Option<&'a str>,
    pub rule_sets: Option<&'a dyn RuleSetStore>,
    /// Legacy geoip.dat / geosite.dat databases, injected by the router at match time.
    pub geo: Option<&'a GeoDatabase>,
}

impl std::fmt::Debug for MatchContext<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MatchContext")
            .field("domain", &self.domain)
            .field("dest_ip", &self.dest_ip)
            .field("dest_port", &self.dest_port)
            .field("source_ip", &self.source_ip)
            .field("inbound", &self.inbound)
            .field("network", &self.network)
            .field("protocol", &self.protocol)
            .finish()
    }
}

pub trait RuleSetStore: Send + Sync {
    fn get_set(&self, tag: &str) -> Option<Arc<CompiledRuleSet>>;
}

impl RuleSetStore for RuleSetTable {
    fn get_set(&self, tag: &str) -> Option<Arc<CompiledRuleSet>> {
        self.get(tag)
    }
}

/// Compiles a list of configuration rules into a rule set (used for `type = "inline"`).
pub fn compile_rule_set(
    tag: &str,
    rules: &[anovex_option::rule::Rule],
    store: &dyn RuleSetStore,
) -> Result<CompiledRuleSet, RuleSetError> {
    let mut compiled = Vec::with_capacity(rules.len());
    let mut exact = Vec::new();
    let mut suffix = Vec::new();
    let mut keyword = Vec::new();
    let mut regex = Vec::new();
    let mut cidrs = Vec::new();
    for (idx, rule) in rules.iter().enumerate() {
        exact.extend(rule.domain.clone().unwrap_or_default());
        suffix.extend(rule.domain_suffix.clone().unwrap_or_default());
        keyword.extend(rule.domain_keyword.clone().unwrap_or_default());
        regex.extend(rule.domain_regex.clone().unwrap_or_default());
        cidrs.extend(rule.ip_cidr.clone().unwrap_or_default());
        let compiled_rule =
            compile_rule(rule, RuleKind::Route, idx, store).map_err(|e| RuleSetError::Invalid {
                tag: tag.to_string(),
                message: e.to_string(),
            })?;
        compiled.push(compiled_rule);
    }
    let domains = DomainMatcher::build(&exact, &suffix, &keyword, &regex).map_err(|e| {
        RuleSetError::Invalid {
            tag: tag.to_string(),
            message: e,
        }
    })?;
    let ips = IpMatcher::build(&cidrs).map_err(|e| RuleSetError::Invalid {
        tag: tag.to_string(),
        message: e,
    })?;
    Ok(CompiledRuleSet {
        tag: tag.to_string(),
        domains,
        ips,
        rules: compiled,
    })
}

/// Maps a DNS record type name to its numeric code (used by `query_type` rules).
pub fn query_type_code(input: &str) -> Option<u16> {
    let upper = input.trim().to_ascii_uppercase();
    Some(match upper.as_str() {
        "A" => 1,
        "NS" => 2,
        "CNAME" => 5,
        "SOA" => 6,
        "PTR" => 12,
        "MX" => 15,
        "TXT" => 16,
        "AAAA" => 28,
        "SRV" => 33,
        "OPT" => 41,
        "DS" => 43,
        "RRSIG" => 46,
        "NSEC" => 47,
        "DNSKEY" => 48,
        "SVCB" => 64,
        "HTTPS" => 65,
        "ANY" => 255,
        "CAA" => 257,
        other => other
            .strip_prefix("TYPE")
            .unwrap_or(other)
            .parse::<u16>()
            .ok()?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use anovex_option::rule::Rule;

    fn ctx<'a>(domain: &'a str, sets: &'a dyn RuleSetStore) -> MatchContext<'a> {
        MatchContext {
            domain: Some(domain),
            rule_sets: Some(sets),
            ..Default::default()
        }
    }

    #[test]
    fn logical_rules() {
        let store = RuleSetTable::new();
        let sub1 = Rule {
            domain_suffix: Some(vec!["example.com".into()]),
            ..Rule::default()
        };
        let sub2 = Rule {
            port: Some(vec![443]),
            ..Rule::default()
        };
        let logical = Rule {
            rule_type: "logical".into(),
            mode: Some("and".into()),
            rules: Some(vec![sub1, sub2]),
            action: Some("reject".into()),
            ..Rule::default()
        };
        let compiled = compile_rule(&logical, RuleKind::Route, 0, &store).unwrap();
        let mut c = MatchContext {
            domain: Some("a.example.com"),
            dest_port: Some(443),
            ..Default::default()
        };
        assert!(compiled.matches(&c));
        c.dest_port = Some(80);
        assert!(!compiled.matches(&c));
    }

    #[test]
    fn zone_suffix_rule_compiles() {
        let store = RuleSetTable::new();
        let rule = Rule {
            domain_suffix: Some(vec![".ads.net".into()]),
            outbound: Some("block".into()),
            action: Some("route".into()),
            ..Rule::default()
        };
        let compiled = compile_rule(&rule, RuleKind::Route, 0, &store).unwrap();
        assert!(compiled.matches(&ctx("x.ads.net", &store)));
        assert!(!compiled.matches(&ctx("ads.net.evil.com", &store)));
    }

    #[test]
    fn query_type_code_table() {
        assert_eq!(query_type_code("AAAA"), Some(28));
        assert_eq!(query_type_code("TYPE99"), Some(99));
        assert_eq!(query_type_code("bogus"), None);
    }

    #[test]
    fn user_id_rule_matches() {
        let store = RuleSetTable::new();
        let rule = Rule {
            user_id: Some(vec![1000]),
            outbound: Some("block".into()),
            action: Some("route".into()),
            ..Rule::default()
        };
        let compiled = compile_rule(&rule, RuleKind::Route, 0, &store).unwrap();
        let mut c = MatchContext {
            user_id: Some(1000),
            ..ctx("example.com", &store)
        };
        assert!(compiled.matches(&c));
        c.user_id = Some(1001);
        assert!(!compiled.matches(&c));
        c.user_id = None;
        assert!(!compiled.matches(&c));
    }

    #[test]
    fn process_rule_matches_name_and_path() {
        let store = RuleSetTable::new();
        let rule = Rule {
            process_name: Some(vec!["curl".into()]),
            outbound: Some("block".into()),
            action: Some("route".into()),
            ..Rule::default()
        };
        let compiled = compile_rule(&rule, RuleKind::Route, 0, &store).unwrap();
        let mut c = MatchContext {
            process_name: Some("curl"),
            process_path: Some("/usr/bin/curl"),
            ..ctx("example.com", &store)
        };
        assert!(compiled.matches(&c));
        c.process_name = Some("wget");
        assert!(!compiled.matches(&c));
    }
}
