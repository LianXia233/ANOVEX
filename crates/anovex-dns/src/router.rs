//! DNS routing: selects the upstream (or FakeIP / reject) for a query using compiled rules.

use std::collections::HashMap;
use std::sync::Arc;

use anovex_match::{CompiledRule, GeoDatabase, MatchContext, RuleAction, RuleKind, RuleSetTable};

use crate::client::Exchange;
use crate::fakeip::FakeIpPool;
use crate::hosts::Hosts;
use crate::message::Message;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Strategy {
    #[default]
    PreferIpv4,
    PreferIpv6,
    Ipv4Only,
    Ipv6Only,
}

impl Strategy {
    pub fn parse(input: &str) -> Option<Strategy> {
        match input.trim() {
            "prefer_ipv4" => Some(Strategy::PreferIpv4),
            "prefer_ipv6" => Some(Strategy::PreferIpv6),
            "ipv4_only" => Some(Strategy::Ipv4Only),
            "ipv6_only" => Some(Strategy::Ipv6Only),
            _ => None,
        }
    }

    pub fn allow_ipv4(self) -> bool {
        !matches!(self, Strategy::Ipv6Only)
    }

    pub fn allow_ipv6(self) -> bool {
        !matches!(self, Strategy::Ipv4Only)
    }

    pub fn prefer_ipv6(self) -> bool {
        matches!(self, Strategy::PreferIpv6 | Strategy::Ipv6Only)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DnsTarget {
    Server(String),
    FakeIp,
    Hosts,
    Reject,
}

#[derive(Debug, Clone, Default)]
pub struct DnsQueryMeta<'a> {
    pub domain: Option<&'a str>,
    pub source_ip: Option<std::net::IpAddr>,
    pub source_port: Option<u16>,
    pub inbound: Option<&'a str>,
    pub network: Option<&'a str>,
    pub query_type: Option<u16>,
}

pub struct DnsRouter {
    rules: Vec<CompiledRule>,
    default_server: Option<String>,
    servers: HashMap<String, Arc<dyn Exchange>>,
    fakeip: Option<Arc<FakeIpPool>>,
    hosts: Arc<Hosts>,
    strategy: Strategy,
    rule_sets: Arc<RuleSetTable>,
    /// Optional legacy geoip.dat / geosite.dat database. When present, DNS rules
    /// may use `geosite:` / `geoip:` matchers for domestic/foreign split DNS.
    geo: Option<Arc<GeoDatabase>>,
}

impl std::fmt::Debug for DnsRouter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DnsRouter")
            .field("rules", &self.rules.len())
            .field("servers", &self.servers.keys().collect::<Vec<_>>())
            .field("strategy", &self.strategy)
            .finish()
    }
}

impl DnsRouter {
    pub fn new(
        rules: Vec<CompiledRule>,
        default_server: Option<String>,
        servers: HashMap<String, Arc<dyn Exchange>>,
        fakeip: Option<Arc<FakeIpPool>>,
        hosts: Arc<Hosts>,
        strategy: Strategy,
        rule_sets: Arc<RuleSetTable>,
    ) -> Self {
        Self {
            rules,
            default_server,
            servers,
            fakeip,
            hosts,
            strategy,
            rule_sets,
            geo: None,
        }
    }

    /// Attaches a geo database so DNS rules can use `geosite:` / `geoip:` matchers.
    /// The runtime builds this from the configured `route.geoip` / `route.geosite`
    /// dat paths and shares it with the route router.
    pub fn with_geo(mut self, geo: Arc<GeoDatabase>) -> Self {
        self.geo = Some(geo);
        self
    }

    pub fn strategy(&self) -> Strategy {
        self.strategy
    }

    pub fn server(&self, tag: &str) -> Option<Arc<dyn Exchange>> {
        self.servers.get(tag).cloned()
    }

    pub fn server_tags(&self) -> Vec<String> {
        self.servers.keys().cloned().collect()
    }

    pub fn hosts(&self) -> &Arc<Hosts> {
        &self.hosts
    }

    pub fn fakeip(&self) -> Option<&Arc<FakeIpPool>> {
        self.fakeip.as_ref()
    }

    pub fn route(&self, msg: &Message, meta: &DnsQueryMeta<'_>) -> DnsTarget {
        let question = msg.question();
        let domain = question.map(|q| q.name.to_string()).unwrap_or_default();
        let qtype = question.map(|q| q.qtype.code()).unwrap_or(0);
        let ctx = MatchContext {
            domain: if domain.is_empty() {
                None
            } else {
                Some(domain.as_str())
            },
            source_ip: meta.source_ip,
            source_port: meta.source_port,
            inbound: meta.inbound,
            network: meta.network.or(Some("udp")),
            query_type: Some(qtype),
            rule_sets: Some(self.rule_sets.as_ref()),
            geo: self.geo.as_deref(),
            ..Default::default()
        };
        for rule in &self.rules {
            if !rule.matches(&ctx) {
                continue;
            }
            match &rule.action {
                RuleAction::DnsServer { server, .. } => {
                    if server == "fakeip" {
                        if self.fakeip.is_some() {
                            return DnsTarget::FakeIp;
                        }
                        continue;
                    }
                    if server == "hosts" {
                        return DnsTarget::Hosts;
                    }
                    return DnsTarget::Server(server.clone());
                }
                RuleAction::DnsReject => return DnsTarget::Reject,
                _ => continue,
            }
        }
        match &self.default_server {
            Some(server) => {
                if server == "fakeip" && self.fakeip.is_some() {
                    DnsTarget::FakeIp
                } else if server == "hosts" {
                    DnsTarget::Hosts
                } else if self.servers.contains_key(server) {
                    DnsTarget::Server(server.clone())
                } else {
                    self.first_server()
                }
            }
            None => self.first_server(),
        }
    }

    fn first_server(&self) -> DnsTarget {
        let mut tags: Vec<&String> = self.servers.keys().collect();
        tags.sort();
        match tags.first() {
            Some(tag) => DnsTarget::Server((*tag).clone()),
            None => DnsTarget::Hosts,
        }
    }
}

pub fn compile_dns_rules(
    rules: &[anovex_option::rule::Rule],
    store: &anovex_match::RuleSetTable,
) -> Result<Vec<CompiledRule>, String> {
    let mut compiled = Vec::with_capacity(rules.len());
    for (idx, rule) in rules.iter().enumerate() {
        compiled.push(
            anovex_match::compile_rule(rule, RuleKind::Dns, idx, store)
                .map_err(|e| e.to_string())?,
        );
    }
    Ok(compiled)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Message, Name, RecordType};
    use anovex_option::rule::Rule;

    // Minimal protobuf writers for a GeoSiteList with one category and domain entries.
    fn put_varint(mut n: u64, out: &mut Vec<u8>) {
        while n >= 0x80 {
            out.push((n as u8) | 0x80);
            n >>= 7;
        }
        out.push(n as u8);
    }
    fn field_varint(field: u32, value: u64, out: &mut Vec<u8>) {
        put_varint((field as u64) << 3, out); // wire type 0
        put_varint(value, out);
    }
    fn field_bytes(field: u32, value: &[u8], out: &mut Vec<u8>) {
        put_varint(((field as u64) << 3) | 2, out);
        put_varint(value.len() as u64, out);
        out.extend_from_slice(value);
    }
    fn geosite_dat(category: &str, domains: &[&str]) -> Vec<u8> {
        let mut site = Vec::new();
        field_bytes(1, category.as_bytes(), &mut site);
        for d in domains {
            let mut obj = Vec::new();
            field_varint(1, 2, &mut obj); // DomainType.Domain (suffix)
            field_bytes(2, d.as_bytes(), &mut obj);
            field_bytes(2, &obj, &mut site);
        }
        let mut list = Vec::new();
        field_bytes(1, &site, &mut list);
        list
    }

    #[test]
    fn geo_aware_dns_rule_splits_domestic_and_foreign() {
        let path = std::env::temp_dir().join(format!("anovex-dns-geo-{}.dat", std::process::id()));
        std::fs::write(&path, geosite_dat("cn", &["baidu.com"])).unwrap();
        let geo = Arc::new(GeoDatabase::from_paths(None, Some(path.to_str().unwrap())).unwrap());
        std::fs::remove_file(&path).unwrap();

        let rule = Rule {
            geosite: Some(vec!["geosite:cn".into()]),
            server: Some("cn-ns".into()),
            ..Rule::default()
        };
        let store = Arc::new(RuleSetTable::new());
        let rules = compile_dns_rules(&[rule], &store).unwrap();

        let servers: HashMap<String, Arc<dyn Exchange>> = HashMap::new();
        // Empty server maps are fine: route() only inspects tags for selection.
        let router = DnsRouter::new(
            rules,
            Some("global-ns".into()),
            servers,
            None,
            Arc::new(Hosts::new()),
            Strategy::PreferIpv4,
            store,
        )
        .with_geo(geo);

        let meta = DnsQueryMeta::default();
        let cn = Message::new_query(1, Name::parse("www.baidu.com").unwrap(), RecordType::A);
        assert_eq!(router.route(&cn, &meta), DnsTarget::Server("cn-ns".into()));
        let foreign = Message::new_query(2, Name::parse("www.google.com").unwrap(), RecordType::A);
        assert_ne!(
            router.route(&foreign, &meta),
            DnsTarget::Server("cn-ns".into())
        );
    }
}
