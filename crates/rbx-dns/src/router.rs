//! DNS routing: selects the upstream (or FakeIP / reject) for a query using compiled rules.

use std::collections::HashMap;
use std::sync::Arc;

use rbx_match::{CompiledRule, MatchContext, RuleAction, RuleKind, RuleSetTable};

use crate::client::Exchange;
use crate::fakeip::FakeIpPool;
use crate::hosts::Hosts;
use crate::message::Message;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Strategy {
    PreferIpv4,
    PreferIpv6,
    Ipv4Only,
    Ipv6Only,
}

impl Default for Strategy {
    fn default() -> Self {
        Strategy::PreferIpv4
    }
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
        }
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
    rules: &[rbx_option::rule::Rule],
    store: &rbx_match::RuleSetTable,
) -> Result<Vec<CompiledRule>, String> {
    let mut compiled = Vec::with_capacity(rules.len());
    for (idx, rule) in rules.iter().enumerate() {
        compiled.push(
            rbx_match::compile_rule(rule, RuleKind::Dns, idx, store).map_err(|e| e.to_string())?,
        );
    }
    Ok(compiled)
}
