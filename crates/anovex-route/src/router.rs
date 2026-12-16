//! Router: compiles option rules and picks an outbound per connection.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use anovex_match::rule::{compile_rule, CompiledRule, RuleAction, RuleKind};
use anovex_match::ruleset::RuleSetTable;
use anovex_match::GeoDatabase;
use anovex_match::MatchContext;
use anovex_match::RuleSetStore;
use anovex_option::rule::Rule;
use parking_lot::RwLock;

use crate::outbound::{Outbound, OutboundError};

#[derive(Debug, Clone, Default)]
pub struct RouteContext<'a> {
    pub domain: Option<&'a str>,
    pub dest: Option<SocketAddr>,
    pub source: Option<SocketAddr>,
    pub inbound: Option<&'a str>,
    pub network: &'a str,
    pub protocol: Option<&'a str>,
    pub user: Option<&'a str>,
    pub auth_user: Option<&'a str>,
    pub process_name: Option<&'a str>,
    pub process_path: Option<&'a str>,
    pub user_id: Option<u32>,
    /// Optional reference to the shared geo database; when absent geo rules do not match.
    pub geo: Option<&'a GeoDatabase>,
}

impl<'a> RouteContext<'a> {
    pub fn match_context(&self, store: &'a dyn RuleSetStore) -> MatchContext<'a> {
        MatchContext {
            domain: self.domain,
            dest_ip: self.dest.map(|d| d.ip()),
            dest_port: self.dest.map(|d| d.port()),
            source_ip: self.source.map(|s| s.ip()),
            source_port: self.source.map(|s| s.port()),
            inbound: self.inbound,
            network: Some(self.network),
            protocol: self.protocol,
            user: self.user,
            auth_user: self.auth_user,
            process_name: self.process_name,
            process_path: self.process_path,
            user_id: self.user_id,
            query_type: None,
            clash_mode: None,
            rule_sets: Some(store),
            geo: self.geo,
        }
    }
}

pub enum RouteDecision {
    Outbound(Arc<dyn Outbound>),
    Reject {
        method: String,
    },
    /// No rule matched and no default outbound exists.
    NoRoute,
}

pub struct Router {
    rules: Vec<CompiledRule>,
    rule_sets: Arc<RuleSetTable>,
    geo: Arc<GeoDatabase>,
    default_outbound: RwLock<Option<String>>,
    outbounds: HashMap<String, Arc<dyn Outbound>>,
}

impl Router {
    pub fn outbound(&self, tag: &str) -> Option<Arc<dyn Outbound>> {
        self.outbounds.get(tag).cloned()
    }

    pub fn default_outbound(&self) -> Option<Arc<dyn Outbound>> {
        self.default_outbound
            .read()
            .as_ref()
            .and_then(|tag| self.outbounds.get(tag).cloned())
    }

    /// The tag currently used as the final/default outbound. Kept separate from
    /// `default_outbound()` so recovery actions can verify a live switch.
    pub fn default_outbound_tag(&self) -> Option<String> {
        self.default_outbound.read().clone()
    }

    /// Atomically switches the final/default outbound to a known tag. Returns an error without
    /// changing anything if the tag is unknown, so a failed recovery never reports success.
    pub fn set_default_outbound(&self, tag: &str) -> Result<(), RouteError> {
        if !self.outbounds.contains_key(tag) {
            return Err(RouteError::UnknownOutbound(tag.to_string()));
        }
        *self.default_outbound.write() = Some(tag.to_string());
        Ok(())
    }

    pub fn tags(&self) -> Vec<String> {
        self.outbounds.keys().cloned().collect()
    }

    pub fn rule_count(&self) -> usize {
        self.rules.len()
    }

    /// Evaluates rules in order; the first matching action wins.
    pub fn select(&self, ctx: &RouteContext<'_>) -> RouteDecision {
        let store: &dyn RuleSetStore = &*self.rule_sets;
        let mut mctx = ctx.match_context(store);
        if !self.geo.is_empty() {
            mctx.geo = Some(&self.geo);
        }
        // Human-readable target for the connection log shown in the WebUI.
        // Only `message` reaches the log ring buffer, so compose the whole
        // line here (domain/IP + matched rule + chosen outbound).
        let target = ctx
            .domain
            .map(str::to_string)
            .or_else(|| ctx.dest.map(|d| d.ip().to_string()))
            .unwrap_or_else(|| "-".to_string());
        for rule in &self.rules {
            if !rule.matches(&mctx) {
                continue;
            }
            match &rule.action {
                RuleAction::Route { outbound, .. } => {
                    if let Some(ob) = self.outbounds.get(outbound) {
                        // Access log: every allowed connection, with the exact
                        // rule and outbound that handled it. Mirrors flclash's
                        // connection log instead of hiding it at DEBUG level.
                        tracing::info!(
                            target: "anovex_route::access",
                            "[allow] {} -> {} (rule #{})", target, outbound, rule.index
                        );
                        return RouteDecision::Outbound(Arc::clone(ob));
                    }
                    tracing::warn!(
                        rule = rule.index,
                        outbound,
                        "rule references unknown outbound"
                    );
                }
                RuleAction::Reject { method } => {
                    tracing::info!(
                        target: "anovex_route::access",
                        "[reject] {} ({}, rule #{})", target, method, rule.index
                    );
                    return RouteDecision::Reject {
                        method: method.clone(),
                    };
                }
                RuleAction::Bypass => {
                    // sing-box `bypass` semantics: skip the remaining rules and go straight to
                    // the final/default outbound. Mapping it to Reject turned an allow rule into
                    // a block action.
                    tracing::info!(
                        target: "anovex_route::access",
                        "[bypass] {} (rule #{})", target, rule.index
                    );
                    break;
                }
                _ => continue,
            }
        }
        let default = self.default_outbound.read().clone();
        match default.as_ref().and_then(|tag| self.outbounds.get(tag)) {
            Some(ob) => {
                tracing::info!(
                    target: "anovex_route::access",
                    "[allow] {} -> {} (default)", target, ob.tag()
                );
                RouteDecision::Outbound(Arc::clone(ob))
            }
            None => RouteDecision::NoRoute,
        }
    }
}

pub struct RouterBuilder {
    rules: Vec<Rule>,
    rule_sets: Arc<RuleSetTable>,
    geo: Arc<GeoDatabase>,
    default_outbound: Option<String>,
    outbounds: HashMap<String, Arc<dyn Outbound>>,
}

impl RouterBuilder {
    pub fn new(rule_sets: Arc<RuleSetTable>) -> Self {
        Self {
            rules: Vec::new(),
            rule_sets,
            geo: Arc::new(GeoDatabase::new()),
            default_outbound: None,
            outbounds: HashMap::new(),
        }
    }

    /// Supplies the legacy geoip.dat / geosite.dat database for geo rules.
    pub fn geo(mut self, geo: Arc<GeoDatabase>) -> Self {
        self.geo = geo;
        self
    }

    pub fn rules(mut self, rules: Vec<Rule>) -> Self {
        self.rules = rules;
        self
    }

    pub fn default_outbound(mut self, tag: impl Into<String>) -> Self {
        self.default_outbound = Some(tag.into());
        self
    }

    pub fn add_outbound(mut self, outbound: Arc<dyn Outbound>) -> Self {
        self.outbounds.insert(outbound.tag().to_string(), outbound);
        self
    }

    pub fn add_outbounds(mut self, outbounds: Vec<Arc<dyn Outbound>>) -> Self {
        for outbound in outbounds {
            self.outbounds.insert(outbound.tag().to_string(), outbound);
        }
        self
    }

    pub fn has_outbound(&self, tag: &str) -> bool {
        self.outbounds.contains_key(tag)
    }

    pub fn build(self) -> Result<Router, RouteError> {
        let store: &dyn RuleSetStore = &*self.rule_sets;
        let mut compiled = Vec::with_capacity(self.rules.len());
        for (index, rule) in self.rules.iter().enumerate() {
            let compiled_rule = compile_rule(rule, RuleKind::Route, index, store)
                .map_err(|e| RouteError::Rule(e.to_string()))?;
            compiled.push(compiled_rule);
        }
        if let Some(tag) = &self.default_outbound {
            if !self.outbounds.contains_key(tag) {
                return Err(RouteError::UnknownOutbound(tag.clone()));
            }
        }
        for rule in &compiled {
            if let RuleAction::Route { outbound, .. } = &rule.action {
                if !self.outbounds.contains_key(outbound) {
                    return Err(RouteError::UnknownOutbound(outbound.clone()));
                }
            }
        }
        Ok(Router {
            rules: compiled,
            rule_sets: self.rule_sets,
            geo: self.geo,
            default_outbound: RwLock::new(self.default_outbound),
            outbounds: self.outbounds,
        })
    }
}

#[derive(Debug, thiserror::Error)]
pub enum RouteError {
    #[error("rule compilation failed: {0}")]
    Rule(String),
    #[error("unknown outbound `{0}` referenced by routing")]
    UnknownOutbound(String),
    #[error("outbound error: {0}")]
    Outbound(#[from] OutboundError),
}

/// Convenience helper used by inbounds: resolve the decision into a concrete outbound or an
/// explicit failure reason.
pub fn decision_outbound(decision: RouteDecision) -> Result<Arc<dyn Outbound>, OutboundError> {
    match decision {
        RouteDecision::Outbound(ob) => Ok(ob),
        RouteDecision::Reject { method } => {
            tracing::info!(method, "connection rejected by routing");
            Err(OutboundError::Blocked)
        }
        RouteDecision::NoRoute => Err(OutboundError::Invalid(
            "no outbound matched and no default".into(),
        )),
    }
}

/// Best-effort extraction of an IP from a route context destination.
pub fn dest_ip(ctx: &RouteContext<'_>) -> Option<IpAddr> {
    ctx.dest.map(|d| d.ip())
}
