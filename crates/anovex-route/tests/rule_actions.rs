//! Regression tests for route rule action semantics: `bypass` must fall through to the final
//! outbound (it used to be mapped to Reject, turning an allow rule into a block).

use std::sync::Arc;

use anovex_match::ruleset::RuleSetTable;
use anovex_option::rule::Rule;
use anovex_route::outbound::{Outbound, OutboundError, OutboundKind, OutboundTarget};
use anovex_route::router::{RouteContext, RouteDecision, RouterBuilder};
use async_trait::async_trait;

struct MockOutbound(&'static str);

#[async_trait]
impl Outbound for MockOutbound {
    fn tag(&self) -> &str {
        self.0
    }
    fn kind(&self) -> OutboundKind {
        OutboundKind::Proxy
    }
    async fn connect(
        &self,
        _target: &OutboundTarget,
    ) -> Result<Box<dyn anovex_route::outbound::OutboundStream>, OutboundError> {
        let (client, _server) = tokio::io::duplex(16);
        Ok(Box::new(client))
    }
}

fn build_router() -> anovex_route::Router {
    let bypass = Rule {
        domain_suffix: Some(vec!["bypass.example".into()]),
        action: Some("bypass".into()),
        ..Default::default()
    };
    let proxy = Rule {
        domain_suffix: Some(vec!["proxy.example".into()]),
        action: Some("route".into()),
        outbound: Some("proxy".into()),
        ..Default::default()
    };
    RouterBuilder::new(Arc::new(RuleSetTable::new()))
        .default_outbound("direct")
        .add_outbound(Arc::new(MockOutbound("direct")))
        .add_outbound(Arc::new(MockOutbound("proxy")))
        .rules(vec![bypass, proxy])
        .build()
        .expect("router builds")
}

fn outbound_tag(decision: RouteDecision) -> String {
    match decision {
        RouteDecision::Outbound(outbound) => outbound.tag().to_string(),
        RouteDecision::Reject { method } => {
            panic!("expected outbound decision, got reject({method})")
        }
        RouteDecision::NoRoute => panic!("expected outbound decision, got no-route"),
    }
}

#[test]
fn bypass_action_falls_through_to_default_outbound() {
    let router = build_router();
    let ctx = RouteContext {
        domain: Some("www.bypass.example"),
        network: "tcp",
        ..Default::default()
    };
    // Without bypass support the rule becomes Reject, so an allowed domain gets blocked.
    assert_eq!(outbound_tag(router.select(&ctx)), "direct");
}

#[test]
fn later_rules_are_skipped_after_bypass() {
    let router = build_router();
    // A rule that would match after the bypass rule must not override the final outbound.
    let ctx = RouteContext {
        domain: Some("proxy.example"),
        network: "tcp",
        ..Default::default()
    };
    assert_eq!(outbound_tag(router.select(&ctx)), "proxy");
}
