//! Verifies that Router::select emits a real, human-readable access log line
//! through `tracing` at INFO level, so the WebUI log page shows which rule /
//! outbound allowed each connection instead of only startup messages.

use std::sync::{Arc, Mutex};

use anovex_match::ruleset::RuleSetTable;
use anovex_route::outbound::{Outbound, OutboundError, OutboundKind, OutboundTarget};
use anovex_route::router::{RouteContext, RouterBuilder};
use async_trait::async_trait;
use tracing_subscriber::layer::{Context as LayerContext, SubscriberExt};
use tracing_subscriber::util::SubscriberInitExt;
use tracing_subscriber::Layer;

struct MockOutbound;

#[async_trait]
impl Outbound for MockOutbound {
    fn tag(&self) -> &str {
        "proxy-node"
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

#[derive(Default)]
struct Capture {
    lines: Arc<Mutex<Vec<(String, String)>>>,
}

impl<S> Layer<S> for Capture
where
    S: tracing::Subscriber,
{
    fn on_event(&self, event: &tracing::Event<'_>, _ctx: LayerContext<'_, S>) {
        struct V {
            msg: String,
        }
        impl tracing::field::Visit for V {
            fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
                if field.name() == "message" {
                    self.msg = format!("{value:?}");
                }
            }
        }
        let mut v = V { msg: String::new() };
        event.record(&mut v);
        if !v.msg.is_empty() {
            self.lines
                .lock()
                .unwrap()
                .push((event.metadata().target().to_string(), v.msg));
        }
    }
}

#[test]
fn select_emits_access_log_for_default_outbound() {
    let capture = Capture::default();
    let sink = Arc::clone(&capture.lines);
    let _guard = tracing_subscriber::registry()
        .with(capture)
        .with(tracing_subscriber::filter::LevelFilter::INFO)
        .set_default();

    let router = RouterBuilder::new(Arc::new(RuleSetTable::new()))
        .default_outbound("proxy-node")
        .add_outbound(Arc::new(MockOutbound))
        .build()
        .expect("router builds");

    let dest = "8.8.8.8:443".parse().unwrap();
    let ctx = RouteContext {
        domain: Some("www.google.com"),
        dest: Some(dest),
        network: "tcp",
        ..Default::default()
    };
    let decision = router.select(&ctx);
    assert!(matches!(
        decision,
        anovex_route::router::RouteDecision::Outbound(_)
    ));

    let lines = sink.lock().unwrap();
    let access: Vec<_> = lines
        .iter()
        .filter(|(target, msg)| {
            target == "anovex_route::access" && msg.starts_with("[allow]")
        })
        .collect();
    assert!(
        !access.is_empty(),
        "expected an INFO access log line, got: {:?}",
        lines
    );
    let msg = &access[0].1;
    assert!(msg.contains("www.google.com"), "domain missing: {msg}");
    assert!(msg.contains("proxy-node"), "outbound missing: {msg}");
    assert!(msg.contains("default"), "default marker missing: {msg}");
}
