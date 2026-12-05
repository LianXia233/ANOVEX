//! Verifies that the recovery engine is really bound to runtime components and that unsupported
//! repairs are reported as failures instead of being counted as recoveries.

use std::time::Duration;

use anovex_option::Config;
use anovex_recovery::{FailureKind, RecoveryOutcome};
use anovex_runtime::Runtime;

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn config(dns_port: u16, recovery: &str) -> String {
    format!(
        r#"
[log]
level = "warn"

[dns]
listen = "127.0.0.1"
listen_port = {dns_port}
cache_capacity = 128

[[dns.servers]]
tag = "dns-direct"
address = "223.5.5.5"

[[inbounds]]
tag = "socks-in"
type = "socks"
listen = "127.0.0.1"
listen_port = {in_port}

[[outbounds]]
tag = "direct"
type = "direct"

[route]
final = "direct"

[recovery]
{recovery}
"#,
        in_port = free_port()
    )
}

#[tokio::test]
async fn recovery_engine_is_wired_and_honest() {
    let text = config(
        free_port(),
        "enabled = true\nmax_retries = 1\nretry_interval = 1\nmax_backoff = 1\ncooldown = 1\nbreaker_threshold = 1",
    );
    let config = Config::parse_str(&text).expect("config parses");
    let runtime = Runtime::start(&config).await.expect("runtime starts");

    let engine = runtime.recovery().expect("recovery engine built").clone();
    assert!(runtime.dns_server().is_some());

    // SwitchDnsServer is wired to the live DNS engine: the first DNS failure must really move
    // the preferred upstream (the runtime injects a built-in fallback upstream, so an alternative
    // always exists) and the action must be verified, not merely reported as attempted.
    let outcome = engine.report("dns-server", FailureKind::DnsTimeout).await;
    match &outcome {
        RecoveryOutcome::Recovered {
            action: anovex_recovery::RecoveryAction::SwitchDnsServer { to: None, .. },
            attempts: 1,
        } => {}
        other => panic!("expected live SwitchDnsServer recovery, got {other:?}"),
    }
    let preferred = runtime
        .dns_engine()
        .expect("dns engine built")
        .preferred_server();
    assert!(
        preferred.is_some(),
        "successful DNS recovery must leave a preferred upstream selected"
    );
    let events = engine.events(10);
    assert_eq!(events.len(), 1);
    assert!(events[0].success, "live switch must be recorded as success");

    // Unsupported platform repairs must still fail honestly instead of being counted as a
    // recovery, and the breaker (threshold 1) must open on that failure.
    let unsupported = engine.report("tun0", FailureKind::RouteLost).await;
    match unsupported {
        RecoveryOutcome::Exhausted { attempts, .. } => assert_eq!(attempts, 1),
        other => panic!("expected Exhausted for unsupported action, got {other:?}"),
    }
    let second = engine.report("tun0", FailureKind::RouteLost).await;
    assert!(
        matches!(second, RecoveryOutcome::CircuitOpen { .. }),
        "breaker must open after threshold, got {second:?}"
    );
    runtime.shutdown();
    runtime.wait().await;
}

#[tokio::test]
async fn recovery_disabled_builds_no_engine() {
    let text = config(free_port(), "enabled = false");
    let config = Config::parse_str(&text).expect("config parses");
    let runtime = Runtime::start(&config).await.expect("runtime starts");
    assert!(runtime.recovery().is_none());
    runtime.shutdown();
    tokio::time::sleep(Duration::from_millis(50)).await;
    runtime.wait().await;
}
