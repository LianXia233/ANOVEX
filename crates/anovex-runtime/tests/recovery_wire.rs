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

    // SwitchDnsServer has no live implementation, so the report must NOT be counted as recovered.
    let outcome = engine.report("dns-server", FailureKind::DnsTimeout).await;
    match outcome {
        RecoveryOutcome::Exhausted { attempts, .. } => assert_eq!(attempts, 1),
        other => panic!("expected Exhausted, got {other:?}"),
    }
    let events = engine.events(10);
    assert_eq!(events.len(), 1);
    assert!(
        !events[0].success,
        "unsupported action must not be recorded as success"
    );

    // Breaker threshold is 1 consecutive failure, so the next report is refused until cooldown.
    let second = engine.report("dns-server", FailureKind::DnsTimeout).await;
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
