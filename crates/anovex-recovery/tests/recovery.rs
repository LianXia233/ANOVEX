use std::sync::Arc;
use std::time::Duration;

use anovex_recovery::action::{FailureKind, RecoveryAction, RecoveryHandler, StaticHandler};
use anovex_recovery::engine::{BackoffStrategy, RecoveryConfig, RecoveryEngine, RecoveryOutcome};

fn config() -> RecoveryConfig {
    RecoveryConfig {
        enabled: true,
        max_retries: 3,
        retry_interval: Duration::from_millis(10),
        strategy: BackoffStrategy::Exponential,
        max_backoff: Duration::from_millis(100),
        breaker_threshold: 2,
        breaker_cooldown: Duration::from_millis(50),
    }
}

#[tokio::test]
async fn successful_action_resets_state() {
    let handler = Arc::new(StaticHandler::new());
    let engine = RecoveryEngine::new(config(), handler.clone());
    let outcome = engine.report("dns-1", FailureKind::DnsTimeout).await;
    match outcome {
        RecoveryOutcome::Recovered { action, attempts } => {
            assert_eq!(attempts, 1);
            assert!(matches!(action, RecoveryAction::SwitchDnsServer { .. }));
        }
        other => panic!("unexpected: {other:?}"),
    }
    assert_eq!(handler.executed().len(), 1);
    assert_eq!(engine.stats().successes, 1);

    // Healthy again: attempt count is reset.
    engine.mark_healthy("dns-1");
    assert_eq!(engine.stats().open_breakers, 0);
}

#[tokio::test]
async fn backoff_is_exponential_and_capped() {
    let engine = RecoveryEngine::new(
        config(),
        Arc::new(StaticHandler::failing(vec![RecoveryAction::ReapplyRoutes])),
    );
    assert_eq!(engine.backoff(1), Duration::from_millis(10));
    assert_eq!(engine.backoff(2), Duration::from_millis(20));
    assert_eq!(engine.backoff(3), Duration::from_millis(40));
    assert_eq!(
        engine.backoff(10),
        Duration::from_millis(100),
        "capped at max_backoff"
    );
}

#[tokio::test]
async fn failed_recovery_backs_off_then_opens_breaker() {
    let handler = Arc::new(StaticHandler::failing(vec![RecoveryAction::ReapplyRoutes]));
    let engine = RecoveryEngine::new(config(), handler);
    let first = engine.report("eth0", FailureKind::RouteLost).await;
    match first {
        RecoveryOutcome::Deferred { retry_after } => assert!(retry_after > Duration::ZERO),
        other => panic!("unexpected: {other:?}"),
    }
    // Second failure: breaker threshold (2) reached.
    tokio::time::sleep(Duration::from_millis(15)).await;
    let second = engine.report("eth0", FailureKind::RouteLost).await;
    assert!(
        matches!(second, RecoveryOutcome::Exhausted { .. }),
        "got {second:?}"
    );

    // Breaker gate rejects immediate retries.
    let third = engine.report("eth0", FailureKind::RouteLost).await;
    assert!(
        matches!(third, RecoveryOutcome::CircuitOpen { .. }),
        "got {third:?}"
    );
    assert_eq!(engine.stats().open_breakers, 1);

    // After cooldown the breaker allows another attempt.
    tokio::time::sleep(Duration::from_millis(60)).await;
    let fourth = engine.report("eth0", FailureKind::RouteLost).await;
    assert!(
        !matches!(fourth, RecoveryOutcome::CircuitOpen { .. }),
        "got {fourth:?}"
    );
}

#[tokio::test]
async fn verification_failure_is_treated_as_failure() {
    struct WrongVerify(Arc<StaticHandler>);
    #[async_trait::async_trait]
    impl RecoveryHandler for WrongVerify {
        async fn execute(&self, action: &RecoveryAction) -> Result<(), String> {
            self.0.execute(action).await
        }
        async fn verify(&self, _action: &RecoveryAction) -> bool {
            false
        }
    }
    let engine = RecoveryEngine::new(
        config(),
        Arc::new(WrongVerify(Arc::new(StaticHandler::new()))),
    );
    let outcome = engine.report("tun0", FailureKind::TunBroken).await;
    assert!(
        matches!(outcome, RecoveryOutcome::Deferred { .. }),
        "got {outcome:?}"
    );
    assert_eq!(engine.stats().failures, 1);
}

#[tokio::test]
async fn disabled_engine_does_nothing() {
    let mut cfg = config();
    cfg.enabled = false;
    let engine = RecoveryEngine::new(cfg, Arc::new(StaticHandler::new()));
    let outcome = engine
        .report("dns", FailureKind::DnsServerUnreachable)
        .await;
    assert!(matches!(outcome, RecoveryOutcome::Deferred { retry_after } if retry_after.is_zero()));
    assert_eq!(engine.stats().events, 0);
}
