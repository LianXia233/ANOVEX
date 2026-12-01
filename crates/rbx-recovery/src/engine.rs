//! Backoff, circuit breaking, recovery execution and verification.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use parking_lot::Mutex;
use serde::Serialize;
use tokio_util::sync::CancellationToken;

use crate::action::{FailureKind, RecoveryAction, RecoveryHandler};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BackoffStrategy {
    Fixed,
    Linear,
    Exponential,
}

#[derive(Debug, Clone)]
pub struct RecoveryConfig {
    pub enabled: bool,
    pub max_retries: u32,
    pub retry_interval: Duration,
    pub strategy: BackoffStrategy,
    pub max_backoff: Duration,
    /// Consecutive failed recoveries before the component's breaker opens.
    pub breaker_threshold: u32,
    /// How long the breaker stays open before allowing a probe attempt.
    pub breaker_cooldown: Duration,
}

impl Default for RecoveryConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            max_retries: 5,
            retry_interval: Duration::from_secs(3),
            strategy: BackoffStrategy::Exponential,
            max_backoff: Duration::from_secs(60),
            breaker_threshold: 3,
            breaker_cooldown: Duration::from_secs(300),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct RecoveryEvent {
    pub component: String,
    pub kind: FailureKind,
    pub action: RecoveryAction,
    pub attempt: u32,
    pub success: bool,
    pub message: Option<String>,
    pub at_unix_ms: u128,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecoveryOutcome {
    /// Feature disabled or already inside a cooldown window.
    Deferred { retry_after: Duration },
    /// Breaker is open: stop hammering the system.
    CircuitOpen { retry_after: Duration },
    /// Action executed and verified.
    Recovered {
        action: RecoveryAction,
        attempts: u32,
    },
    /// Everything that could be done failed; require operator attention.
    Exhausted { attempts: u32, message: String },
}

#[derive(Debug, Clone)]
struct ComponentState {
    attempts: u32,
    failed_recoveries: u32,
    breaker_until: Option<Instant>,
    next_attempt: Option<Instant>,
    last_action: Option<RecoveryAction>,
}

impl Default for ComponentState {
    fn default() -> Self {
        Self {
            attempts: 0,
            failed_recoveries: 0,
            breaker_until: None,
            next_attempt: None,
            last_action: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct RecoveryStats {
    pub events: usize,
    pub successes: usize,
    pub failures: usize,
    pub components: usize,
    pub open_breakers: usize,
}

pub struct RecoveryEngine {
    config: RecoveryConfig,
    handler: Arc<dyn RecoveryHandler>,
    state: Mutex<HashMap<String, ComponentState>>,
    events: Mutex<Vec<RecoveryEvent>>,
    event_capacity: usize,
}

impl RecoveryEngine {
    pub fn new(config: RecoveryConfig, handler: Arc<dyn RecoveryHandler>) -> Arc<Self> {
        Arc::new(Self {
            config,
            handler,
            state: Mutex::new(HashMap::new()),
            events: Mutex::new(Vec::new()),
            event_capacity: 1024,
        })
    }

    pub fn config(&self) -> &RecoveryConfig {
        &self.config
    }

    pub fn backoff(&self, attempt: u32) -> Duration {
        let multiplier = match self.config.strategy {
            BackoffStrategy::Fixed => 1,
            BackoffStrategy::Linear => attempt.max(1) as u64,
            BackoffStrategy::Exponential => 1u64
                .checked_shl(attempt.saturating_sub(1))
                .unwrap_or(u64::MAX),
        };
        let scaled = self.config.retry_interval.saturating_mul(multiplier as u32);
        scaled.min(self.config.max_backoff)
    }

    /// Reports a failure for `component` and tries to repair it.
    pub async fn report(&self, component: &str, kind: FailureKind) -> RecoveryOutcome {
        if !self.config.enabled {
            return RecoveryOutcome::Deferred {
                retry_after: Duration::ZERO,
            };
        }
        let now = Instant::now();

        // Cooldown / breaker gate.
        {
            let mut state = self.state.lock();
            let entry = state.entry(component.to_string()).or_default();
            if let Some(until) = entry.breaker_until {
                if now < until {
                    return RecoveryOutcome::CircuitOpen {
                        retry_after: until - now,
                    };
                }
                entry.breaker_until = None;
                entry.failed_recoveries = 0;
            }
            if let Some(next) = entry.next_attempt {
                if now < next {
                    return RecoveryOutcome::Deferred {
                        retry_after: next - now,
                    };
                }
            }
        }

        let (attempt, action, earlier_action) = {
            let mut state = self.state.lock();
            let entry = state.entry(component.to_string()).or_default();
            entry.attempts += 1;
            let attempt = entry.attempts;
            let earlier = entry.last_action.clone();
            let action = if attempt > 1 {
                kind.escalation(component, attempt)
            } else {
                kind.action(component)
            };
            entry.last_action = Some(action.clone());
            (attempt, action, earlier)
        };

        // Escalation for repeated DNS trouble: flush the cache before switching.
        if let Some(prev) = earlier_action {
            if attempt > 1 && matches!(prev, RecoveryAction::SwitchDnsServer { .. }) {
                let flushed = self.handler.execute(&RecoveryAction::FlushDnsCache).await;
                if flushed.is_err() {
                    tracing::debug!(%component, "dns cache flush failed during recovery");
                }
            }
        }

        let executed = self.handler.execute(&action).await;
        let verified = match &executed {
            Ok(()) => self.handler.verify(&action).await,
            Err(_) => false,
        };

        let mut state = self.state.lock();
        let entry = state.entry(component.to_string()).or_default();

        if executed.is_ok() && verified {
            entry.attempts = 0;
            entry.failed_recoveries = 0;
            entry.next_attempt = None;
            drop(state);
            self.record(RecoveryEvent {
                component: component.to_string(),
                kind,
                action: action.clone(),
                attempt,
                success: true,
                message: None,
                at_unix_ms: unix_ms(),
            });
            tracing::info!(%component, ?kind, ?action, attempt, "recovered");
            return RecoveryOutcome::Recovered {
                action,
                attempts: attempt,
            };
        }

        let message = match executed {
            Ok(()) => "action executed but verification failed".to_string(),
            Err(e) => e,
        };
        entry.failed_recoveries += 1;

        if attempt >= self.config.max_retries
            || entry.failed_recoveries >= self.config.breaker_threshold
        {
            let until = now + self.config.breaker_cooldown;
            entry.breaker_until = Some(until);
            entry.next_attempt = None;
            let attempts = attempt;
            drop(state);
            self.record(RecoveryEvent {
                component: component.to_string(),
                kind,
                action,
                attempt,
                success: false,
                message: Some(message.clone()),
                at_unix_ms: unix_ms(),
            });
            tracing::error!(%component, ?kind, attempts, %message, "recovery exhausted, breaker opened");
            return RecoveryOutcome::Exhausted { attempts, message };
        }

        let backoff = self.backoff(attempt);
        entry.next_attempt = Some(now + backoff);
        let attempts = attempt;
        drop(state);
        self.record(RecoveryEvent {
            component: component.to_string(),
            kind,
            action,
            attempt,
            success: false,
            message: Some(message),
            at_unix_ms: unix_ms(),
        });
        tracing::warn!(%component, ?kind, attempts, backoff_ms = backoff.as_millis(), "recovery failed, backing off");
        RecoveryOutcome::Deferred {
            retry_after: backoff,
        }
    }

    /// Called when the component proves healthy again (e.g. a successful probe).
    pub fn mark_healthy(&self, component: &str) {
        let mut state = self.state.lock();
        if let Some(entry) = state.get_mut(component) {
            entry.attempts = 0;
            entry.failed_recoveries = 0;
            entry.breaker_until = None;
            entry.next_attempt = None;
        }
    }

    pub fn events(&self, limit: usize) -> Vec<RecoveryEvent> {
        let events = self.events.lock();
        let take = limit.min(events.len());
        events.iter().skip(events.len() - take).cloned().collect()
    }

    pub fn stats(&self) -> RecoveryStats {
        let events = self.events.lock();
        let state = self.state.lock();
        let successes = events.iter().filter(|e| e.success).count();
        RecoveryStats {
            events: events.len(),
            successes,
            failures: events.len() - successes,
            components: state.len(),
            open_breakers: state
                .values()
                .filter(|s| s.breaker_until.map(|u| u > Instant::now()).unwrap_or(false))
                .count(),
        }
    }

    fn record(&self, event: RecoveryEvent) {
        let mut events = self.events.lock();
        events.push(event);
        if events.len() > self.event_capacity {
            let excess = events.len() - self.event_capacity;
            events.drain(..excess);
        }
    }

    /// Periodically re-tries components whose breaker is open until cancelled.
    pub fn spawn_breaker_probe(
        self: &Arc<Self>,
        component: String,
        kind: FailureKind,
        period: Duration,
        cancel: CancellationToken,
    ) -> tokio::task::JoinHandle<()> {
        let engine = Arc::clone(self);
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(period);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                tokio::select! {
                    _ = cancel.cancelled() => break,
                    _ = ticker.tick() => {
                        let outcome = engine.report(&component, kind).await;
                        tracing::debug!(%component, ?outcome, "breaker probe result");
                    }
                }
            }
        })
    }
}

fn unix_ms() -> u128 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or_default()
}
