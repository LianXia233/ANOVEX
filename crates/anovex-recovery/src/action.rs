//! Failure taxonomy and the actions that can repair them.

use async_trait::async_trait;
use serde::Serialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FailureKind {
    DnsServerUnreachable,
    DnsTimeout,
    DnsSpoiled,
    InterfaceDown,
    InterfaceChanged,
    RouteLost,
    FirewallRuleLost,
    TunBroken,
    ProxyUnavailable,
    ProxyLinkBroken,
    PoolBroken,
    TaskPanic,
    ConfigInvalid,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RecoveryAction {
    SwitchDnsServer { from: String, to: Option<String> },
    RestartDnsServer,
    FlushDnsCache,
    ReapplyRoutes,
    ReapplyFirewall,
    RecreateInterface,
    SwitchOutbound { from: String, to: Option<String> },
    ResetConnectionPool,
    ReloadConfig,
}

impl FailureKind {
    /// The canonical repair action. `component` identifies the concrete server/interface.
    pub fn action(self, component: &str) -> RecoveryAction {
        match self {
            FailureKind::DnsServerUnreachable
            | FailureKind::DnsTimeout
            | FailureKind::DnsSpoiled => RecoveryAction::SwitchDnsServer {
                from: component.to_string(),
                to: None,
            },
            FailureKind::InterfaceDown | FailureKind::InterfaceChanged => {
                RecoveryAction::RecreateInterface
            }
            FailureKind::RouteLost => RecoveryAction::ReapplyRoutes,
            FailureKind::FirewallRuleLost => RecoveryAction::ReapplyFirewall,
            FailureKind::TunBroken => RecoveryAction::RecreateInterface,
            FailureKind::ProxyUnavailable | FailureKind::ProxyLinkBroken => {
                RecoveryAction::SwitchOutbound {
                    from: component.to_string(),
                    to: None,
                }
            }
            FailureKind::PoolBroken => RecoveryAction::ResetConnectionPool,
            FailureKind::TaskPanic => RecoveryAction::RestartDnsServer,
            FailureKind::ConfigInvalid => RecoveryAction::ReloadConfig,
        }
    }

    /// DNS failures start with a cache flush before switching servers.
    pub fn escalation(self, component: &str, attempt: u32) -> RecoveryAction {
        if attempt > 1
            && matches!(
                self,
                FailureKind::DnsServerUnreachable | FailureKind::DnsTimeout
            )
        {
            RecoveryAction::FlushDnsCache
        } else {
            self.action(component)
        }
    }
}

#[async_trait]
pub trait RecoveryHandler: Send + Sync {
    async fn execute(&self, action: &RecoveryAction) -> Result<(), String>;
    async fn verify(&self, action: &RecoveryAction) -> bool;
}

/// In-memory handler used by tests and by deployments that only need accounting.
#[derive(Default)]
pub struct StaticHandler {
    pub fail_actions: Vec<RecoveryAction>,
    pub verify_ok: bool,
    executed: parking_lot::Mutex<Vec<RecoveryAction>>,
}

impl StaticHandler {
    pub fn new() -> Self {
        Self {
            fail_actions: Vec::new(),
            verify_ok: true,
            executed: Default::default(),
        }
    }

    pub fn failing(actions: Vec<RecoveryAction>) -> Self {
        Self {
            fail_actions: actions,
            verify_ok: true,
            executed: Default::default(),
        }
    }

    pub fn executed(&self) -> Vec<RecoveryAction> {
        self.executed.lock().clone()
    }
}

#[async_trait]
impl RecoveryHandler for StaticHandler {
    async fn execute(&self, action: &RecoveryAction) -> Result<(), String> {
        if self.fail_actions.contains(action) {
            return Err(format!("injected failure for {action:?}"));
        }
        self.executed.lock().push(action.clone());
        Ok(())
    }

    async fn verify(&self, _action: &RecoveryAction) -> bool {
        self.verify_ok
    }
}
