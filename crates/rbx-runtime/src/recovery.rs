//! Binds the generic recovery engine to the concrete runtime components.
//!
//! Every action either performs a real operation on a live component and then verifies the
//! effect, or fails with an explicit "not wired" reason. Actions are never reported as
//! successful when nothing changed, so recovery statistics stay honest.

use std::sync::Arc;

use async_trait::async_trait;
use rbx_dns::engine::DnsEngine;
use rbx_recovery::action::{RecoveryAction, RecoveryHandler};
use rbx_route::Router;

pub struct RuntimeHandler {
    dns: Option<Arc<DnsEngine>>,
    router: Arc<Router>,
}

impl RuntimeHandler {
    pub fn new(dns: Option<Arc<DnsEngine>>, router: Arc<Router>) -> Arc<Self> {
        Arc::new(Self { dns, router })
    }
}

#[async_trait]
impl RecoveryHandler for RuntimeHandler {
    async fn execute(&self, action: &RecoveryAction) -> Result<(), String> {
        match action {
            RecoveryAction::FlushDnsCache => {
                let dns = self
                    .dns
                    .as_ref()
                    .ok_or_else(|| "dns cache is disabled".to_string())?;
                let purged = dns.purge_cache();
                tracing::info!(purged, "recovery: dns cache flushed");
                Ok(())
            }
            RecoveryAction::SwitchOutbound { to: Some(tag), .. } => {
                if self.router.outbound(tag).is_some() {
                    Err(format!(
                        "outbound '{tag}' exists but live switching is not wired into the router"
                    ))
                } else {
                    Err(format!("unknown outbound '{tag}'"))
                }
            }
            RecoveryAction::SwitchDnsServer { to: Some(tag), .. } => {
                let known = self.dns.as_ref().is_some_and(|engine| {
                    engine
                        .server_health()
                        .iter()
                        .any(|(name, _, _)| name == tag)
                });
                if known {
                    Err(format!(
                        "dns server '{tag}' known but switching is not wired yet"
                    ))
                } else {
                    Err(format!("unknown dns server '{tag}'"))
                }
            }
            RecoveryAction::RestartDnsServer => {
                Err("dns server supervised restart is handled by the listener loop".to_string())
            }
            RecoveryAction::ResetConnectionPool => {
                Err("connection pool is not implemented yet".to_string())
            }
            RecoveryAction::ReloadConfig
            | RecoveryAction::ReapplyRoutes
            | RecoveryAction::ReapplyFirewall
            | RecoveryAction::RecreateInterface
            | RecoveryAction::SwitchDnsServer { to: None, .. }
            | RecoveryAction::SwitchOutbound { to: None, .. } => Err(format!(
                "action {action:?} requires platform wiring that is not implemented yet"
            )),
        }
    }

    async fn verify(&self, action: &RecoveryAction) -> bool {
        match action {
            RecoveryAction::FlushDnsCache => self
                .dns
                .as_ref()
                .and_then(|dns| dns.cache())
                .is_some_and(|cache| cache.is_empty()),
            _ => false,
        }
    }
}
