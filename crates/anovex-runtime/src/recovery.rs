//! Binds the generic recovery engine to the concrete runtime components.
//!
//! Every action either performs a real, observable operation on a live component and then
//! verifies the effect, or fails with an explicit, honest reason. Actions are never reported as
//! successful when nothing changed, so recovery statistics stay truthful.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;

use anovex_dns::engine::DnsEngine;
use anovex_option::Config;
use anovex_recovery::action::{RecoveryAction, RecoveryHandler};
use anovex_route::Router;
use async_trait::async_trait;
use parking_lot::Mutex;

/// Minimal state ReloadConfig needs: the last known-good configuration and the file it came from.
struct ConfigState {
    current: Config,
    path: Option<PathBuf>,
}

pub struct RuntimeHandler {
    dns: Option<Arc<DnsEngine>>,
    router: Arc<Router>,
    config: Mutex<ConfigState>,
    /// Records the concrete target each action applied, keyed by the action itself. `verify`
    /// reads this back and checks the live component, so a switch is only confirmed when the
    /// component actually changed. Escalation's interleaved FlushDnsCache never touches this map.
    applied: Mutex<HashMap<String, String>>,
    restore_dns: bool,
    restore_routes: bool,
    restore_interfaces: bool,
}

fn action_key(action: &RecoveryAction) -> String {
    format!("{action:?}")
}

impl RuntimeHandler {
    pub fn new(dns: Option<Arc<DnsEngine>>, router: Arc<Router>, config: &Config) -> Arc<Self> {
        Arc::new(Self {
            dns,
            router,
            config: Mutex::new(ConfigState {
                current: config.clone(),
                path: config.source_path.clone(),
            }),
            applied: Mutex::new(HashMap::new()),
            restore_dns: config.recovery.restore_dns,
            restore_routes: config.recovery.restore_routes,
            restore_interfaces: config.recovery.restore_interfaces,
        })
    }

    /// Enforces `recovery.restore_dns / restore_routes / restore_interfaces`: when the operator
    /// disables a category, actions in it fail honestly instead of silently mutating state.
    fn check_allowed(&self, action: &RecoveryAction) -> Result<(), String> {
        let gate = match action {
            RecoveryAction::FlushDnsCache
            | RecoveryAction::SwitchDnsServer { .. }
            | RecoveryAction::RestartDnsServer
            | RecoveryAction::ResetConnectionPool => {
                (!self.restore_dns).then_some("recovery.restore_dns")
            }
            RecoveryAction::SwitchOutbound { .. }
            | RecoveryAction::ReapplyRoutes
            | RecoveryAction::ReapplyFirewall => {
                (!self.restore_routes).then_some("recovery.restore_routes")
            }
            RecoveryAction::RecreateInterface => {
                (!self.restore_interfaces).then_some("recovery.restore_interfaces")
            }
            RecoveryAction::ReloadConfig => None,
        };
        match gate {
            Some(key) => Err(format!("action {action:?} is disabled by {key} = false")),
            None => Ok(()),
        }
    }
}

#[async_trait]
impl RecoveryHandler for RuntimeHandler {
    async fn execute(&self, action: &RecoveryAction) -> Result<(), String> {
        self.check_allowed(action)?;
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
                self.router
                    .set_default_outbound(tag)
                    .map_err(|e| format!("switch outbound to '{tag}' failed: {e}"))?;
                self.applied.lock().insert(action_key(action), tag.clone());
                tracing::info!(outbound = tag, "recovery: default outbound switched");
                Ok(())
            }
            RecoveryAction::SwitchOutbound { from, to: None } => {
                let tags = self.router.tags();
                if tags.len() < 2 {
                    return Err("no alternative outbound available to switch to".to_string());
                }
                let current = self.router.default_outbound_tag();
                // Prefer an outbound that is neither the currently selected one nor the failing
                // `from`; fall back to any non-current tag if every candidate is `from`.
                let target = tags
                    .iter()
                    .find(|tag| Some(*tag) != current.as_ref() && tag.as_str() != from.as_str())
                    .cloned()
                    .or_else(|| {
                        tags.iter()
                            .find(|tag| Some(*tag) != current.as_ref())
                            .cloned()
                    })
                    .ok_or_else(|| "no alternative outbound available to switch to".to_string())?;
                self.router
                    .set_default_outbound(&target)
                    .map_err(|e| format!("switch outbound failed: {e}"))?;
                self.applied.lock().insert(action_key(action), target.clone());
                tracing::info!(outbound = target, "recovery: default outbound auto-switched");
                Ok(())
            }
            RecoveryAction::SwitchDnsServer { to: Some(tag), .. } => {
                let dns = self
                    .dns
                    .as_ref()
                    .ok_or_else(|| "dns engine is disabled".to_string())?;
                if !dns.switch_server(tag) {
                    return Err(format!("unknown dns server '{tag}'"));
                }
                self.applied.lock().insert(action_key(action), tag.clone());
                tracing::info!(server = tag, "recovery: dns upstream switched");
                Ok(())
            }
            RecoveryAction::SwitchDnsServer { from, to: None } => {
                let dns = self
                    .dns
                    .as_ref()
                    .ok_or_else(|| "dns engine is disabled".to_string())?;
                let tags = dns.router().server_tags();
                if tags.len() < 2 {
                    return Err("no alternative dns server available to switch to".to_string());
                }
                let current = dns.preferred_server();
                // Move away from both the failing `from` upstream and the current preferred one.
                let target = tags
                    .iter()
                    .find(|tag| Some(*tag) != current.as_ref() && tag.as_str() != from.as_str())
                    .cloned()
                    .or_else(|| {
                        tags.iter()
                            .find(|tag| Some(*tag) != current.as_ref())
                            .cloned()
                    })
                    .ok_or_else(|| "no alternative dns server available to switch to".to_string())?;
                dns.switch_server(&target);
                self.applied.lock().insert(action_key(action), target.clone());
                tracing::info!(server = target, "recovery: dns upstream auto-switched");
                Ok(())
            }
            RecoveryAction::RestartDnsServer => {
                let dns = self
                    .dns
                    .as_ref()
                    .ok_or_else(|| "dns engine is disabled".to_string())?;
                dns.reset_health(None);
                self.applied
                    .lock()
                    .insert(action_key(action), "health-reset".to_string());
                tracing::info!("recovery: dns upstream health reset");
                Ok(())
            }
            RecoveryAction::ResetConnectionPool => {
                let dns = self
                    .dns
                    .as_ref()
                    .ok_or_else(|| "dns engine is disabled".to_string())?;
                let upstreams = dns.reset_pools();
                self.applied
                    .lock()
                    .insert(action_key(action), format!("{upstreams}"));
                tracing::info!(upstreams, "recovery: dns connection pools reset");
                Ok(())
            }
            RecoveryAction::ReloadConfig => {
                let mut state = self.config.lock();
                let path = state
                    .path
                    .clone()
                    .ok_or_else(|| "reload requires a config file source path".to_string())?;
                let text = std::fs::read_to_string(&path)
                    .map_err(|e| format!("reload: read {}: {e}", path.display()))?;
                let new_config = Config::parse_with_path(&text, Some(path.clone()))
                    .map_err(|e| format!("reload: invalid config: {e}"))?;
                let diff = anovex_option::load::diff(&state.current, &new_config);
                if diff.requires_restart {
                    return Err(format!(
                        "reload requires a process restart: {}",
                        diff.summary()
                    ));
                }
                // Apply the hot-relocatable effects: drop cached answers and any recovery
                // override so the reloaded configuration takes effect on the next query.
                if let Some(dns) = &self.dns {
                    dns.purge_cache();
                    dns.clear_preferred_server();
                    dns.reset_health(None);
                }
                state.current = new_config;
                self.applied
                    .lock()
                    .insert(action_key(action), path.to_string_lossy().into_owned());
                tracing::info!(summary = %diff.summary(), "recovery: config reloaded");
                Ok(())
            }
            RecoveryAction::ReapplyRoutes
            | RecoveryAction::ReapplyFirewall
            | RecoveryAction::RecreateInterface => Err(format!(
                "action {action:?} needs the TUN/platform data plane, which is not implemented in this build"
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
            RecoveryAction::SwitchOutbound { .. } => {
                let target = self.applied.lock().get(&action_key(action)).cloned();
                target.is_some_and(|tag| {
                    self.router.default_outbound_tag().as_deref() == Some(tag.as_str())
                })
            }
            RecoveryAction::SwitchDnsServer { .. } => {
                let target = self.applied.lock().get(&action_key(action)).cloned();
                target.is_some_and(|tag| {
                    self.dns
                        .as_ref()
                        .is_some_and(|dns| dns.preferred_server().as_deref() == Some(tag.as_str()))
                })
            }
            RecoveryAction::RestartDnsServer
            | RecoveryAction::ResetConnectionPool
            | RecoveryAction::ReloadConfig => self.applied.lock().contains_key(&action_key(action)),
            // Platform data-plane repairs never execute successfully, so they never verify.
            RecoveryAction::ReapplyRoutes
            | RecoveryAction::ReapplyFirewall
            | RecoveryAction::RecreateInterface => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use anovex_match::ruleset::RuleSetTable;

    fn handler(config: &Config) -> Arc<RuntimeHandler> {
        let router = Arc::new(
            anovex_route::RouterBuilder::new(Arc::new(RuleSetTable::new()))
                .build()
                .expect("empty router"),
        );
        RuntimeHandler::new(None, router, config)
    }

    #[tokio::test]
    async fn restore_flags_gate_their_action_categories() {
        let mut cfg = Config::parse_str("").unwrap();
        cfg.recovery.restore_dns = false;
        cfg.recovery.restore_routes = false;
        cfg.recovery.restore_interfaces = false;
        let h = handler(&cfg);

        for action in [
            RecoveryAction::FlushDnsCache,
            RecoveryAction::ResetConnectionPool,
            RecoveryAction::SwitchOutbound {
                from: "a".into(),
                to: Some("b".into()),
            },
            RecoveryAction::ReapplyRoutes,
            RecoveryAction::RecreateInterface,
        ] {
            let err = h.execute(&action).await.unwrap_err();
            assert!(err.contains("disabled by recovery."), "{action:?}: {err}");
        }
    }

    #[tokio::test]
    async fn enabled_flags_do_not_mask_real_execution_errors() {
        let cfg = Config::parse_str("").unwrap();
        let h = handler(&cfg);
        // DNS engine is absent, so the action reaches the real handler and reports why it failed.
        let err = h.execute(&RecoveryAction::FlushDnsCache).await.unwrap_err();
        assert!(err.contains("dns cache is disabled"), "{err}");
    }
}
