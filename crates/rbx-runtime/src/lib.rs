//! Runtime assembly: builds the DNS engine, probe engine, router and inbounds from a TOML
//! configuration, then owns their lifecycle and graceful shutdown.

pub mod build;

use std::sync::Arc;

use rbx_common::stats::{Counters, CountersSnapshot};
use rbx_dns::engine::DnsEngine;
use rbx_option::Config;
use rbx_probe::ProbeEngine;
use rbx_route::Router;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

pub use build::{BuildError, Built};

pub struct Runtime {
    built: Built,
    shutdown: CancellationToken,
    tasks: parking_lot::Mutex<Vec<JoinHandle<()>>>,
}

impl std::fmt::Debug for Runtime {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Runtime")
            .field("inbounds", &self.built.inbound_tags)
            .field("outbounds", &self.built.outbound_tags)
            .finish_non_exhaustive()
    }
}

impl Runtime {
    /// Builds every component and binds all listeners. Any bind failure aborts startup, so a
    /// running runtime always has working sockets.
    pub async fn start(config: &Config) -> Result<Arc<Self>, BuildError> {
        config
            .validate()
            .map_err(|e| BuildError::Config(e.to_string()))?;
        init_logging(config);
        let built = build::build(config, Arc::new(Counters::default()))?;
        let shutdown = CancellationToken::new();
        let mut tasks = Vec::new();

        if let Some(server) = built.dns_server.clone() {
            let token = shutdown.clone();
            tasks.push(tokio::spawn(async move {
                if let Err(e) = server.run(token).await {
                    tracing::error!(error = %e, "dns server stopped");
                }
            }));
        }

        for inbound in &built.inbounds {
            let mut scoped = built.inbound_context.clone();
            scoped.tag = inbound.tag().to_string();
            inbound
                .clone()
                .start(Arc::new(scoped), shutdown.clone())
                .await
                .map_err(|e| BuildError::Inbound(e.to_string()))?;
        }

        if let Some(group) = &built.urltest_refresh {
            tasks.push(group.spawn_refresh(group.period(), shutdown.clone()));
        }

        tracing::info!(
            inbounds = built.inbound_tags.len(),
            outbounds = built.outbound_tags.len(),
            rules = built.router.rule_count(),
            "runtime started"
        );

        Ok(Arc::new(Self {
            built,
            shutdown,
            tasks: parking_lot::Mutex::new(tasks),
        }))
    }

    pub fn dns(&self) -> Option<&Arc<DnsEngine>> {
        self.built.dns.as_ref()
    }

    pub fn probe(&self) -> &Arc<ProbeEngine> {
        &self.built.probe
    }

    pub fn router(&self) -> &Arc<Router> {
        &self.built.router
    }

    pub fn counters(&self) -> &Arc<Counters> {
        &self.built.counters
    }

    pub fn inbound_tags(&self) -> &[String] {
        &self.built.inbound_tags
    }

    pub fn outbound_tags(&self) -> &[String] {
        &self.built.outbound_tags
    }

    pub fn dns_server(&self) -> Option<&Arc<rbx_dns::server::DnsServer>> {
        self.built.dns_server.as_ref()
    }

    pub fn snapshot(&self) -> CountersSnapshot {
        self.built.counters.snapshot()
    }

    pub fn cancellation(&self) -> CancellationToken {
        self.shutdown.clone()
    }

    pub fn shutdown(&self) {
        self.shutdown.cancel();
    }

    /// Waits until every background task has finished after shutdown.
    pub async fn wait(&self) {
        let tasks = std::mem::take(&mut *self.tasks.lock());
        for task in tasks {
            let _ = task.await;
        }
    }

    /// Runs until Ctrl-C, then shuts down gracefully.
    pub async fn run_until_ctrl_c(self: Arc<Self>) -> std::io::Result<()> {
        tokio::signal::ctrl_c().await?;
        tracing::info!("shutdown signal received");
        self.shutdown();
        self.wait().await;
        Ok(())
    }
}

fn init_logging(config: &Config) {
    use tracing_subscriber::filter::LevelFilter;
    use tracing_subscriber::EnvFilter;
    let level = config
        .log
        .level
        .parse::<LevelFilter>()
        .unwrap_or(LevelFilter::INFO);
    let filter = EnvFilter::builder()
        .with_default_directive(level.into())
        .from_env_lossy();
    let format = config.log.format.to_ascii_lowercase();
    let _ = if format == "json" {
        tracing_subscriber::fmt()
            .with_env_filter(filter)
            .json()
            .try_init()
    } else {
        tracing_subscriber::fmt().with_env_filter(filter).try_init()
    };
}
