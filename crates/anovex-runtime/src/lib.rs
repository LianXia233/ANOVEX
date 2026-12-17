//! Runtime assembly: builds the DNS engine, probe engine, router and inbounds from a TOML
//! configuration, then owns their lifecycle and graceful shutdown.

pub mod build;
mod detour;
pub mod geo;
pub mod recovery;

use std::sync::Arc;
use std::time::Duration;

use anovex_common::stats::{Counters, CountersSnapshot};
use anovex_dns::cache_file::{CacheFile, CacheFileSettings};
use anovex_dns::engine::DnsEngine;
use anovex_option::Config;
use anovex_probe::ProbeEngine;
use anovex_route::Router;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

pub use build::{BuildError, Built};

pub struct Runtime {
    built: Built,
    recovery: Option<Arc<anovex_recovery::RecoveryEngine>>,
    shutdown: CancellationToken,
    tasks: parking_lot::Mutex<Vec<JoinHandle<()>>>,
}

impl Drop for Runtime {
    fn drop(&mut self) {
        // Detached accept loops must not outlive a runtime that was never shut down explicitly
        // (tests, reload paths).
        self.built.detour_cancel.cancel();
    }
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
        let built = build::build(config, Arc::new(Counters::default())).await?;
        let shutdown = CancellationToken::new();
        let mut tasks = Vec::new();

        // Unified cache file (experimental.cache_file): restore Real-IP DNS cache state before any
        // listener accepts queries, then keep it flushed in the background and once more on
        // graceful shutdown.
        let cache_file = {
            let cf = &config.experimental.cache_file;
            if cf.enabled {
                let path = cf.path.clone().ok_or_else(|| {
                    BuildError::Config(
                        "experimental.cache_file.path is required when enabled".into(),
                    )
                })?;
                Some(Arc::new(CacheFile::new(CacheFileSettings {
                    path,
                    cache_id: cf.cache_id.clone(),
                    store_dns: cf.store_dns,
                })))
            } else {
                None
            }
        };
        if let Some(cf) = &cache_file {
            let dns_cache = built.dns.as_ref().and_then(|e| e.cache());
            let dns_count = cf.load_into(dns_cache);
            tracing::info!(dns = dns_count, "cache file restored");
        }

        let recovery = build::recovery(config, &built)?;

        // Keep geo databases fresh on disk. Already-compiled matchers pick up new entries on
        // the next reload/restart; the task logs that explicitly.
        for task in geo::spawn_periodic(config, shutdown.clone()) {
            tasks.push(task);
        }

        if let Some(server) = built.dns_server.clone() {
            let token = shutdown.clone();
            let engine = recovery.clone();
            tasks.push(tokio::spawn(async move {
                // Supervised listener: a transient failure is reported to the recovery engine
                // and the listener is rebuilt with bounded exponential backoff.
                let mut attempt = 0u32;
                loop {
                    match server.clone().run(token.clone()).await {
                        Ok(()) => break,
                        Err(e) => {
                            tracing::error!(error = %e, "dns server stopped");
                            attempt += 1;
                            if let Some(engine) = &engine {
                                let outcome = engine
                                    .report(
                                        "dns-server",
                                        anovex_recovery::FailureKind::DnsServerUnreachable,
                                    )
                                    .await;
                                tracing::warn!(?outcome, "dns server recovery reported");
                            }
                            if token.is_cancelled() {
                                break;
                            }
                            let delay = Duration::from_secs(1u64 << attempt.min(5));
                            tokio::select! {
                                _ = token.cancelled() => break,
                                _ = tokio::time::sleep(delay) => {}
                            }
                        }
                    }
                }
            }));
        }

        if let Some(port) = config.dns.doh_listen_port {
            let dns = built.dns.clone().ok_or_else(|| {
                BuildError::Config("dns.doh_listen_port requires the DNS engine".into())
            })?;
            let listen = config
                .dns
                .doh_listen
                .clone()
                .unwrap_or_else(|| "127.0.0.1".into());
            let addr: std::net::SocketAddr = format!("{listen}:{port}").parse().map_err(|e| {
                BuildError::Config(format!("dns.doh_listen `{listen}:{port}`: {e}"))
            })?;
            let listener = tokio::net::TcpListener::bind(addr)
                .await
                .map_err(|e| BuildError::Config(format!("dns.doh_listen: {e}")))?;
            let path = config
                .dns
                .doh_path
                .clone()
                .unwrap_or_else(|| "/dns-query".into());
            let token = shutdown.clone();
            tasks.push(tokio::spawn(async move {
                if let Err(e) =
                    anovex_dns::doh::serve(listener, dns, "dns-in".into(), path, token).await
                {
                    tracing::error!(error = %e, "doh server stopped");
                }
            }));
        }

        for (idx, inbound) in built.inbounds.iter().enumerate() {
            let mut scoped = built.inbound_context.clone();
            scoped.tag = inbound.tag().to_string();
            if let Some(sniff) = built.inbound_sniff.get(idx) {
                scoped.sniff = *sniff;
            }
            inbound
                .clone()
                .start(Arc::new(scoped), shutdown.clone())
                .await
                .map_err(|e| BuildError::Inbound(e.to_string()))?;
        }

        if config.experimental.api.enabled {
            let listen = config.experimental.api.listen.clone();
            let addr: std::net::SocketAddr = listen.parse().map_err(|e| {
                BuildError::Config(format!("experimental.api.listen `{listen}`: {e}"))
            })?;
            let state = Arc::new(anovex_api::ApiState {
                dns: built.dns.clone(),
                inbound_tags: built.inbound_tags.clone(),
                outbound_tags: built.outbound_tags.clone(),
                started: std::time::Instant::now(),
                secret: config.experimental.api.secret.clone(),
            });
            let listener = tokio::net::TcpListener::bind(addr)
                .await
                .map_err(|e| BuildError::Config(format!("experimental.api.listen: {e}")))?;
            let token = shutdown.clone();
            tasks.push(tokio::spawn(async move {
                if let Err(e) = anovex_api::serve(listener, state, token).await {
                    tracing::error!(error = %e, "rest api stopped");
                }
            }));
        }

        // Clash-compatible API + embedded ANOVEX WebUI (experimental.clash_api).
        // `external_controller` defaults to the designated high port (127.0.0.1:9090) so the
        // built-in WebUI is always reachable when the section is enabled.
        if let Some(clash_opts) = &config.experimental.clash_api {
            let controller = clash_opts
                .external_controller
                .as_deref()
                .filter(|s| !s.is_empty())
                .unwrap_or(anovex_option::config::DEFAULT_WEBUI_CONTROLLER);
            {
                let addr: std::net::SocketAddr = controller.parse().map_err(|e| {
                    BuildError::Config(format!(
                        "experimental.clash_api.external_controller `{controller}`: {e}"
                    ))
                })?;
                let started = std::time::Instant::now();
                let mut mixed_port = None;
                let mut socks_port = None;
                let mut http_port = None;
                for inbound in &config.inbounds {
                    let port = match &inbound.kind {
                        anovex_option::InboundKind::Mixed(o) => o.listen_port,
                        anovex_option::InboundKind::Socks(o) => o.listen_port,
                        anovex_option::InboundKind::Http(o) => o.listen_port,
                        _ => None,
                    };
                    match &inbound.kind {
                        anovex_option::InboundKind::Mixed(_) => mixed_port = port,
                        anovex_option::InboundKind::Socks(_) => socks_port = port,
                        anovex_option::InboundKind::Http(_) => http_port = port,
                        _ => {}
                    }
                }
                let config_path = std::env::var_os("ANOVEX_CONFIG_PATH")
                    .map(std::path::PathBuf::from)
                    .or_else(|| config.source_path.clone());
                // API secret lifecycle:
                // - a rotated/auto-generated secret is persisted next to the config so a
                //   supervisor restart keeps it (the config file itself is never rewritten);
                // - a non-loopback listener without an explicit secret gets a generated one,
                //   never an open control API on the LAN.
                let secret_path = config_path
                    .as_ref()
                    .and_then(|p| p.parent())
                    .filter(|d| !d.as_os_str().is_empty())
                    .map(|d| d.join("anovex-api.secret"));
                let mut api_secret = clash_opts.secret.clone().unwrap_or_default();
                if api_secret.trim().is_empty() {
                    if let Some(path) = &secret_path {
                        if let Ok(text) = std::fs::read_to_string(path) {
                            let loaded = text.trim();
                            if !loaded.is_empty() {
                                api_secret = loaded.to_string();
                                tracing::info!(path = %path.display(), "loaded persisted clash_api secret");
                            }
                        }
                    }
                }
                if api_secret.trim().is_empty() && !addr.ip().is_loopback() {
                    let generated = anovex_api::clash::system::generate_secret();
                    match secret_path
                        .as_deref()
                        .map(|p| anovex_api::clash::system::write_secret_file(p, &generated))
                    {
                        Some(Ok(())) => tracing::warn!(
                            controller = %addr,
                            path = %secret_path.as_deref().unwrap_or(std::path::Path::new("")).display(),
                            "clash_api listens on a non-loopback address without a configured secret; generated and persisted one"
                        ),
                        Some(Err(e)) => tracing::warn!(
                            controller = %addr,
                            error = %e,
                            "clash_api listens on a non-loopback address without a configured secret; generated an ephemeral one that will not survive a restart"
                        ),
                        None => tracing::warn!(
                            controller = %addr,
                            "clash_api listens on a non-loopback address without a configured secret; generated an ephemeral one"
                        ),
                    }
                    api_secret = generated;
                }
                let supervised = std::env::var("ANOVEX_SUPERVISED")
                    .map(|v| v == "1")
                    .unwrap_or(false);
                let profile_dir = std::env::var_os("ANOVEX_PROFILE_DIR")
                    .map(std::path::PathBuf::from)
                    .or_else(|| {
                        config_path
                            .as_ref()
                            .and_then(|path| path.parent().map(|parent| parent.join("profiles")))
                    })
                    .unwrap_or_else(|| {
                        std::env::var_os("HOME")
                            .map(std::path::PathBuf::from)
                            .unwrap_or_else(|| std::path::PathBuf::from("."))
                            .join(".local/share/anovex/profiles")
                    });
                let default_final = built
                    .router
                    .default_outbound_tag()
                    .unwrap_or_else(|| "direct".to_string());
                let rules = anovex_api::clash::webui_ext::rules_from_config(config);
                let clash_state = Arc::new(anovex_api::clash::ClashState {
                    connections: built.connections.clone(),
                    router: built.router.clone(),
                    dns: built.dns.clone(),
                    dns_listen: built.dns_listen.clone(),
                    auth: Arc::new(
                        anovex_api::clash::system::AuthManager::new(api_secret)
                            .with_persist_path(secret_path),
                    ),
                    system: {
                        let system = Arc::new(anovex_api::clash::system::SystemState::new(config));
                        system.load_mixin(config_path.as_deref());
                        system
                    },
                    started,
                    started_at: std::time::SystemTime::now(),
                    mode: Arc::new(parking_lot::RwLock::new("rule".to_string())),
                    mixed_port,
                    socks_port,
                    http_port,
                    startup_warnings: Vec::new(),
                    shutdown: shutdown.clone(),
                    probe: built.probe.clone(),
                    config_path,
                    default_final: default_final.clone(),
                    global_selected: Arc::new(parking_lot::RwLock::new(default_final)),
                    supervised,
                    profiles: Arc::new(anovex_api::clash::profiles::ProfileStore::new(profile_dir)),
                    tasks: Arc::new(anovex_api::clash::tasks::TaskRegistry::new()),
                    traffic: Arc::new(anovex_api::clash::TrafficMeter::default()),
                    latency: Arc::new(parking_lot::RwLock::new(std::collections::HashMap::new())),
                    rules: Arc::new(rules),
                    ip_info: Arc::new(parking_lot::RwLock::new(None)),
                    ip_refreshing: Arc::new(std::sync::atomic::AtomicBool::new(false)),
                    ip_sampled_at: Arc::new(std::sync::atomic::AtomicU64::new(0)),
                    transparent_hook: clash_opts
                        .transparent_hook
                        .as_deref()
                        .map(std::path::PathBuf::from),
                    transparent_mode: Arc::new(parking_lot::RwLock::new("off".to_string())),
                });
                let listener = tokio::net::TcpListener::bind(addr).await.map_err(|e| {
                    BuildError::Config(format!("experimental.clash_api.listen: {e}"))
                })?;
                let token = shutdown.clone();
                tasks.push(tokio::spawn(async move {
                    if let Err(e) = anovex_api::serve_clash(listener, clash_state, token).await {
                        tracing::error!(error = %e, "clash api stopped");
                    }
                }));
            }
        }

        // v2ray-compatible StatsService gRPC API (experimental.v2ray_api).
        if let Some(v2ray_opts) = &config.experimental.v2ray_api {
            if !v2ray_opts.listen.is_empty() {
                let addr: std::net::SocketAddr = v2ray_opts.listen.parse().map_err(|e| {
                    BuildError::Config(format!(
                        "experimental.v2ray_api.listen `{}`: {e}",
                        v2ray_opts.listen
                    ))
                })?;
                let stats = Arc::clone(built.connections.stats());
                // Pre-create configured tag counters so they appear in ListStats with zero
                // values even before any traffic flows (v2ray dashboards rely on this).
                if let Some(stats_opts) = &v2ray_opts.stats {
                    if stats_opts.enabled {
                        use anovex_common::stats_registry::traffic_name;
                        for tag in &stats_opts.inbounds {
                            stats.set(&traffic_name("inbound", tag, "uplink"), 0);
                            stats.set(&traffic_name("inbound", tag, "downlink"), 0);
                        }
                        for tag in &stats_opts.outbounds {
                            stats.set(&traffic_name("outbound", tag, "uplink"), 0);
                            stats.set(&traffic_name("outbound", tag, "downlink"), 0);
                        }
                    }
                }
                let listener = tokio::net::TcpListener::bind(addr).await.map_err(|e| {
                    BuildError::Config(format!("experimental.v2ray_api.listen: {e}"))
                })?;
                let token = shutdown.clone();
                let secret = v2ray_opts.secret.clone().unwrap_or_default();
                tasks.push(tokio::spawn(async move {
                    if let Err(e) =
                        anovex_api::v2ray::serve_v2ray(listener, stats, secret, token).await
                    {
                        tracing::error!(error = %e, "v2ray stats api stopped");
                    }
                }));
            }
        }

        for group in &built.urltest_refresh {
            tasks.push(group.spawn_refresh(group.period(), shutdown.clone()));
        }

        // Periodic rule set refresh (`route.rule_set[].update_interval`).
        for refresher in &built.rule_set_refresh {
            tasks.push(refresher.spawn_refresh(shutdown.clone()));
        }

        // AtomDNS-aligned cache requery (`[dns.prewarm]`): keep hot domains warm on an interval.
        if let Some((domains, interval)) = &built.prewarm {
            if let Some(dns) = &built.dns {
                tasks.push(dns.spawn_prewarm(domains.clone(), *interval, shutdown.clone()));
            }
        }

        if let Some(cf) = cache_file {
            let token = shutdown.clone();
            let dns_engine = built.dns.clone();
            let interval = config
                .experimental
                .cache_file
                .flush_interval
                .map(|v| v.get())
                .unwrap_or_else(|| Duration::from_secs(300));
            tasks.push(tokio::spawn(async move {
                let mut ticker = tokio::time::interval(interval);
                ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                loop {
                    tokio::select! {
                        _ = token.cancelled() => break,
                        _ = ticker.tick() => {
                            let dns_cache = dns_engine.as_ref().and_then(|e| e.cache());
                            if let Err(e) = cf.flush(dns_cache) {
                                tracing::warn!(error = %e, "cache file flush failed");
                            }
                        }
                    }
                }
                // Final flush on shutdown so the freshest entries survive a restart.
                let dns_cache = dns_engine.as_ref().and_then(|e| e.cache());
                if let Err(e) = cf.flush(dns_cache) {
                    tracing::warn!(error = %e, "final cache file flush failed");
                }
            }));
        }

        tracing::info!(
            inbounds = built.inbound_tags.len(),
            outbounds = built.outbound_tags.len(),
            rules = built.router.rule_count(),
            "runtime started"
        );

        Ok(Arc::new(Self {
            built,
            recovery,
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

    pub fn recovery(&self) -> Option<&Arc<anovex_recovery::RecoveryEngine>> {
        self.recovery.as_ref()
    }

    pub fn dns_engine(&self) -> Option<&Arc<anovex_dns::engine::DnsEngine>> {
        self.built.dns.as_ref()
    }

    pub fn dns_server(&self) -> Option<&Arc<anovex_dns::server::DnsServer>> {
        self.built.dns_server.as_ref()
    }

    pub fn snapshot(&self) -> CountersSnapshot {
        self.built.counters.snapshot()
    }

    pub fn cancellation(&self) -> CancellationToken {
        self.shutdown.clone()
    }

    pub fn shutdown(&self) {
        self.built.detour_cancel.cancel();
        self.shutdown.cancel();
    }

    /// Waits until every background task has finished after shutdown.
    pub async fn wait(&self) {
        let tasks = std::mem::take(&mut *self.tasks.lock());
        for task in tasks {
            let _ = task.await;
        }
    }

    /// Runs until Ctrl-C or an API-requested shutdown (`POST /service/stop`), then shuts down
    /// gracefully. Waiting on the shutdown token matters: `service_action("stop")` only cancels
    /// it, so without this select the process stayed alive with the data plane stopped.
    pub async fn run_until_ctrl_c(self: Arc<Self>) -> std::io::Result<()> {
        let token = self.shutdown.clone();
        tokio::select! {
            result = tokio::signal::ctrl_c() => {
                result?;
                tracing::info!("shutdown signal received");
            }
            _ = token.cancelled() => {
                tracing::info!("shutdown requested via API");
            }
        }
        self.shutdown();
        self.wait().await;
        Ok(())
    }
}

fn init_logging(config: &Config) {
    use tracing_subscriber::filter::LevelFilter;
    use tracing_subscriber::EnvFilter;

    struct WebuiLogLayer;

    impl<S> tracing_subscriber::Layer<S> for WebuiLogLayer
    where
        S: tracing::Subscriber,
    {
        fn on_event(
            &self,
            event: &tracing::Event<'_>,
            _ctx: tracing_subscriber::layer::Context<'_, S>,
        ) {
            struct Visitor {
                message: String,
            }
            impl tracing::field::Visit for Visitor {
                fn record_debug(
                    &mut self,
                    field: &tracing::field::Field,
                    value: &dyn std::fmt::Debug,
                ) {
                    if field.name() == "message" {
                        self.message = format!("{value:?}");
                    }
                }
            }
            let mut visitor = Visitor {
                message: String::new(),
            };
            event.record(&mut visitor);
            // Keep the WebUI log page focused on core events; dependency chatter (hyper/h2/
            // rustls debug noise) is dropped unless it is a warning or worse.
            let metadata = event.metadata();
            if matches!(
                *metadata.level(),
                tracing::Level::DEBUG | tracing::Level::TRACE
            ) && !metadata.target().starts_with("anovex")
            {
                return;
            }
            let mut message = visitor.message;
            if message.len() >= 2 && message.starts_with('"') && message.ends_with('"') {
                message = message[1..message.len() - 1].to_string();
            }
            anovex_api::clash::logbuf::record(
                metadata.level().as_str(),
                metadata.target(),
                message,
            );
        }
    }

    if config.log.disabled {
        return;
    }
    let level = config
        .log
        .level
        .parse::<LevelFilter>()
        .unwrap_or(LevelFilter::INFO);
    let filter = EnvFilter::builder()
        .with_default_directive(level.into())
        .from_env_lossy();
    let format = config.log.format.to_ascii_lowercase();
    use tracing_subscriber::layer::SubscriberExt;
    use tracing_subscriber::util::SubscriberInitExt;
    use tracing_subscriber::Layer as _;
    let fmt_layer = if format == "json" {
        let layer = tracing_subscriber::fmt::layer().json();
        if config.log.timestamp {
            layer.boxed()
        } else {
            layer.without_time().boxed()
        }
    } else {
        let layer = tracing_subscriber::fmt::layer();
        if config.log.timestamp {
            layer.boxed()
        } else {
            layer.without_time().boxed()
        }
    };
    let _ = tracing_subscriber::registry()
        .with(filter)
        .with(fmt_layer)
        .with(WebuiLogLayer)
        .try_init();
}
