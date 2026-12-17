//! Component construction from the typed configuration.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;

use anovex_common::addr::SocksAddr;
use anovex_common::connection::ConnectionTracker;
use anovex_common::dial::{DirectDialer, DomainResolver};
use anovex_common::stats::Counters;
use anovex_dns::cache::DnsCache;
use anovex_dns::client::h3::H3Transport;
use anovex_dns::client::https::HttpsTransport;
use anovex_dns::client::quic::QuicTransport;
use anovex_dns::client::stream::StreamTransport;
use anovex_dns::client::udp::UdpTransport;
use anovex_dns::client::Exchange;
use anovex_dns::engine::{DnsEngine, DnsEngineConfig};
use anovex_dns::group::GroupExchange;
use anovex_dns::hosts::Hosts;
use anovex_dns::resolver::DnsEngineResolver;
use anovex_dns::router::{compile_dns_rules, DnsRouter, Strategy};
use anovex_dns::server::{DnsServer, DnsServerConfig};
use anovex_match::ruleset::{RuleSetLoader, RuleSetTable};
use anovex_option::dns::{DnsOptions, DnsServer as DnsServerOption};
use anovex_option::outbound::OutboundKind;
use anovex_option::{Config, InboundKind};
use anovex_probe::engine::ProbeConfig;
use anovex_probe::ProbeEngine;
use anovex_protocol::inbound::{Inbound, InboundContext};
use anovex_protocol::{
    BlockOutbound, DirectInbound, DirectOutbound, HttpInbound, HttpOutbound, MixedInbound,
    Socks5Outbound, SocksInbound,
};
use anovex_route::group::{LoadBalanceGroup, SelectorGroup, UrlTestGroup};
use anovex_route::outbound::{Outbound, OutboundRegistry};
use anovex_route::router::RouterBuilder;
use anovex_route::Router;
use parking_lot::RwLock;
use tokio_util::sync::CancellationToken;

/// Converts typed VLESS transport options into the protocol layer's WebSocket config.
/// Callers must have validated that the transport type is `ws`.
/// Which HTTP-based upgrade transport a VLESS/Trojan endpoint requested.
enum HttpTransport {
    Ws(anovex_protocol::transport::WsConfig),
    Upgrade(anovex_protocol::transport::HttpUpgradeConfig),
    Http(anovex_protocol::transport::HttpConfig),
    Grpc(anovex_protocol::grpc::GrpcConfig),
    Http2(anovex_protocol::http2::Http2Config),
}

fn http_transport(
    transport: Option<&anovex_option::transport::TransportOptions>,
) -> Option<HttpTransport> {
    let t = transport?;
    match t.transport_type.as_str() {
        anovex_option::transport::TRANSPORT_WS => {
            Some(HttpTransport::Ws(anovex_protocol::transport::WsConfig {
                path: t.path.clone().unwrap_or_else(|| "/".into()),
                host: t.host.clone(),
                headers: t.headers.clone().unwrap_or_default(),
            }))
        }
        anovex_option::transport::TRANSPORT_HTTPUPGRADE => Some(HttpTransport::Upgrade(
            anovex_protocol::transport::HttpUpgradeConfig {
                path: t.path.clone().unwrap_or_else(|| "/".into()),
                host: t.host.clone(),
                headers: t.headers.clone().unwrap_or_default(),
            },
        )),
        anovex_option::transport::TRANSPORT_HTTP => Some(HttpTransport::Http(
            anovex_protocol::transport::HttpConfig {
                path: t.path.clone().unwrap_or_else(|| "/".into()),
                host: t.host.clone(),
                headers: t.headers.clone().unwrap_or_default(),
                method: t.method.clone(),
            },
        )),
        anovex_option::transport::TRANSPORT_GRPC => {
            Some(HttpTransport::Grpc(anovex_protocol::grpc::GrpcConfig {
                service_name: t.service_name.clone().unwrap_or_default(),
            }))
        }
        anovex_option::transport::TRANSPORT_HTTP2 => {
            Some(HttpTransport::Http2(anovex_protocol::http2::Http2Config {
                path: t.path.clone().unwrap_or_else(|| "/".into()),
                host: t.host.clone(),
            }))
        }
        _ => None,
    }
}

/// Builds a QUIC outbound transport client when the requested transport type is `quic`.
/// QUIC owns its UDP socket and TLS 1.3 layer, so it is constructed separately from the
/// HTTP-based upgrade transports handled by [`http_transport`].
fn quic_client(
    transport: Option<&anovex_option::transport::TransportOptions>,
    server: &SocksAddr,
    server_name: Option<String>,
    alpn: Vec<String>,
    insecure: bool,
    timeout: Duration,
    psn_resolver: Option<Arc<dyn DomainResolver>>,
) -> Result<Option<Arc<anovex_protocol::quic::QuicClient>>, BuildError> {
    let Some(t) = transport else {
        return Ok(None);
    };
    if t.transport_type != anovex_option::transport::TRANSPORT_QUIC {
        return Ok(None);
    }
    let config = anovex_protocol::quic::QuicConfig {
        idle_timeout: t.idle_timeout.map(|d| d.get()),
    };
    let client = anovex_protocol::quic::QuicClient::new(
        server.clone(),
        server_name,
        alpn,
        insecure,
        timeout,
        &config,
    )
    .map_err(BuildError::Config)?
    .with_resolver(psn_resolver);
    Ok(Some(Arc::new(client)))
}

/// Translates the TOML recovery section into a live engine bound to this runtime's components.
pub fn recovery(
    config: &anovex_option::Config,
    built: &Built,
) -> Result<Option<Arc<anovex_recovery::RecoveryEngine>>, BuildError> {
    use anovex_recovery::engine::{BackoffStrategy, RecoveryConfig};
    let opts = &config.recovery;
    if !opts.enabled {
        return Ok(None);
    }
    let strategy = match opts.backoff.as_str() {
        "exponential" => BackoffStrategy::Exponential,
        "linear" => BackoffStrategy::Linear,
        "fixed" => BackoffStrategy::Fixed,
        other => {
            return Err(BuildError::Config(format!(
                "recovery.backoff: unsupported strategy '{other}'"
            )))
        }
    };
    let handler =
        crate::recovery::RuntimeHandler::new(built.dns.clone(), built.router.clone(), config);
    let cfg = RecoveryConfig {
        enabled: true,
        max_retries: opts.max_retries,
        retry_interval: opts.retry_interval.get(),
        strategy,
        max_backoff: opts.max_backoff.get(),
        breaker_threshold: opts.breaker_threshold,
        breaker_cooldown: opts.cooldown.get(),
    };
    Ok(Some(anovex_recovery::RecoveryEngine::new(cfg, handler)))
}

pub struct Built {
    pub dns: Option<Arc<DnsEngine>>,
    pub dns_server: Option<Arc<DnsServer>>,
    /// `host:port` the built-in DNS server listens on (`None` when auto-listen is off).
    pub dns_listen: Option<String>,
    pub probe: Arc<ProbeEngine>,
    pub router: Arc<Router>,
    pub inbounds: Vec<Arc<dyn Inbound>>,
    pub inbound_context: InboundContext,
    /// Per-inbound sniff policy, index-aligned with `inbounds`.
    pub inbound_sniff: Vec<anovex_protocol::inbound::sniff::SniffConfig>,
    pub inbound_tags: Vec<String>,
    pub outbound_tags: Vec<String>,
    pub counters: Arc<Counters>,
    pub connections: Arc<ConnectionTracker>,
    /// One entry per `urltest` outbound: with several groups, a single slot meant only the
    /// last configured group ever got a refresher and the others stayed pinned to member 0.
    pub urltest_refresh: Vec<Arc<RefreshHandle>>,
    /// `[dns.prewarm]` requery job: (domains, interval); spawned with the runtime token.
    pub prewarm: Option<(Vec<String>, Duration)>,
    /// Rule sets configured with `update_interval`, refreshed in place by the runtime.
    pub rule_set_refresh: Vec<RuleSetRefresh>,
    /// Cancels the loopback listeners that implement outbound `detour`.
    pub detour_cancel: CancellationToken,
}

pub struct RefreshHandle {
    group: Arc<UrlTestGroup>,
    period: Duration,
}

impl RefreshHandle {
    pub fn period(&self) -> Duration {
        self.period
    }
    pub fn spawn_refresh(
        &self,
        period: Duration,
        cancel: tokio_util::sync::CancellationToken,
    ) -> tokio::task::JoinHandle<()> {
        self.group.spawn_refresh(period, cancel)
    }
}

#[derive(Debug, thiserror::Error)]
pub enum BuildError {
    #[error("configuration error: {0}")]
    Config(String),
    #[error("unsupported feature: {0}")]
    Unsupported(String),
    #[error("inbound error: {0}")]
    Inbound(String),
    #[error("dns error: {0}")]
    Dns(String),
    #[error("route error: {0}")]
    Route(String),
    #[error("probe error: {0}")]
    Probe(String),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
}

/// Periodic refresher for a rule set configured with `update_interval`.
pub struct RuleSetRefresh {
    loader: RuleSetLoader,
    table: Arc<RuleSetTable>,
    opt: anovex_option::route::RuleSetOptions,
    period: Duration,
}

impl RuleSetRefresh {
    pub fn period(&self) -> Duration {
        self.period
    }
    /// Reloads the set on every interval tick, swapping the compiled set in place so existing
    /// router/DNS rules pick up changes without a restart. Failures keep the previous set.
    pub fn spawn_refresh(
        &self,
        cancel: tokio_util::sync::CancellationToken,
    ) -> tokio::task::JoinHandle<()> {
        let loader = self.loader.clone();
        let table = Arc::clone(&self.table);
        let opt = self.opt.clone();
        let period = self.period;
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(period);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            // The startup load just happened; skip the immediate first tick.
            ticker.tick().await;
            loop {
                tokio::select! {
                    _ = cancel.cancelled() => break,
                    _ = ticker.tick() => {
                        match loader.load(&opt).await {
                            Ok(set) => {
                                tracing::info!(tag = %opt.tag, "rule set refreshed");
                                table.insert(Arc::new(set));
                            }
                            Err(e) => tracing::warn!(
                                tag = %opt.tag,
                                error = %e,
                                "rule set refresh failed, keeping previous set"
                            ),
                        }
                    }
                }
            }
        })
    }
}

/// Loads every configured rule set (inline, local file or remote download) into the shared table
/// before routers and DNS are compiled. Remote sets are cached on disk by `RuleSetLoader`.
/// Returns periodic refreshers for sets that configure `update_interval`.
async fn load_rule_sets(
    config: &Config,
    table: &Arc<RuleSetTable>,
) -> Result<Vec<RuleSetRefresh>, BuildError> {
    if config.route.rule_set.is_empty() {
        return Ok(Vec::new());
    }
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(30))
        .build()
        .map_err(|e| BuildError::Route(format!("rule set HTTP client: {e}")))?;
    let cache_dir = std::env::temp_dir().join("anovex-rule-sets");
    let loader = RuleSetLoader::new(client, cache_dir);
    let mut refreshers = Vec::new();
    for opt in &config.route.rule_set {
        let set = loader
            .load(opt)
            .await
            .map_err(|e| BuildError::Route(format!("rule set `{}`: {e}", opt.tag)))?;
        table.insert(Arc::new(set));
        if let Some(interval) = &opt.update_interval {
            if !interval.get().is_zero() && opt.set_type != "inline" {
                refreshers.push(RuleSetRefresh {
                    loader: loader.clone(),
                    table: Arc::clone(table),
                    opt: opt.clone(),
                    period: interval.get(),
                });
            }
        }
    }
    Ok(refreshers)
}

pub async fn build(config: &Config, counters: Arc<Counters>) -> Result<Built, BuildError> {
    let rule_sets = Arc::new(RuleSetTable::new());
    let rule_set_refresh = load_rule_sets(config, &rule_sets).await?;

    // Proxy-server nameserver (Mihomo `proxy-server-nameserver`): a private, direct-only DNS
    // engine used EXCLUSIVELY for outbound node-server domains. It must exist before outbounds
    // so their dialers can be scoped to it; it never routes through a proxy (validation
    // rejects detour there), so node-domain resolution cannot loop.
    let psn_resolver = build_proxy_server_resolver(config, counters.clone())?;

    // Build order matters for DNS detour: outbounds must exist before the DNS transports that
    // tunnel through them. Probe is built first (it does not need DNS yet), outbounds next, then
    // DNS (which may reference an outbound by tag), and finally the probe gets its DNS engine.
    let probe = build_probe(config, counters.clone())?;

    // Legacy geoip.dat / geosite.dat databases are loaded once and shared by the
    // route router and the DNS router. The core provisions missing files from its
    // built-in/accelerated mirror sources before load; absent/empty databases leave geo
    // rules unmatched (never a start-up failure); a malformed one is a hard error.
    let geo_paths = crate::geo::GeoUpdater::new()
        .map_err(BuildError::Route)?
        .ensure(config)
        .await;
    let geoip_owned = geo_paths
        .geoip
        .as_ref()
        .map(|p| p.to_string_lossy().into_owned());
    let geosite_owned = geo_paths
        .geosite
        .as_ref()
        .map(|p| p.to_string_lossy().into_owned());
    // Protobuf `.dat` parsing is CPU-bound and can be tens of megabytes; keep it off the
    // async worker threads.
    let geo = {
        let geoip_for_load = geoip_owned.clone();
        let geosite_for_load = geosite_owned.clone();
        let parsed = tokio::task::spawn_blocking(move || {
            anovex_match::GeoDatabase::from_paths(
                geoip_for_load.as_deref(),
                geosite_for_load.as_deref(),
            )
        })
        .await
        .map_err(|e| BuildError::Dns(format!("geo database task failed: {e}")))?;
        match parsed {
            Ok(db) => Arc::new(db),
            Err(e) => return Err(BuildError::Dns(format!("geo database: {e}"))),
        }
    };
    if geo.is_empty() && geo_rules_exist(config) {
        tracing::warn!(
            "geo rules are configured but no GeoIP/GeoSite database is loaded; \
             every geoip/geosite rule will be unmatched and traffic falls through \
             to the final outbound. Check route.geoip.path / route.geosite.path and \
             their download_urls (all sources failed or are disabled)."
        );
    }

    let mut urltest_refresh = Vec::new();
    let (outbounds, router, outbound_tags, outbound_registry, detour_cancel) = build_route(
        config,
        rule_sets.clone(),
        &probe,
        &mut urltest_refresh,
        psn_resolver,
        Arc::clone(&geo),
    )
    .await?;
    let _ = outbounds;

    let (dns, dns_server, dns_listen) = build_dns(
        &config.dns,
        rule_sets.clone(),
        counters.clone(),
        &outbound_registry,
        geo,
    )?;
    if let Some(engine) = &dns {
        probe.set_dns_engine(Arc::clone(engine));
    }
    let prewarm = config.dns.prewarm.as_ref().map(|p| {
        (
            p.domains.clone(),
            p.interval
                .map(|d| d.get())
                .unwrap_or_else(|| Duration::from_secs(300)),
        )
    });

    let udp_timeout = Duration::from_secs(60);
    let process_lookup = if config.route.find_process {
        Some(Arc::new(anovex_platform::process::ProcessLookup::new()))
    } else {
        None
    };
    let connections = Arc::new(ConnectionTracker::default());
    let inbound_context = InboundContext {
        tag: String::new(),
        router: Arc::clone(&router),
        dns: dns.clone(),
        counters: counters.clone(),
        udp_timeout,
        auth_users: Vec::new(),
        process_lookup,
        connections: connections.clone(),
        sniff: anovex_protocol::inbound::sniff::SniffConfig::default(),
    };

    let mut inbounds: Vec<Arc<dyn Inbound>> = Vec::new();
    let mut inbound_sniff: Vec<anovex_protocol::inbound::sniff::SniffConfig> = Vec::new();
    let mut inbound_tags = Vec::new();
    for inbound in &config.inbounds {
        inbound_sniff.push(sniff_config_for(&inbound.kind).unwrap_or(
            anovex_protocol::inbound::sniff::SniffConfig {
                enabled: false,
                ..Default::default()
            },
        ));
        let object: Arc<dyn Inbound> = match &inbound.kind {
            InboundKind::Socks(opts) => Arc::new(SocksInbound::new(
                inbound.tag.clone(),
                opts.listen.clone().unwrap_or_else(|| "127.0.0.1".into()),
                opts.listen_port.unwrap_or(1080),
                opts.users
                    .iter()
                    .map(|u| (u.username.clone(), u.password.clone()))
                    .collect(),
                opts.udp_timeout.map(|v| v.get()).unwrap_or(udp_timeout),
            )),
            InboundKind::Http(opts) => Arc::new(HttpInbound::new(
                inbound.tag.clone(),
                opts.listen.clone().unwrap_or_else(|| "127.0.0.1".into()),
                opts.listen_port.unwrap_or(8080),
                opts.users
                    .iter()
                    .map(|u| (u.username.clone(), u.password.clone()))
                    .collect(),
            )),
            InboundKind::Mixed(opts) => Arc::new(MixedInbound::new(
                inbound.tag.clone(),
                opts.listen.clone().unwrap_or_else(|| "127.0.0.1".into()),
                opts.listen_port.unwrap_or(1080),
                opts.users
                    .iter()
                    .map(|u| (u.username.clone(), u.password.clone()))
                    .collect(),
            )),
            InboundKind::Direct(opts) => {
                let address = opts.override_address.clone().ok_or_else(|| {
                    BuildError::Config("direct inbound requires override_address".into())
                })?;
                Arc::new(DirectInbound::new(
                    inbound.tag.clone(),
                    opts.listen.clone().unwrap_or_else(|| "127.0.0.1".into()),
                    opts.listen_port.unwrap_or(0),
                    address,
                    opts.override_port.unwrap_or(0),
                ))
            }
            InboundKind::Shadowsocks(opts) => {
                use anovex_protocol::shadow::{SsKey, SsMethod};
                let method = SsMethod::parse(&opts.method).ok_or_else(|| {
                    BuildError::Config(format!("unsupported shadowsocks method {}", opts.method))
                })?;
                Arc::new(anovex_protocol::inbound::shadow::ShadowsocksInbound::new(
                    inbound.tag.clone(),
                    opts.listen.clone().unwrap_or_else(|| "127.0.0.1".into()),
                    opts.listen_port.unwrap_or(0),
                    SsKey::new(&opts.password, method),
                    std::time::Duration::from_secs(10),
                ))
            }
            InboundKind::Trojan(opts) => {
                let tls = opts
                    .tls
                    .as_ref()
                    .ok_or_else(|| BuildError::Config("trojan inbound requires tls".into()))?;
                let cert_pem =
                    read_pem(tls.certificate_path.as_deref(), tls.certificate.as_deref())?;
                let key_pem = read_pem(tls.key_path.as_deref(), tls.key.as_deref())?;
                let alpn = tls.alpn.clone().unwrap_or_default();
                let is_quic = opts
                    .transport
                    .as_ref()
                    .map(|t| t.transport_type == anovex_option::transport::TRANSPORT_QUIC)
                    .unwrap_or(false);
                if is_quic {
                    let quic_config =
                        anovex_protocol::quic::quic_server_config(&cert_pem, &key_pem, &alpn)
                            .map_err(BuildError::Io)?;
                    let inbound = anovex_protocol::inbound::trojan::TrojanInbound::new(
                        inbound.tag.clone(),
                        opts.listen.clone().unwrap_or_else(|| "127.0.0.1".into()),
                        opts.listen_port.unwrap_or(0),
                        opts.password.clone(),
                        None,
                        Duration::from_secs(10),
                    )
                    .with_quic(quic_config);
                    Arc::new(inbound)
                } else {
                    let config =
                        anovex_protocol::tls_server::server_config(&cert_pem, &key_pem, &alpn)
                            .map_err(BuildError::Io)?;
                    let inbound = anovex_protocol::inbound::trojan::TrojanInbound::new(
                        inbound.tag.clone(),
                        opts.listen.clone().unwrap_or_else(|| "127.0.0.1".into()),
                        opts.listen_port.unwrap_or(0),
                        opts.password.clone(),
                        Some(tokio_rustls::TlsAcceptor::from(config)),
                        Duration::from_secs(10),
                    );
                    Arc::new(match http_transport(opts.transport.as_ref()) {
                        Some(HttpTransport::Ws(ws)) => inbound.with_ws(ws),
                        Some(HttpTransport::Upgrade(hu)) => inbound.with_http_upgrade(hu),
                        Some(HttpTransport::Http(h)) => inbound.with_http(h),
                        Some(HttpTransport::Grpc(g)) => inbound.with_grpc(g),
                        Some(HttpTransport::Http2(h)) => inbound.with_http2(h),
                        None => inbound,
                    })
                }
            }
            InboundKind::Vless(opts) => {
                let mut users = Vec::with_capacity(opts.users.len());
                for user in &opts.users {
                    let uuid = anovex_protocol::vless::parse_uuid(&user.uuid)
                        .map_err(|e| BuildError::Config(format!("vless uuid: {e}")))?;
                    users.push(uuid);
                }
                let is_quic = opts
                    .transport
                    .as_ref()
                    .map(|t| t.transport_type == anovex_option::transport::TRANSPORT_QUIC)
                    .unwrap_or(false);
                let mut quic_config = None;
                let acceptor = match &opts.tls {
                    Some(tls) if tls.enabled => {
                        let cert_pem =
                            read_pem(tls.certificate_path.as_deref(), tls.certificate.as_deref())?;
                        let key_pem = read_pem(tls.key_path.as_deref(), tls.key.as_deref())?;
                        let alpn = tls.alpn.clone().unwrap_or_default();
                        if is_quic {
                            quic_config = Some(
                                anovex_protocol::quic::quic_server_config(
                                    &cert_pem, &key_pem, &alpn,
                                )
                                .map_err(BuildError::Io)?,
                            );
                            None
                        } else {
                            let config = anovex_protocol::tls_server::server_config(
                                &cert_pem, &key_pem, &alpn,
                            )?;
                            Some(tokio_rustls::TlsAcceptor::from(config))
                        }
                    }
                    _ => {
                        if is_quic {
                            return Err(BuildError::Config(
                                "vless QUIC inbound requires tls with certificate/key".into(),
                            ));
                        }
                        None
                    }
                };
                let inbound = anovex_protocol::inbound::vless::VlessInbound::new(
                    inbound.tag.clone(),
                    opts.listen.clone().unwrap_or_else(|| "127.0.0.1".into()),
                    opts.listen_port.unwrap_or(0),
                    users,
                    acceptor,
                    Duration::from_secs(10),
                );
                Arc::new(if let Some(quic_config) = quic_config {
                    inbound.with_quic(quic_config)
                } else {
                    match http_transport(opts.transport.as_ref()) {
                        Some(HttpTransport::Ws(ws)) => inbound.with_ws(ws),
                        Some(HttpTransport::Upgrade(hu)) => inbound.with_http_upgrade(hu),
                        Some(HttpTransport::Http(h)) => inbound.with_http(h),
                        Some(HttpTransport::Grpc(g)) => inbound.with_grpc(g),
                        Some(HttpTransport::Http2(h)) => inbound.with_http2(h),
                        None => inbound,
                    }
                })
            }
            InboundKind::Vmess(opts) => {
                let mut users = Vec::with_capacity(opts.users.len());
                for user in &opts.users {
                    let uuid = anovex_protocol::vless::parse_uuid(&user.uuid)
                        .map_err(|e| BuildError::Config(format!("vmess uuid: {e}")))?;
                    users.push(uuid);
                }
                let acceptor = match &opts.tls {
                    Some(tls) if tls.enabled => {
                        let cert_pem =
                            read_pem(tls.certificate_path.as_deref(), tls.certificate.as_deref())?;
                        let key_pem = read_pem(tls.key_path.as_deref(), tls.key.as_deref())?;
                        let alpn = tls.alpn.clone().unwrap_or_default();
                        let config =
                            anovex_protocol::tls_server::server_config(&cert_pem, &key_pem, &alpn)?;
                        Some(tokio_rustls::TlsAcceptor::from(config))
                    }
                    _ => None,
                };
                Arc::new(anovex_protocol::inbound::vmess::VmessInbound::new(
                    inbound.tag.clone(),
                    opts.listen.clone().unwrap_or_else(|| "127.0.0.1".into()),
                    opts.listen_port.unwrap_or(0),
                    users,
                    acceptor,
                    Duration::from_secs(10),
                ))
            }
            InboundKind::Naive(opts) => {
                let tls = opts
                    .tls
                    .as_ref()
                    .filter(|t| t.enabled)
                    .ok_or_else(|| BuildError::Config("naive inbound requires TLS".into()))?;
                let cert_pem =
                    read_pem(tls.certificate_path.as_deref(), tls.certificate.as_deref())?;
                let key_pem = read_pem(tls.key_path.as_deref(), tls.key.as_deref())?;
                let alpn = tls.alpn.clone().unwrap_or_else(|| vec!["h2".to_string()]);
                let config =
                    anovex_protocol::tls_server::server_config(&cert_pem, &key_pem, &alpn)?;
                let acceptor = tokio_rustls::TlsAcceptor::from(config);
                let users = opts
                    .users
                    .iter()
                    .map(|u| (u.username.clone(), u.password.clone()))
                    .collect();
                Arc::new(anovex_protocol::inbound::naive::NaiveInbound::new(
                    inbound.tag.clone(),
                    opts.listen.clone().unwrap_or_else(|| "127.0.0.1".into()),
                    opts.listen_port.unwrap_or(0),
                    users,
                    acceptor,
                    Duration::from_secs(10),
                ))
            }
            InboundKind::AnyTls(opts) => {
                let tls = opts
                    .tls
                    .as_ref()
                    .filter(|t| t.enabled)
                    .ok_or_else(|| BuildError::Config("anytls inbound requires TLS".into()))?;
                let cert_pem =
                    read_pem(tls.certificate_path.as_deref(), tls.certificate.as_deref())?;
                let key_pem = read_pem(tls.key_path.as_deref(), tls.key.as_deref())?;
                let alpn = tls.alpn.clone().unwrap_or_default();
                let config =
                    anovex_protocol::tls_server::server_config(&cert_pem, &key_pem, &alpn)?;
                let acceptor = tokio_rustls::TlsAcceptor::from(config);
                Arc::new(anovex_protocol::inbound::anytls::AnyTlsInbound::new(
                    inbound.tag.clone(),
                    opts.listen.clone().unwrap_or_else(|| "127.0.0.1".into()),
                    opts.listen_port.unwrap_or(0),
                    opts.password.clone(),
                    acceptor,
                    Duration::from_secs(10),
                ))
            }
            InboundKind::ShadowTls(opts) => {
                // Resolve the inner inbound this tunnel hands decrypted bytes to. Validation
                // guarantees the tag exists and exposes a TCP listen_port.
                let detour_tag = opts.detour.clone().unwrap_or_default();
                let detour_inbound = config
                    .inbounds
                    .iter()
                    .find(|candidate| candidate.tag == detour_tag)
                    .ok_or_else(|| {
                        BuildError::Config(format!(
                            "shadowtls inbound `{}` detours to unknown inbound `{detour_tag}`",
                            inbound.tag
                        ))
                    })?;
                let (detour_host, detour_port) = detour_inbound.listen_addr().ok_or_else(|| {
                    BuildError::Config(format!(
                        "shadowtls detour inbound `{detour_tag}` has no TCP listener"
                    ))
                })?;
                let detour_host = if detour_host.is_empty() {
                    "127.0.0.1"
                } else {
                    detour_host
                };
                let detour: std::net::SocketAddr = format!("{detour_host}:{detour_port}")
                    .parse()
                    .map_err(|_| {
                    BuildError::Config(format!(
                        "shadowtls detour inbound `{detour_tag}` listen address is not an IP"
                    ))
                })?;

                let handshake = opts.handshake.as_ref();
                let handshake_server = match handshake {
                    Some(entry) => parse_host_addr(&entry.server, entry.server_port.unwrap_or(443)),
                    // wildcard_sni resolves the decoy from the client's SNI at runtime; the
                    // fallback address is only a placeholder and never dialed.
                    None => SocksAddr::new_domain("localhost", 443),
                };
                let handshake_for_server_name = opts
                    .handshake_for_server_name
                    .as_ref()
                    .map(|entries| {
                        entries
                            .iter()
                            .map(|(sni, entry)| {
                                (
                                    sni.clone(),
                                    parse_host_addr(
                                        &entry.server,
                                        entry.server_port.unwrap_or(443),
                                    ),
                                )
                            })
                            .collect()
                    })
                    .unwrap_or_default();
                let wildcard_sni = match opts.wildcard_sni.as_deref().unwrap_or("off") {
                    "authed" => anovex_protocol::shadowtls::WildcardSni::Authed,
                    "all" => anovex_protocol::shadowtls::WildcardSni::All,
                    _ => anovex_protocol::shadowtls::WildcardSni::Off,
                };
                let server_config = anovex_protocol::shadowtls::ShadowTlsServerConfig {
                    users: opts
                        .users
                        .iter()
                        .map(|u| (u.name.clone().unwrap_or_default(), u.password.clone()))
                        .collect(),
                    handshake_server,
                    handshake_for_server_name,
                    strict_mode: opts.strict_mode,
                    wildcard_sni,
                    handshake_timeout: Duration::from_secs(10),
                };
                Arc::new(anovex_protocol::inbound::shadowtls::ShadowTlsInbound::new(
                    inbound.tag.clone(),
                    opts.listen.clone().unwrap_or_else(|| "127.0.0.1".into()),
                    opts.listen_port.unwrap_or(0),
                    server_config,
                    detour,
                    Duration::from_secs(10),
                ))
            }
            InboundKind::Hysteria2(opts) => {
                let tls =
                    opts.tls.as_ref().filter(|t| t.enabled).ok_or_else(|| {
                        BuildError::Config("hysteria2 inbound requires TLS".into())
                    })?;
                let cert_pem =
                    read_pem(tls.certificate_path.as_deref(), tls.certificate.as_deref())?;
                let key_pem = read_pem(tls.key_path.as_deref(), tls.key.as_deref())?;
                let alpn = tls.alpn.clone().unwrap_or_default();
                let passwords = opts.users.iter().map(|u| u.password.clone()).collect();
                let down_mbps = if opts.ignore_client_bandwidth {
                    0
                } else {
                    opts.down_mbps.unwrap_or(0)
                };
                Arc::new(
                    anovex_protocol::inbound::hysteria2::Hysteria2Inbound::new(
                        inbound.tag.clone(),
                        opts.listen.clone().unwrap_or_else(|| "127.0.0.1".into()),
                        opts.listen_port.unwrap_or(0),
                        passwords,
                        down_mbps,
                        &cert_pem,
                        &key_pem,
                        alpn,
                        Duration::from_secs(10),
                    )
                    .map_err(|e| BuildError::Config(e.to_string()))?,
                )
            }
            InboundKind::Tuic(opts) => {
                let tls = opts
                    .tls
                    .as_ref()
                    .filter(|t| t.enabled)
                    .ok_or_else(|| BuildError::Config("tuic inbound requires TLS".into()))?;
                let cert_pem =
                    read_pem(tls.certificate_path.as_deref(), tls.certificate.as_deref())?;
                let key_pem = read_pem(tls.key_path.as_deref(), tls.key.as_deref())?;
                let alpn = tls.alpn.clone().unwrap_or_default();
                let mut users = Vec::with_capacity(opts.users.len());
                for u in &opts.users {
                    let parsed = anovex_protocol::vless::parse_uuid(&u.uuid)
                        .map_err(|e| BuildError::Config(format!("tuic user uuid: {e}")))?;
                    users.push((parsed, u.password.clone()));
                }
                let auth_timeout = opts
                    .auth_timeout
                    .map(|d| d.0)
                    .unwrap_or(Duration::from_secs(10));
                Arc::new(
                    anovex_protocol::inbound::tuic::TuicInbound::new(
                        inbound.tag.clone(),
                        opts.listen.clone().unwrap_or_else(|| "127.0.0.1".into()),
                        opts.listen_port.unwrap_or(0),
                        users,
                        opts.congestion_control.clone(),
                        auth_timeout,
                        &cert_pem,
                        &key_pem,
                        alpn,
                    )
                    .map_err(|e| BuildError::Config(e.to_string()))?,
                )
            }
            InboundKind::Tun(opts) => {
                let name = opts
                    .interface_name
                    .clone()
                    .unwrap_or_else(|| "anovex0".into());
                let mtu = opts.mtu.unwrap_or(1500) as usize;
                // The kernel drops routes bound to a deleted netdev, so the device programs its own
                // policy route; an external script would have to re-run after every respawn.
                let policy_route =
                    opts.auto_route
                        .unwrap_or(true)
                        .then(|| anovex_platform::tun::TunPolicyRoute {
                            fwmark: opts.route_mark.unwrap_or(0x163),
                            table: opts.route_table.unwrap_or(105),
                            priority: opts.route_rule_priority.unwrap_or(105),
                        });
                Arc::new(anovex_protocol::inbound::tun::TunInbound::new(
                    inbound.tag.clone(),
                    name,
                    mtu,
                    policy_route,
                ))
            }
            InboundKind::Redirect(opts) | InboundKind::Tproxy(opts) => {
                let transparent_kind = if matches!(inbound.kind, InboundKind::Redirect(_)) {
                    anovex_protocol::inbound::transparent::TransparentKind::Redirect
                } else {
                    anovex_protocol::inbound::transparent::TransparentKind::Tproxy
                };
                Arc::new(
                    anovex_protocol::inbound::transparent::TransparentInbound::new(
                        inbound.tag.clone(),
                        transparent_kind,
                        opts.listen.clone().unwrap_or_else(|| "0.0.0.0".into()),
                        opts.listen_port.unwrap_or(0),
                    ),
                )
            }
        };
        inbound_tags.push(inbound.tag.clone());
        inbounds.push(object);
    }

    Ok(Built {
        dns,
        dns_server,
        dns_listen,
        probe,
        router,
        inbounds,
        inbound_context,
        inbound_tags,
        outbound_tags,
        counters,
        connections,
        urltest_refresh,
        prewarm,
        rule_set_refresh,
        inbound_sniff,
        detour_cancel,
    })
}

/// Per-inbound sniff policy for inbounds whose data plane peeks application bytes.
/// Other inbound types return `None` (their decrypted targets already carry a domain).
fn sniff_config_for(kind: &InboundKind) -> Option<anovex_protocol::inbound::sniff::SniffConfig> {
    let (enabled, override_destination) = match kind {
        InboundKind::Socks(o) => (o.sniff, o.sniff_override_destination),
        InboundKind::Http(o) => (o.sniff, o.sniff_override_destination),
        InboundKind::Mixed(o) => (o.sniff, o.sniff_override_destination),
        InboundKind::Direct(o) => (o.sniff, o.sniff_override_destination),
        InboundKind::Redirect(o) | InboundKind::Tproxy(o) => {
            (o.sniff, o.sniff_override_destination)
        }
        _ => return None,
    };
    Some(anovex_protocol::inbound::sniff::SniffConfig {
        enabled,
        override_destination,
        ..Default::default()
    })
}

type DnsBuild = (
    Option<Arc<DnsEngine>>,
    Option<Arc<DnsServer>>,
    Option<String>,
);

/// Loopback port used by `dns.auto_listen` when no explicit `listen_port` is configured.
pub const DEFAULT_AUTO_LISTEN_PORT: u16 = 1053;

#[derive(Debug)]
struct SequentialFallbackExchange {
    tag: String,
    upstreams: Vec<Arc<dyn Exchange>>,
}

#[async_trait::async_trait]
impl Exchange for SequentialFallbackExchange {
    async fn exchange(
        &self,
        query: &anovex_dns::Message,
    ) -> Result<anovex_dns::Message, anovex_dns::client::DnsError> {
        let mut last_err = anovex_dns::client::DnsError::NoServer("no upstreams configured".into());
        for upstream in &self.upstreams {
            match upstream.exchange(query).await {
                Ok(resp) => return Ok(resp),
                Err(err) => last_err = err,
            }
        }
        Err(last_err)
    }

    fn tag(&self) -> &str {
        &self.tag
    }

    fn kind(&self) -> &'static str {
        "fallback"
    }
}

/// Pure IP-only public DNS bootstrap resolver (`223.5.5.5`, `119.29.29.29`, `1.1.1.1`, `8.8.8.8`).
/// Never touches system `getaddrinfo` or any proxy outbound, preventing circular dependencies
/// when resolving domain-based encrypted DNS (`https://dns.alidns.com/dns-query`, `tls://dot.pub`).
fn build_bootstrap_resolver(timeout: Duration, counters: Arc<Counters>) -> Arc<dyn DomainResolver> {
    const BOOTSTRAP_IPS: &[(&str, &str)] = &[
        ("bs-ali", "223.5.5.5"),
        ("bs-dnspod", "119.29.29.29"),
        ("bs-cf", "1.1.1.1"),
        ("bs-google", "8.8.8.8"),
    ];
    let dialer = DirectDialer::new("dns-bootstrap", timeout);
    let mut upstreams: Vec<Arc<dyn Exchange>> = Vec::with_capacity(BOOTSTRAP_IPS.len());
    for (tag, ip) in BOOTSTRAP_IPS {
        let addr = parse_host_addr(ip, 53);
        upstreams.push(Arc::new(UdpTransport::new(
            (*tag).to_string(),
            addr,
            dialer.clone(),
            timeout,
            None,
        )));
    }
    let fallback: Arc<dyn Exchange> = Arc::new(SequentialFallbackExchange {
        tag: "bootstrap".into(),
        upstreams,
    });
    let mut transports = HashMap::new();
    transports.insert("bootstrap".to_string(), fallback);
    let router = DnsRouter::new(
        Vec::new(),
        Some("bootstrap".into()),
        transports,
        Arc::new(Hosts::new()),
        Strategy::PreferIpv4,
        Arc::new(RuleSetTable::new()),
    );
    let engine = DnsEngine::new(DnsEngineConfig {
        router: Arc::new(router),
        cache: Some(DnsCache::new(256, 30, 3600)),
        timeout,
        retries: 1,
        counters,
        reverse_mapping: false,
        client_subnet: None,
        optimistic_window: None,
    });
    DnsEngineResolver::new(engine) as Arc<dyn DomainResolver>
}

/// True when any route/DNS rule references a geo matcher. Used to warn when such
/// rules are present but no GeoIP/GeoSite database was loaded, because otherwise
/// they silently go unmatched and all traffic falls through to the final outbound.
fn geo_rules_exist(config: &Config) -> bool {
    fn rule_has_geo(rule: &anovex_option::rule::Rule) -> bool {
        rule.geoip.is_some()
            || rule.geosite.is_some()
            || rule.source_geoip.is_some()
            || rule
                .rules
                .as_ref()
                .is_some_and(|nested| nested.iter().any(rule_has_geo))
    }
    config.route.rules.iter().any(rule_has_geo) || config.dns.rules.iter().any(rule_has_geo)
}

fn collect_node_hosts(config: &Config) -> HashSet<String> {
    let mut hosts = HashSet::new();
    for ob in &config.outbounds {
        if let Some(server) = ob.raw.get("server").and_then(|v| v.as_str()) {
            let host = server.trim();
            if host.parse::<std::net::IpAddr>().is_err() && !host.is_empty() {
                hosts.insert(host.trim_end_matches('.').to_ascii_lowercase());
            }
        }
    }
    hosts
}

/// Builds the dedicated node-domain resolver (`dns.proxy_server_nameserver`). Configured or
/// subscription-delivered upstreams win exclusively; otherwise the built-in domestic DoH fallback applies
/// (disable with `proxy_server_nameserver_fallback = false`). The engine is direct-only (no
/// detour is accepted at validation) with its own cache and no rules, and encrypted DNS hostnames
/// resolve strictly via the IP-only public bootstrapper so it cannot loop through a proxy or system DNS.
fn build_proxy_server_resolver(
    config: &Config,
    counters: Arc<Counters>,
) -> Result<Option<Arc<dyn DomainResolver>>, BuildError> {
    let opts = &config.dns;
    let allowed = collect_node_hosts(config);
    let mut servers = opts.proxy_server_nameserver.clone();
    if servers.is_empty() {
        if !opts.proxy_server_nameserver_fallback {
            return Ok(None);
        }
        servers = anovex_option::dns::default_proxy_server_nameserver();
    }
    let timeout = opts
        .timeout
        .map(|v| v.get())
        .unwrap_or_else(|| Duration::from_secs(5));
    let bootstrap = build_bootstrap_resolver(timeout, counters.clone());
    let empty_registry: OutboundRegistry = Arc::new(RwLock::new(HashMap::new()));
    let mut upstreams: Vec<Arc<dyn Exchange>> = Vec::with_capacity(servers.len());
    for server in &servers {
        // Defence in depth: validation already rejects `detour` on a proxy-server nameserver,
        // but a bypassed/hand-edited config must fail hard here rather than silently tunnel the
        // lookup through a proxy — that would resolve the node domain via the very proxy it is
        // needed to reach (resolution loop).
        if let Some(detour) = server.detour.as_deref() {
            return Err(BuildError::Config(format!(
                "dns.proxy_server_nameserver[{}] must resolve DIRECT: detour `{detour}` would \
                 create a resolution loop through the proxy",
                server.tag
            )));
        }
        let kind = transport_type(server);
        let exchange = build_exchange_with_bootstrap(
            server,
            &kind,
            timeout,
            counters.clone(),
            &empty_registry,
            Some(&bootstrap),
        )?;
        upstreams.push(exchange);
    }
    let mut transports: HashMap<String, Arc<dyn Exchange>> = HashMap::new();
    let default_tag = if upstreams.len() == 1 {
        let ex = upstreams.remove(0);
        let tag = ex.tag().to_string();
        transports.insert(tag.clone(), ex);
        Some(tag)
    } else {
        let tag = "psn-fallback".to_string();
        transports.insert(
            tag.clone(),
            Arc::new(SequentialFallbackExchange {
                tag: tag.clone(),
                upstreams,
            }),
        );
        Some(tag)
    };
    let router = DnsRouter::new(
        Vec::new(),
        default_tag,
        transports,
        Arc::new(Hosts::new()),
        Strategy::PreferIpv4,
        Arc::new(RuleSetTable::new()),
    );
    let engine = DnsEngine::new(DnsEngineConfig {
        router: Arc::new(router),
        cache: Some(DnsCache::new(512, 10, 3600)),
        timeout,
        retries: 1,
        counters,
        reverse_mapping: false,
        client_subnet: None,
        optimistic_window: None,
    });
    Ok(Some(
        DnsEngineResolver::new_scoped(engine, allowed) as Arc<dyn DomainResolver>
    ))
}

fn build_dns(
    opts: &DnsOptions,
    rule_sets: Arc<RuleSetTable>,
    counters: Arc<Counters>,
    outbound_registry: &OutboundRegistry,
    geo: Arc<anovex_match::GeoDatabase>,
) -> Result<DnsBuild, BuildError> {
    if opts.servers.is_empty() && opts.rules.is_empty() {
        return Ok((None, None, None));
    }
    let timeout = opts
        .timeout
        .map(|v| v.get())
        .unwrap_or_else(|| Duration::from_secs(5));

    let mut hosts = Hosts::new();
    for server in &opts.servers {
        match transport_type(server).as_str() {
            "hosts" => {
                if let Some(predefined) = &server.predefined {
                    let parsed = anovex_dns::hosts::Hosts::from_predefined(predefined)
                        .map_err(|e| BuildError::Config(format!("dns hosts: {e}")))?;
                    hosts.merge(parsed);
                }
                if let Some(path) = &server.path {
                    let path = std::path::Path::new(path);
                    let loaded = anovex_dns::hosts::Hosts::from_file(path).map_err(|e| {
                        BuildError::Config(format!(
                            "dns hosts `{}`: read {}: {e}",
                            server.tag,
                            path.display()
                        ))
                    })?;
                    hosts.merge(loaded);
                }
            }
            "fakeip" => {
                tracing::warn!(
                    tag = %server.tag,
                    "legacy fakeip DNS server is retired; ignoring and using Real-IP DNS"
                );
            }
            _ => {}
        }
    }

    let bootstrap = build_bootstrap_resolver(timeout, counters.clone());
    let mut transports: HashMap<String, Arc<dyn Exchange>> = HashMap::new();
    for server in &opts.servers {
        let kind = transport_type(server);
        if matches!(kind.as_str(), "hosts" | "fakeip") {
            continue;
        }
        // Per-server `timeout` overrides the global `dns.timeout` (sing-box semantics).
        let server_timeout = server
            .timeout
            .map(|t| t.get())
            .filter(|t| !t.is_zero())
            .unwrap_or(timeout);
        let exchange = build_exchange_with_bootstrap(
            server,
            &kind,
            server_timeout,
            counters.clone(),
            outbound_registry,
            Some(&bootstrap),
        )?;
        transports.insert(server.tag.clone(), exchange);
    }

    // Groups sit on top of the individual transports: they race members concurrently and keep
    // their own cache, so a rule can target a group tag exactly like a single upstream.
    for group in &opts.groups {
        let members: Vec<Arc<dyn Exchange>> = group
            .servers
            .iter()
            .filter_map(|tag| transports.get(tag).cloned())
            .collect();
        if members.is_empty() {
            return Err(BuildError::Config(format!(
                "dns group `{}` has no usable members",
                group.tag
            )));
        }
        let capacity = group.cache_capacity.unwrap_or(1024).max(1) as usize;
        let cache = DnsCache::with_disable_expire(capacity, 10, 3600, opts.disable_expire);
        let strategy = group
            .strategy
            .as_deref()
            .and_then(Strategy::parse)
            .or_else(|| opts.strategy.as_deref().and_then(Strategy::parse))
            .unwrap_or(Strategy::PreferIpv4);
        transports.insert(
            group.tag.clone(),
            GroupExchange::with_strategy(group.tag.clone(), members, cache, timeout, strategy),
        );
    }

    let rules = compile_dns_rules(&opts.rules, &rule_sets).map_err(BuildError::Dns)?;
    let strategy = opts
        .strategy
        .as_deref()
        .and_then(Strategy::parse)
        .unwrap_or(Strategy::PreferIpv4);
    let default = opts.final_server.clone().or_else(|| {
        opts.servers
            .iter()
            .find(|s| !matches!(transport_type(s).as_str(), "hosts" | "fakeip"))
            .map(|s| s.tag.clone())
    });

    let router = DnsRouter::new(
        rules,
        default,
        transports,
        Arc::new(hosts),
        strategy,
        rule_sets,
    )
    .with_geo(geo);
    let cache = if opts.disable_cache {
        None
    } else {
        let capacity = opts.cache_capacity.unwrap_or(4096) as usize;
        Some(DnsCache::with_disable_expire(
            capacity,
            10,
            3600,
            opts.disable_expire,
        ))
    };
    let engine = DnsEngine::new(DnsEngineConfig {
        router: Arc::new(router),
        cache,
        timeout,
        retries: 2,
        counters,
        reverse_mapping: opts.reverse_mapping,
        client_subnet: opts.client_subnet.clone(),
        // AtomDNS-aligned optimistic window: `[dns.optimistic] interval` overrides the
        // 300s default whenever the section is present.
        optimistic_window: opts
            .optimistic
            .as_ref()
            .and_then(|o| o.interval.map(|d| d.get())),
    });

    // Effective listener: an explicit `listen_port` always wins; otherwise `auto_listen`
    // (default on) keeps a loopback server so LAN resolvers can forward into the engine.
    let listener = match (opts.listen_port, opts.auto_listen) {
        (Some(port), _) => Some((opts.listen.clone(), port)),
        (None, true) => Some((None, DEFAULT_AUTO_LISTEN_PORT)),
        (None, false) => None,
    };
    let mut dns_listen = None;
    let dns_server = match listener {
        Some((configured_listen, port)) => {
            let listen = configured_listen.unwrap_or_else(|| "127.0.0.1".into());
            let ip: std::net::IpAddr = listen
                .parse()
                .map_err(|_| BuildError::Config("dns.listen must be an IP address".into()))?;
            let addr = SocksAddr::new_ip(ip, port);
            dns_listen = Some(ip.to_string() + ":" + &port.to_string());
            let config = DnsServerConfig {
                listen: addr,
                inbound_tag: "dns-in".into(),
                udp: opts.udp,
                tcp: opts.tcp,
                ..Default::default()
            };
            let acceptor = match &opts.tls {
                Some(tls) if tls.enabled => {
                    let cert_pem =
                        read_pem(tls.certificate_path.as_deref(), tls.certificate.as_deref())?;
                    let key_pem = read_pem(tls.key_path.as_deref(), tls.key.as_deref())?;
                    let alpn = tls.alpn.clone().unwrap_or_default();
                    let cfg =
                        anovex_protocol::tls_server::server_config(&cert_pem, &key_pem, &alpn)?;
                    Some(tokio_rustls::TlsAcceptor::from(cfg))
                }
                _ => None,
            };
            Some(match acceptor {
                Some(acceptor) => DnsServer::with_tls(Arc::clone(&engine), config, acceptor),
                None => DnsServer::new(Arc::clone(&engine), config),
            })
        }
        None => None,
    };

    Ok((Some(engine), dns_server, dns_listen))
}

/// Reads a PEM either from a file path or from inline text (sing-box accepts both).
fn read_pem(path: Option<&str>, inline: Option<&[String]>) -> Result<String, BuildError> {
    if let Some(path) = path {
        return std::fs::read_to_string(path)
            .map_err(|e| BuildError::Io(std::io::Error::other(format!("read {path}: {e}"))));
    }
    if let Some(lines) = inline {
        return Ok(lines.join("\n"));
    }
    Err(BuildError::Config(
        "missing certificate/key material".into(),
    ))
}

fn transport_type(server: &DnsServerOption) -> String {
    if let Some(kind) = &server.server_type {
        return kind.to_ascii_lowercase();
    }
    let address = server
        .server
        .clone()
        .or_else(|| server.address.clone())
        .unwrap_or_default();
    // sing-box accepts the bare transport names as an address (`address = "hosts"`, legacy
    // `address = "fakeip"`). The validator already recognises them; the builder must too,
    // otherwise they are dialed as hostnames over UDP.
    let bare = address.trim().to_ascii_lowercase();
    if matches!(
        bare.as_str(),
        "hosts" | "fakeip" | "local" | "dhcp" | "mdns"
    ) {
        return bare;
    }
    if address.starts_with("https://") {
        "https".into()
    } else if address.starts_with("tls://") {
        "tls".into()
    } else if address.starts_with("tcp://") {
        "tcp".into()
    } else if address.starts_with("quic://") {
        "quic".into()
    } else if address.starts_with("h3://") {
        "h3".into()
    } else {
        "udp".into()
    }
}

fn server_addr(server: &DnsServerOption, default_port: u16) -> Result<(String, u16), BuildError> {
    let raw = server
        .server
        .clone()
        .or_else(|| server.address.clone())
        .ok_or_else(|| BuildError::Dns(format!("dns server `{}` has no address", server.tag)))?;
    let raw = raw
        .trim_start_matches("https://")
        .trim_start_matches("tls://")
        .trim_start_matches("tcp://")
        .trim_start_matches("udp://")
        .trim_start_matches("quic://")
        .trim_start_matches("h3://");
    let without_path = raw.split('/').next().unwrap_or(raw);
    let port = server.server_port.unwrap_or(default_port);
    let (host, embedded_port) = split_host_port(without_path, port)?;
    Ok((host, embedded_port))
}

fn extract_url_path(server: &DnsServerOption) -> Option<String> {
    let raw = server.server.as_deref().or(server.address.as_deref())?;
    let rest = raw
        .strip_prefix("https://")
        .or_else(|| raw.strip_prefix("h3://"))?;
    let idx = rest.find('/')?;
    let path = &rest[idx..];
    if path.is_empty() || path == "/" {
        None
    } else {
        Some(path.to_string())
    }
}

fn split_host_port(input: &str, default_port: u16) -> Result<(String, u16), BuildError> {
    if let Some(rest) = input.strip_prefix('[') {
        let (host, tail) = rest
            .split_once(']')
            .ok_or_else(|| BuildError::Dns(format!("invalid IPv6 address `{input}`")))?;
        let port = tail
            .strip_prefix(':')
            .and_then(|p| p.parse().ok())
            .unwrap_or(default_port);
        return Ok((host.to_string(), port));
    }
    if input.matches(':').count() == 1 {
        let (host, port) = input.rsplit_once(':').unwrap();
        if port.chars().all(|c| c.is_ascii_digit()) && !port.is_empty() {
            return Ok((
                host.to_string(),
                port.parse()
                    .map_err(|_| BuildError::Dns("bad port".into()))?,
            ));
        }
    }
    Ok((input.to_string(), default_port))
}

fn build_exchange_with_bootstrap(
    server: &DnsServerOption,
    kind: &str,
    timeout: Duration,
    _counters: Arc<Counters>,
    outbound_registry: &OutboundRegistry,
    bootstrap: Option<&Arc<dyn DomainResolver>>,
) -> Result<Arc<dyn Exchange>, BuildError> {
    // TCP/DoT/DoH upstreams tunnel through a proxy outbound via StreamConnector; UDP/DoQ/DoH3
    // tunnel via the outbound's UDP session through DatagramConnector (QUIC runs on top of an
    // abstract AsyncUdpSocket backed by DatagramSocket).
    let detour = server.detour.as_deref();
    if detour.is_some() && !matches!(kind, "tcp" | "tls" | "udp" | "https" | "quic" | "h3") {
        return Err(BuildError::Unsupported(format!(
            "dns server `{}`: detour is only supported for tcp/tls/udp/https/quic/h3 transports (got `{kind}`)",
            server.tag
        )));
    }
    let detour_outbound: Option<Arc<dyn anovex_route::Outbound>> = detour
        .map(|tag| {
            outbound_registry.read().get(tag).cloned().ok_or_else(|| {
                BuildError::Config(format!(
                    "dns server `{}` detour `{tag}` references an unknown outbound",
                    server.tag
                ))
            })
        })
        .transpose()?;
    let connector: Arc<dyn anovex_common::dial::StreamConnector> =
        if let Some(outbound) = &detour_outbound {
            Arc::new(anovex_route::OutboundConnector::new(outbound.clone()))
        } else if let Some(bs) = bootstrap {
            DirectDialer::new_with_resolver("dns-direct-bootstrap", timeout, bs.clone())
        } else {
            DirectDialer::new("dns-direct", timeout)
        };
    let dialer = if let Some(bs) = bootstrap {
        DirectDialer::new_with_resolver("dns-direct-bootstrap", timeout, bs.clone())
    } else {
        DirectDialer::new("dns-direct", timeout)
    };
    match kind {
        "udp" => {
            let (host, port) = server_addr(server, 53)?;
            let addr = parse_host_addr(&host, port);
            // RFC 1035 §4.2.1: a truncated (TC=1) UDP response must be retried over TCP to the
            // same upstream. Without this, any answer larger than the advertised EDNS buffer is
            // lost. The fallback uses the same stream connector (direct/bootstrap/detour).
            let fallback: Arc<dyn Exchange> = Arc::new(StreamTransport::tcp(
                format!("{}-tcp", server.tag),
                addr.clone(),
                connector.clone(),
                timeout,
            ));
            if let Some(outbound) = &detour_outbound {
                let udp_connector: Arc<dyn anovex_dns::client::udp::DatagramConnector> = Arc::new(
                    anovex_route::OutboundDatagramConnector::new(outbound.clone()),
                );
                Ok(Arc::new(UdpTransport::with_connector(
                    server.tag.clone(),
                    addr,
                    udp_connector,
                    timeout,
                    Some(fallback),
                )))
            } else {
                Ok(Arc::new(UdpTransport::new(
                    server.tag.clone(),
                    addr,
                    dialer,
                    timeout,
                    Some(fallback),
                )))
            }
        }
        "tcp" => {
            let (host, port) = server_addr(server, 53)?;
            Ok(Arc::new(StreamTransport::tcp(
                server.tag.clone(),
                parse_host_addr(&host, port),
                connector,
                timeout,
            )))
        }
        "tls" => {
            let (host, port) = server_addr(server, 853)?;
            let tls = server.tls.as_ref();
            let insecure = tls
                .and_then(|t| t.get("insecure"))
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let server_name = tls
                .and_then(|t| t.get("server_name"))
                .and_then(|v| v.as_str())
                .unwrap_or(&host)
                .to_string();
            let alpn = tls
                .and_then(|t| t.get("alpn"))
                .and_then(|v| v.as_array())
                .map(|a| {
                    a.iter()
                        .filter_map(|v| v.as_str().map(|s| s.to_string()))
                        .collect()
                })
                .unwrap_or_default();
            let min_version = tls
                .and_then(|t| t.get("min_version"))
                .and_then(|v| v.as_str())
                .map(|s| s.to_string());
            let max_version = tls
                .and_then(|t| t.get("max_version"))
                .and_then(|v| v.as_str())
                .map(|s| s.to_string());
            let extra_ca_pem = tls
                .and_then(|t| t.get("certificate_path"))
                .and_then(|v| v.as_str())
                .map(|path| {
                    std::fs::read_to_string(path).map_err(|e| {
                        BuildError::Config(format!(
                            "dns server `{}`: read certificate_path `{path}`: {e}",
                            server.tag
                        ))
                    })
                })
                .transpose()?
                .or_else(|| {
                    tls.and_then(|t| t.get("certificate"))
                        .and_then(|v| v.as_str())
                        .map(|s| s.to_string())
                });
            let config =
                anovex_dns::tls_client::client_config(&anovex_dns::tls_client::TlsClientOptions {
                    alpn,
                    insecure,
                    extra_ca_pem,
                    min_version,
                    max_version,
                })
                .map_err(|e| BuildError::Dns(e.to_string()))?;
            Ok(Arc::new(StreamTransport::tls(
                server.tag.clone(),
                parse_host_addr(&host, port),
                connector,
                timeout,
                config,
                server_name,
            )))
        }
        "https" => {
            let (host, port) = server_addr(server, 443)?;
            let insecure = server
                .tls
                .as_ref()
                .and_then(|t| t.get("insecure"))
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            if detour.is_some() || bootstrap.is_some() {
                // DoH via detour OR direct bootstrap: h2 over TLS on a stream supplied by the connector,
                // avoiding system DNS / dnsmasq circular dependencies for domain-based DoH endpoints.
                let path = server
                    .path
                    .clone()
                    .or_else(|| extract_url_path(server))
                    .unwrap_or_else(|| "/dns-query".into());
                let host_header = if port == 443 {
                    bracket_ipv6(&host)
                } else {
                    authority(&host, port)
                };
                let options = anovex_dns::client::https_detour::HttpsDetourOptions {
                    path,
                    host_header,
                    method: server.method.clone(),
                    insecure,
                    timeout,
                    extra_headers: server.headers.clone().unwrap_or_default(),
                };
                Ok(Arc::new(
                    anovex_dns::client::https_detour::HttpsDetourTransport::new(
                        server.tag.clone(),
                        parse_host_addr(&host, port),
                        connector,
                        options,
                    )
                    .map_err(|e| BuildError::Dns(e.to_string()))?,
                ))
            } else {
                let url = match &server.server {
                    Some(s) if s.starts_with("https://") => s.clone(),
                    _ => {
                        let path = server
                            .path
                            .clone()
                            .or_else(|| extract_url_path(server))
                            .unwrap_or_else(|| "/dns-query".into());
                        format!("https://{host}:{port}{path}")
                    }
                };
                Ok(Arc::new(
                    HttpsTransport::new(
                        server.tag.clone(),
                        url,
                        timeout,
                        insecure,
                        server.method.as_deref(),
                        server.headers.clone(),
                    )
                    .map_err(|e| BuildError::Dns(e.to_string()))?,
                ))
            }
        }
        "quic" => {
            let (host, port) = server_addr(server, 853)?;
            let tls = server.tls.as_ref();
            let insecure = tls
                .and_then(|t| t.get("insecure"))
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let server_name = tls
                .and_then(|t| t.get("server_name"))
                .and_then(|v| v.as_str())
                .unwrap_or(&host)
                .to_string();
            if let Some(outbound) = &detour_outbound {
                let udp_connector: Arc<dyn anovex_dns::client::udp::DatagramConnector> = Arc::new(
                    anovex_route::OutboundDatagramConnector::new(outbound.clone()),
                );
                Ok(Arc::new(
                    QuicTransport::with_connector(
                        server.tag.clone(),
                        parse_host_addr(&host, port),
                        server_name,
                        timeout,
                        insecure,
                        None,
                        udp_connector,
                    )
                    .map_err(|e| BuildError::Dns(e.to_string()))?,
                ))
            } else {
                Ok(Arc::new(
                    QuicTransport::new(
                        server.tag.clone(),
                        parse_host_addr(&host, port),
                        server_name,
                        timeout,
                        insecure,
                        None,
                    )
                    .map_err(|e| BuildError::Dns(e.to_string()))?,
                ))
            }
        }
        "h3" => {
            let (host, port) = server_addr(server, 443)?;
            let tls = server.tls.as_ref();
            let insecure = tls
                .and_then(|t| t.get("insecure"))
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let server_name = tls
                .and_then(|t| t.get("server_name"))
                .and_then(|v| v.as_str())
                .unwrap_or(&host)
                .to_string();
            // An explicit `h3://host:port/path` URL carries its path; otherwise use
            // the `path` field or the RFC 8484 default.
            let path = match &server.server {
                Some(s) if s.starts_with("h3://") => server.upstream_path(),
                _ => server.path.clone(),
            };
            if let Some(outbound) = &detour_outbound {
                let udp_connector: Arc<dyn anovex_dns::client::udp::DatagramConnector> = Arc::new(
                    anovex_route::OutboundDatagramConnector::new(outbound.clone()),
                );
                Ok(Arc::new(
                    H3Transport::with_connector(
                        server.tag.clone(),
                        parse_host_addr(&host, port),
                        server_name,
                        path.as_deref(),
                        timeout,
                        insecure,
                        None,
                        udp_connector,
                    )
                    .map_err(|e| BuildError::Dns(e.to_string()))?,
                ))
            } else {
                Ok(Arc::new(
                    H3Transport::new(
                        server.tag.clone(),
                        parse_host_addr(&host, port),
                        server_name,
                        path.as_deref(),
                        timeout,
                        insecure,
                        None,
                    )
                    .map_err(|e| BuildError::Dns(e.to_string()))?,
                ))
            }
        }
        "local" | "dhcp" | "mdns" => Err(BuildError::Unsupported(format!(
            "dns transport `{kind}` is platform specific and not implemented yet (server `{})",
            server.tag
        ))),
        other => Err(BuildError::Unsupported(format!(
            "unknown dns transport `{other}`"
        ))),
    }
}

/// Formats an IPv6 literal for use in an HTTP `Host`/`:authority` value. `host_string()` returns
/// bare addresses, but authorities require brackets (`[2001:db8::1]:443`).
fn bracket_ipv6(host: &str) -> String {
    match host.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V6(ip)) => format!("[{ip}]"),
        _ => host.to_string(),
    }
}

fn authority(host: &str, port: u16) -> String {
    match host.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V6(ip)) => format!("[{ip}]:{port}"),
        _ => format!("{host}:{port}"),
    }
}

fn parse_host_addr(host: &str, port: u16) -> SocksAddr {
    match host.parse::<std::net::IpAddr>() {
        Ok(ip) => SocksAddr::new_ip(ip, port),
        Err(_) => SocksAddr::new_domain(host, port),
    }
}

fn build_probe(config: &Config, counters: Arc<Counters>) -> Result<Arc<ProbeEngine>, BuildError> {
    let testing = &config.testing;
    let probe_config = ProbeConfig {
        concurrency: testing.parallelism.max(1),
        timeout: testing.timeout.get(),
        samples: 1,
        sample_interval: Duration::from_millis(100),
        history_capacity: testing.history_capacity.max(1),
        max_body_bytes: 64 * 1024,
        retries: 1,
    };
    let engine = ProbeEngine::new(probe_config).map_err(|e| BuildError::Probe(e.to_string()))?;
    let _ = counters;
    Ok(engine)
}

type RouteBuild = (
    Vec<Arc<dyn Outbound>>,
    Arc<Router>,
    Vec<String>,
    OutboundRegistry,
    CancellationToken,
);

async fn build_route(
    config: &Config,
    rule_sets: Arc<RuleSetTable>,
    probe: &Arc<ProbeEngine>,
    urltest_refresh: &mut Vec<Arc<RefreshHandle>>,
    psn_resolver: Option<Arc<dyn DomainResolver>>,
    geo: Arc<anovex_match::GeoDatabase>,
) -> Result<RouteBuild, BuildError> {
    let registry: OutboundRegistry = Arc::new(RwLock::new(HashMap::new()));
    let mut simple: Vec<Arc<dyn Outbound>> = Vec::new();
    let mut all: Vec<Arc<dyn Outbound>> = Vec::new();
    let mut tags = Vec::new();

    // Builds one non-group outbound. `dial` replaces the configured server address with the
    // loopback detour bridge when the outbound declares a `detour`.
    let build_simple = |outbound: &anovex_option::outbound::Outbound,
                        dial: Option<&SocksAddr>|
     -> Result<Arc<dyn Outbound>, BuildError> {
        let server_at = |host: &str, port: u16| -> SocksAddr {
            match dial {
                Some(addr) => addr.clone(),
                None => parse_host_addr(host, port),
            }
        };
        // The bridge replaces the dial address with loopback; TLS SNI must keep using the
        // configured host, otherwise certificate verification sees 127.0.0.1.
        let default_sni =
            |host: &str| -> Option<String> { dial.is_some().then(|| host.to_string()) };
        Ok(match &outbound.kind {
            OutboundKind::Direct(opts) => Arc::new(
                DirectOutbound::new(outbound.tag.clone(), None)
                    .with_override(opts.override_address.clone(), opts.override_port)
                    .with_bind_interface(opts.bind_interface.clone()),
            ),
            OutboundKind::Block => Arc::new(BlockOutbound::new(outbound.tag.clone())),
            OutboundKind::Socks(opts) => {
                let port = opts.server_port.unwrap_or(1080);
                Arc::new(
                    Socks5Outbound::new(
                        outbound.tag.clone(),
                        server_at(&opts.server, port),
                        None,
                        opts.username.clone(),
                        opts.password.clone(),
                    )
                    .with_resolver(psn_resolver.clone()),
                )
            }
            OutboundKind::Http(opts) => {
                let port = opts.server_port.unwrap_or(8080);
                Arc::new(
                    HttpOutbound::new(
                        outbound.tag.clone(),
                        server_at(&opts.server, port),
                        opts.username.clone(),
                        opts.password.clone(),
                        Duration::from_secs(10),
                    )
                    .with_resolver(psn_resolver.clone()),
                )
            }
            OutboundKind::Shadowsocks(opts) => {
                use anovex_protocol::shadow::{ShadowsocksOutbound, SsMethod};
                use anovex_protocol::shadow2022::{Ss2022Key, Ss2022Method, Ss2022Outbound};
                use anovex_protocol::sip003::Sip003Plugin;

                let port = opts.server_port.unwrap_or(8388);
                let server = parse_host_addr(&opts.server, port);
                let plugin = match opts.plugin.as_deref() {
                    Some(name) if !name.trim().is_empty() => {
                        let p = Sip003Plugin::parse(name, opts.plugin_opts.as_deref()).map_err(
                            |e| BuildError::Config(format!("outbound `{}`: {e}", outbound.tag)),
                        )?;
                        Some(p)
                    }
                    _ => None,
                };
                if let Some(method2022) = Ss2022Method::parse(&opts.method) {
                    let key = Ss2022Key::parse(&opts.password, method2022).map_err(|e| {
                        BuildError::Config(format!("outbound `{}`: {e}", outbound.tag))
                    })?;
                    Arc::new(
                        Ss2022Outbound::new(
                            outbound.tag.clone(),
                            server,
                            key,
                            Duration::from_secs(10),
                        )
                        .with_plugin(plugin)
                        .with_resolver(psn_resolver.clone()),
                    )
                } else {
                    let method = SsMethod::parse(&opts.method).ok_or_else(|| {
                        BuildError::Config(format!(
                            "outbound `{}`: unsupported shadowsocks method `{}`",
                            outbound.tag, opts.method
                        ))
                    })?;
                    Arc::new(
                        ShadowsocksOutbound::new(
                            outbound.tag.clone(),
                            server,
                            &opts.password,
                            method,
                        )
                        .with_plugin(plugin)
                        .with_resolver(psn_resolver.clone()),
                    )
                }
            }
            OutboundKind::Trojan(opts) => {
                let tls = opts.tls.as_ref();
                let server_name = tls
                    .and_then(|t| t.server_name.clone())
                    .or_else(|| default_sni(&opts.server));
                let insecure = tls.map(|t| t.insecure).unwrap_or(false);
                let alpn = tls.and_then(|t| t.alpn.clone()).unwrap_or_default();
                let port = opts.server_port.unwrap_or(443);
                let server_addr = server_at(&opts.server, port);
                let timeout = Duration::from_secs(10);
                let quic = if dial.is_some() {
                    None
                } else {
                    quic_client(
                        opts.transport.as_ref(),
                        &server_addr,
                        server_name.clone(),
                        alpn.clone(),
                        insecure,
                        timeout,
                        psn_resolver.clone(),
                    )?
                };
                let trojan = anovex_protocol::trojan::TrojanOutbound::new(
                    outbound.tag.clone(),
                    server_addr,
                    opts.password.clone(),
                    server_name,
                    insecure,
                    alpn,
                    timeout,
                )
                .with_resolver(psn_resolver.clone());
                Arc::new(if let Some(quic) = quic {
                    trojan.with_quic(quic)
                } else {
                    match http_transport(opts.transport.as_ref()) {
                        Some(HttpTransport::Ws(ws)) => trojan.with_ws(ws),
                        Some(HttpTransport::Upgrade(hu)) => trojan.with_http_upgrade(hu),
                        Some(HttpTransport::Http(h)) => trojan.with_http(h),
                        Some(HttpTransport::Grpc(g)) => trojan.with_grpc(g),
                        Some(HttpTransport::Http2(h)) => trojan.with_http2(h),
                        None => trojan,
                    }
                })
            }
            OutboundKind::Vless(opts) => {
                let uuid = anovex_protocol::vless::parse_uuid(&opts.uuid).map_err(|e| {
                    BuildError::Config(format!("outbound `{}` vless uuid: {e}", outbound.tag))
                })?;
                let tls = opts.tls.as_ref();
                let server_name = tls
                    .and_then(|t| t.server_name.clone())
                    .or_else(|| default_sni(&opts.server));
                let insecure = tls.map(|t| t.insecure).unwrap_or(false);
                let alpn = tls.and_then(|t| t.alpn.clone()).unwrap_or_default();
                let port = opts.server_port.unwrap_or(443);
                let server_addr = server_at(&opts.server, port);
                let timeout = Duration::from_secs(10);
                let quic = if dial.is_some() {
                    None
                } else {
                    quic_client(
                        opts.transport.as_ref(),
                        &server_addr,
                        server_name.clone(),
                        alpn.clone(),
                        insecure,
                        timeout,
                        psn_resolver.clone(),
                    )?
                };
                let reality_opts = tls
                    .and_then(|t| t.reality.as_ref())
                    .filter(|r| r.enabled)
                    .and_then(|r| {
                        let pubkey = r.public_key.clone()?;
                        let fp = tls
                            .and_then(|t| t.utls.as_ref())
                            .filter(|u| u.enabled)
                            .and_then(|u| u.fingerprint.clone());
                        Some(anovex_protocol::vless::VlessRealityOptions {
                            public_key: pubkey,
                            short_id: r.short_id.clone(),
                            fingerprint: fp,
                        })
                    });
                let vless = anovex_protocol::vless::VlessOutbound::new(
                    outbound.tag.clone(),
                    server_addr,
                    uuid,
                    server_name,
                    insecure,
                    alpn,
                    timeout,
                    opts.flow.as_deref(),
                )
                .map_err(BuildError::Unsupported)?
                .with_reality(reality_opts)
                .with_xudp(opts.packet_encoding.as_deref() == Some("xudp"))
                .with_resolver(psn_resolver.clone());
                let vless = if let Some(quic) = quic {
                    vless.with_quic(quic)
                } else {
                    match http_transport(opts.transport.as_ref()) {
                        Some(HttpTransport::Ws(ws)) => vless.with_ws(ws),
                        Some(HttpTransport::Upgrade(hu)) => vless.with_http_upgrade(hu),
                        Some(HttpTransport::Http(h)) => vless.with_http(h),
                        Some(HttpTransport::Grpc(g)) => vless.with_grpc(g),
                        Some(HttpTransport::Http2(h)) => vless.with_http2(h),
                        None => vless,
                    }
                };
                Arc::new(vless)
            }
            OutboundKind::Vmess(opts) => {
                let uuid = anovex_protocol::vless::parse_uuid(&opts.uuid).map_err(|e| {
                    BuildError::Config(format!("outbound `{}` vmess uuid: {e}", outbound.tag))
                })?;
                let tls = opts.tls.as_ref();
                let tls_enabled = tls.map(|t| t.enabled).unwrap_or(false);
                let server_name = tls
                    .and_then(|t| t.server_name.clone())
                    .or_else(|| default_sni(&opts.server));
                let insecure = tls.map(|t| t.insecure).unwrap_or(false);
                let alpn = tls.and_then(|t| t.alpn.clone()).unwrap_or_default();
                let port = opts.server_port.unwrap_or(443);
                let cipher =
                    anovex_protocol::vmess::VmessCipher::from_config(opts.security.as_deref())
                        .unwrap_or_default();
                Arc::new(
                    anovex_protocol::vmess::VmessOutbound::new(
                        outbound.tag.clone(),
                        server_at(&opts.server, port),
                        uuid,
                        tls_enabled,
                        server_name,
                        insecure,
                        alpn,
                        Duration::from_secs(10),
                    )
                    .with_cipher(cipher)
                    .with_resolver(psn_resolver.clone()),
                )
            }
            OutboundKind::Naive(opts) => {
                let tls = opts.tls.as_ref();
                if !tls.map(|t| t.enabled).unwrap_or(false) {
                    return Err(BuildError::Config(format!(
                        "outbound `{}`: naive requires TLS",
                        outbound.tag
                    )));
                }
                let server_name = tls
                    .and_then(|t| t.server_name.clone())
                    .or_else(|| default_sni(&opts.server));
                let insecure = tls.map(|t| t.insecure).unwrap_or(false);
                let alpn = tls.and_then(|t| t.alpn.clone()).unwrap_or_default();
                Arc::new(
                    anovex_protocol::naive::NaiveOutbound::new(
                        outbound.tag.clone(),
                        server_at(&opts.server, opts.server_port.unwrap_or(443)),
                        opts.username.clone(),
                        opts.password.clone(),
                        server_name,
                        insecure,
                        alpn,
                        Duration::from_secs(10),
                    )
                    .with_resolver(psn_resolver.clone()),
                )
            }
            OutboundKind::AnyTls(opts) => {
                let tls = opts.tls.as_ref();
                if !tls.map(|t| t.enabled).unwrap_or(false) {
                    return Err(BuildError::Config(format!(
                        "outbound `{}`: anytls requires TLS",
                        outbound.tag
                    )));
                }
                let server_name = tls
                    .and_then(|t| t.server_name.clone())
                    .or_else(|| default_sni(&opts.server));
                let insecure = tls.map(|t| t.insecure).unwrap_or(false);
                let alpn = tls.and_then(|t| t.alpn.clone()).unwrap_or_default();
                Arc::new(
                    anovex_protocol::anytls::AnyTlsOutbound::new(
                        outbound.tag.clone(),
                        server_at(&opts.server, opts.server_port.unwrap_or(443)),
                        opts.password.clone(),
                        server_name,
                        insecure,
                        alpn,
                        Duration::from_secs(10),
                    )
                    .with_resolver(psn_resolver.clone()),
                )
            }
            OutboundKind::Hysteria2(opts) => {
                let tls = opts.tls.as_ref();
                if !tls.map(|t| t.enabled).unwrap_or(false) {
                    return Err(BuildError::Config(format!(
                        "outbound `{}`: hysteria2 requires TLS",
                        outbound.tag
                    )));
                }
                let server_name = tls
                    .and_then(|t| t.server_name.clone())
                    .unwrap_or_else(|| opts.server.clone());
                let insecure = tls.map(|t| t.insecure).unwrap_or(false);
                let alpn = tls.and_then(|t| t.alpn.clone()).unwrap_or_default();
                let ranges: Vec<(u16, u16)> = opts
                    .server_ports
                    .iter()
                    .filter_map(|spec| {
                        if let Some((a, b)) = spec.split_once('-') {
                            let start = a.trim().parse::<u16>().ok()?;
                            let end = b.trim().parse::<u16>().ok()?;
                            (start > 0 && start <= end).then_some((start, end))
                        } else {
                            let p = spec.trim().parse::<u16>().ok()?;
                            (p > 0).then_some((p, p))
                        }
                    })
                    .collect();
                let hop_interval = opts
                    .hop_interval
                    .map(|d| d.get())
                    .unwrap_or_else(|| Duration::from_secs(30));
                Arc::new(
                    anovex_protocol::hysteria2::Hysteria2Outbound::new(
                        outbound.tag.clone(),
                        parse_host_addr(&opts.server, opts.server_port.unwrap_or(443)),
                        server_name,
                        opts.password.clone(),
                        alpn,
                        insecure,
                        opts.down_mbps.unwrap_or(0),
                        Duration::from_secs(10),
                    )
                    .map_err(|e| BuildError::Config(format!("outbound `{}`: {e}", outbound.tag)))?
                    .with_obfs(opts.obfs.clone())
                    .map_err(|e| BuildError::Config(format!("outbound `{}`: {e}", outbound.tag)))?
                    .with_port_hopping(ranges, hop_interval)
                    .with_resolver(psn_resolver.clone()),
                )
            }
            OutboundKind::Tuic(opts) => {
                let uuid = anovex_protocol::vless::parse_uuid(&opts.uuid).map_err(|e| {
                    BuildError::Config(format!("outbound `{}` tuic uuid: {e}", outbound.tag))
                })?;
                let tls = opts.tls.as_ref();
                if !tls.map(|t| t.enabled).unwrap_or(false) {
                    return Err(BuildError::Config(format!(
                        "outbound `{}`: tuic requires TLS",
                        outbound.tag
                    )));
                }
                let server_name = tls
                    .and_then(|t| t.server_name.clone())
                    .unwrap_or_else(|| opts.server.clone());
                let insecure = tls.map(|t| t.insecure).unwrap_or(false);
                let alpn = tls.and_then(|t| t.alpn.clone()).unwrap_or_default();
                let heartbeat = opts
                    .heartbeat
                    .map(|d| d.get())
                    .unwrap_or_else(|| Duration::from_secs(10));
                let udp_relay_mode = if opts.udp_over_stream == Some(true) {
                    "quic".to_string()
                } else {
                    opts.udp_relay_mode
                        .clone()
                        .unwrap_or_else(|| "native".to_string())
                };
                Arc::new(
                    anovex_protocol::tuic::TuicOutbound::new(
                        outbound.tag.clone(),
                        parse_host_addr(&opts.server, opts.server_port.unwrap_or(443)),
                        server_name,
                        uuid,
                        opts.password.clone(),
                        alpn,
                        insecure,
                        udp_relay_mode,
                        opts.congestion_control.clone(),
                        heartbeat,
                        Duration::from_secs(10),
                    )
                    .map_err(|e| BuildError::Config(format!("outbound `{}`: {e}", outbound.tag)))?
                    .with_zero_rtt(opts.zero_rtt_handshake.unwrap_or(false))
                    .with_resolver(psn_resolver.clone()),
                )
            }
            OutboundKind::ShadowTls(opts) => {
                let tls = opts.tls.as_ref();
                let server_name = opts
                    .server_name
                    .clone()
                    .or_else(|| tls.and_then(|t| t.server_name.clone()))
                    .unwrap_or_else(|| opts.server.clone());
                let timeout = Duration::from_secs(10);
                Arc::new(
                    anovex_protocol::shadowtls::ShadowTlsOutbound::new(
                        outbound.tag.clone(),
                        server_at(&opts.server, opts.server_port.unwrap_or(443)),
                        opts.password.clone(),
                        server_name,
                        opts.strict_mode,
                        timeout,
                    )
                    .with_resolver(psn_resolver.clone()),
                )
            }
            OutboundKind::Ssh(opts) => {
                let port = opts.server_port.unwrap_or(22);
                let timeout = opts
                    .connect_timeout
                    .map(|d| d.get())
                    .unwrap_or_else(|| Duration::from_secs(10));
                let ssh = anovex_protocol::ssh::SshOutbound::new(
                    outbound.tag.clone(),
                    server_at(&opts.server, port),
                    opts,
                    timeout,
                )
                .map_err(BuildError::Config)?
                .with_resolver(psn_resolver.clone());
                Arc::new(ssh)
            }
            OutboundKind::Tor(opts) => Arc::new(
                anovex_protocol::tor::TorOutbound::new(&outbound.tag, opts)
                    .with_resolver(psn_resolver.clone()),
            ),
            OutboundKind::WireGuard(opts) => {
                let proto_opts = anovex_protocol::wireguard::WireGuardOutboundOptions {
                    private_key: opts.private_key.clone(),
                    peer_public_key: opts.peer_public_key.clone(),
                    peer_endpoint: opts.peer_endpoint.clone(),
                    peer_preshared_key: opts.peer_preshared_key.clone(),
                    local_address: opts.local_address.clone(),
                    mtu: opts.mtu,
                    server_port: opts.server_port,
                    detour: opts.detour.clone(),
                    connect_timeout: opts.connect_timeout.map(|d| d.get().as_secs()),
                };
                let wg =
                    anovex_protocol::wireguard::WireGuardOutbound::new(&outbound.tag, &proto_opts)
                        .map_err(|e| BuildError::Config(format!("wireguard: {e}")))?;
                Arc::new(wg)
            }
            OutboundKind::Warp(opts) => {
                // WARP is WireGuard with Cloudflare-provisioned keys and a
                // selected edge endpoint; reuse the same data plane.
                let proto_opts = anovex_protocol::wireguard::WireGuardOutboundOptions {
                    private_key: opts.private_key.clone(),
                    peer_public_key: opts.peer_public_key.clone(),
                    peer_endpoint: opts.peer_endpoint.clone(),
                    peer_preshared_key: None,
                    local_address: if opts.local_address.is_empty() {
                        vec!["172.16.0.2/32".to_string()]
                    } else {
                        opts.local_address.clone()
                    },
                    mtu: Some(opts.mtu.unwrap_or(1280)),
                    server_port: None,
                    detour: opts.detour.clone(),
                    connect_timeout: opts.connect_timeout.map(|d| d.get().as_secs()),
                };
                let wg =
                    anovex_protocol::wireguard::WireGuardOutbound::new(&outbound.tag, &proto_opts)
                        .map_err(|e| BuildError::Config(format!("warp: {e}")))?;
                Arc::new(wg)
            }
            OutboundKind::Reality(opts) => {
                let proto_opts = anovex_protocol::reality::RealityOutboundOptions {
                    private_key: opts.private_key.clone(),
                    public_key: opts.public_key.clone(),
                    short_id: opts.short_id.clone(),
                    server_name: opts.server_name.clone(),
                    server: opts.server.clone(),
                    server_port: opts.server_port,
                    fingerprint: opts.fingerprint.clone(),
                    alpn: opts.alpn.clone(),
                    detour: opts.detour.clone(),
                    connect_timeout: opts.connect_timeout.map(|d| d.get().as_secs()),
                };
                Arc::new(
                    anovex_protocol::reality::RealityOutbound::new(&outbound.tag, proto_opts)
                        .with_resolver(psn_resolver.clone()),
                )
            }
            OutboundKind::Selector(_)
            | OutboundKind::UrlTest(_)
            | OutboundKind::Fallback(_)
            | OutboundKind::LoadBalance(_) => {
                return Err(BuildError::Config(format!(
                    "group outbound `{}` must be built in the group pass",
                    outbound.tag
                )))
            }
        })
    };

    // Pass 1: non-group outbounds without a detour, so detour targets already exist below.
    for outbound in &config.outbounds {
        if is_group(outbound) || outbound_detour(outbound).is_some() {
            continue;
        }
        let object = build_simple(outbound, None)?;
        registry
            .write()
            .insert(outbound.tag.clone(), Arc::clone(&object));
        tags.push(outbound.tag.clone());
        simple.push(Arc::clone(&object));
    }

    // Pass 1b: detour outbounds. Their configured server is replaced by a loopback bridge that
    // opens the real connection through the detour outbound. Validation only allows TCP-carried
    // protocols and a single, detour-free target, so the target is guaranteed to exist here.
    let detour_cancel = CancellationToken::new();
    for outbound in &config.outbounds {
        let Some(detour) = outbound_detour(outbound) else {
            continue;
        };
        let detour_outbound = registry.read().get(detour).cloned().ok_or_else(|| {
            BuildError::Config(format!(
                "outbound `{}` detour `{detour}` was not built (must be a non-group outbound)",
                outbound.tag
            ))
        })?;
        let (host, port) = outbound_server_addr(outbound).ok_or_else(|| {
            BuildError::Config(format!(
                "outbound `{}` has a detour but no dialable server",
                outbound.tag
            ))
        })?;
        let bridge = crate::detour::start(
            format!("{} -> {detour}", outbound.tag),
            detour_outbound,
            parse_host_addr(&host, port),
            Duration::from_secs(10),
            detour_cancel.clone(),
        )
        .await?;
        let dial = SocksAddr::new_ip(bridge.ip(), bridge.port());
        let object = build_simple(outbound, Some(&dial))?;
        registry
            .write()
            .insert(outbound.tag.clone(), Arc::clone(&object));
        tags.push(outbound.tag.clone());
        simple.push(Arc::clone(&object));
    }

    // Pass 2: groups see all simple members through the registry.
    let mut refresh: Vec<Arc<RefreshHandle>> = Vec::new();
    for outbound in &config.outbounds {
        let object: Arc<dyn Outbound> = match &outbound.kind {
            OutboundKind::Selector(opts) => {
                let default = opts
                    .default
                    .clone()
                    .or_else(|| opts.outbounds.first().cloned())
                    .ok_or_else(|| {
                        BuildError::Config(format!("selector `{}` has no outbounds", outbound.tag))
                    })?;
                Arc::new(SelectorGroup::new(
                    outbound.tag.clone(),
                    registry.clone(),
                    opts.outbounds.clone(),
                    default,
                ))
            }
            OutboundKind::Fallback(opts) => {
                let default = opts
                    .default
                    .clone()
                    .or_else(|| opts.outbounds.first().cloned())
                    .ok_or_else(|| {
                        BuildError::Config(format!("fallback `{}` has no outbounds", outbound.tag))
                    })?;
                Arc::new(SelectorGroup::new(
                    outbound.tag.clone(),
                    registry.clone(),
                    opts.outbounds.clone(),
                    default,
                ))
            }
            OutboundKind::LoadBalance(opts) => Arc::new(LoadBalanceGroup::new(
                outbound.tag.clone(),
                registry.clone(),
                opts.outbounds.clone(),
            )),
            OutboundKind::UrlTest(opts) => {
                // `[testing] enabled/interval/test_url` act as profile-wide defaults for
                // urltest groups that do not specify their own URL/interval.
                let test_url = opts.url.clone().or_else(|| {
                    (config.testing.enabled && !config.testing.test_url.is_empty())
                        .then(|| config.testing.test_url.clone())
                });
                let group = Arc::new(
                    UrlTestGroup::new(
                        outbound.tag.clone(),
                        registry.clone(),
                        opts.outbounds.clone(),
                        Arc::clone(probe),
                        opts.tolerance.unwrap_or(50) as f64,
                    )
                    .with_test_url(test_url),
                );
                let period = opts
                    .interval
                    .map(|v| v.get())
                    .or_else(|| {
                        config
                            .testing
                            .enabled
                            .then(|| config.testing.interval.get())
                    })
                    .unwrap_or_else(|| Duration::from_secs(60));
                refresh.push(Arc::new(RefreshHandle {
                    group: Arc::clone(&group),
                    period,
                }));
                group
            }
            _ => continue,
        };
        registry
            .write()
            .insert(outbound.tag.clone(), Arc::clone(&object));
        tags.push(outbound.tag.clone());
        all.push(object);
    }

    let default_outbound = config.route.final_outbound.clone().or_else(|| {
        // Never silently send unmatched traffic to the first proxy in the list. Prefer an
        // explicit `direct` outbound, then fall back to the first tag with a warning.
        if let Some(direct) = tags.iter().find(|tag| tag.as_str() == "direct") {
            return Some(direct.clone());
        }
        let first = tags.first().cloned();
        if let Some(tag) = &first {
            tracing::warn!(
                outbound = %tag,
                "route.final is not set; falling back to the first outbound"
            );
        }
        first
    });

    // The geo database is loaded once in `build()` and shared with both the
    // route router and the DNS router, so `geosite:`/`geoip:` rules behave
    // identically for connection routing and DNS upstream selection.

    let mut builder = RouterBuilder::new(rule_sets)
        .rules(config.route.rules.clone())
        .geo(geo);
    if let Some(tag) = default_outbound {
        builder = builder.default_outbound(tag);
    }
    for outbound in simple.into_iter().chain(all) {
        builder = builder.add_outbound(outbound);
    }
    let router = Arc::new(
        builder
            .build()
            .map_err(|e| BuildError::Route(e.to_string()))?,
    );
    *urltest_refresh = refresh;
    Ok((Vec::new(), router, tags, registry, detour_cancel))
}

fn is_group(outbound: &anovex_option::outbound::Outbound) -> bool {
    matches!(
        &outbound.kind,
        OutboundKind::Selector(_)
            | OutboundKind::UrlTest(_)
            | OutboundKind::Fallback(_)
            | OutboundKind::LoadBalance(_)
    )
}

fn outbound_detour(outbound: &anovex_option::outbound::Outbound) -> Option<&str> {
    match &outbound.kind {
        OutboundKind::Direct(o) => o.detour.as_deref(),
        OutboundKind::Socks(o) => o.detour.as_deref(),
        OutboundKind::Http(o) => o.detour.as_deref(),
        OutboundKind::Shadowsocks(o) => o.detour.as_deref(),
        OutboundKind::Vmess(o) => o.detour.as_deref(),
        OutboundKind::Naive(o) => o.detour.as_deref(),
        OutboundKind::AnyTls(o) => o.detour.as_deref(),
        OutboundKind::Hysteria2(o) => o.detour.as_deref(),
        OutboundKind::Tuic(o) => o.detour.as_deref(),
        OutboundKind::ShadowTls(o) => o.detour.as_deref(),
        OutboundKind::Vless(o) => o.detour.as_deref(),
        OutboundKind::Trojan(o) => o.detour.as_deref(),
        OutboundKind::Ssh(o) => o.detour.as_deref(),
        OutboundKind::Tor(o) => o.detour.as_deref(),
        OutboundKind::WireGuard(o) => o.detour.as_deref(),
        OutboundKind::Warp(o) => o.detour.as_deref(),
        OutboundKind::Reality(o) => o.detour.as_deref(),
        OutboundKind::Selector(o) | OutboundKind::Fallback(o) => o.detour.as_deref(),
        OutboundKind::UrlTest(o) => o.detour.as_deref(),
        OutboundKind::LoadBalance(o) => o.detour.as_deref(),
        OutboundKind::Block => None,
    }
}

/// Server address a detour bridge should connect to, before the protocol's own TLS/WS layer.
fn outbound_server_addr(outbound: &anovex_option::outbound::Outbound) -> Option<(String, u16)> {
    match &outbound.kind {
        OutboundKind::Socks(o) => Some((o.server.clone(), o.server_port.unwrap_or(1080))),
        OutboundKind::Http(o) => Some((o.server.clone(), o.server_port.unwrap_or(8080))),
        OutboundKind::Vless(o) => Some((o.server.clone(), o.server_port.unwrap_or(443))),
        OutboundKind::Trojan(o) => Some((o.server.clone(), o.server_port.unwrap_or(443))),
        OutboundKind::Vmess(o) => Some((o.server.clone(), o.server_port.unwrap_or(443))),
        OutboundKind::Naive(o) => Some((o.server.clone(), o.server_port.unwrap_or(443))),
        OutboundKind::AnyTls(o) => Some((o.server.clone(), o.server_port.unwrap_or(443))),
        OutboundKind::ShadowTls(o) => Some((o.server.clone(), o.server_port.unwrap_or(443))),
        OutboundKind::Ssh(o) => Some((o.server.clone(), o.server_port.unwrap_or(22))),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::{collect_node_hosts, geo_rules_exist};
    use anovex_option::Config;

    #[test]
    fn geo_rules_exist_detects_route_dns_and_nested_matchers() {
        let base = r#"
[[outbounds]]
tag = "direct"
type = "direct"

[route]
final = "direct"
"#;
        assert!(!geo_rules_exist(
            &Config::parse_str(base).expect("base parses")
        ));

        let route_geo = format!(
            "{base}\n[[route.rules]]\ngeosite = [\"example-tag\"]\noutbound = \"direct\"\n"
        );
        assert!(geo_rules_exist(
            &Config::parse_str(&route_geo).expect("route geo parses")
        ));

        let dns_geo = format!(
            "{base}\n[[dns.servers]]\ntag = \"example-dns\"\naddress = \"127.0.0.1\"\nserver_port = 53\n\n[[dns.rules]]\ngeoip = [\"example-tag\"]\nserver = \"example-dns\"\n"
        );
        assert!(geo_rules_exist(
            &Config::parse_str(&dns_geo).expect("dns geo parses")
        ));

        let nested = format!(
            "{base}\n[[route.rules]]\noutbound = \"direct\"\n[[route.rules.rules]]\nsource_geoip = [\"example-tag\"]\noutbound = \"direct\"\n"
        );
        assert!(geo_rules_exist(
            &Config::parse_str(&nested).expect("nested geo parses")
        ));
    }

    /// The node-domain allow-list must be derived ONLY from the current config's outbound
    /// servers, normalized (trailing dot / case), and exclude literal IPs. This is what keeps
    /// the proxy-server nameserver isolated to one provider's nodes.
    #[test]
    fn collect_node_hosts_is_scoped_and_normalized() {
        let text = r#"
[[outbounds]]
tag = "a"
type = "trojan"
server = "NODE-A.Example.test."
server_port = 443
password = "pw"
tls.enabled = true

[[outbounds]]
tag = "b"
type = "hysteria2"
server = "node-b.example.test"
server_port = 443
password = "pw"
tls.enabled = true

[[outbounds]]
tag = "ip-node"
type = "socks"
server = "1.2.3.4"
server_port = 1080

[[outbounds]]
tag = "direct"
type = "direct"

[route]
final = "direct"
"#;
        let cfg = Config::parse_str(text).expect("config parses");
        let hosts = collect_node_hosts(&cfg);
        assert_eq!(hosts.len(), 2, "exactly the two DNS-named nodes: {hosts:?}");
        assert!(hosts.contains("node-a.example.test"));
        assert!(hosts.contains("node-b.example.test"));
        assert!(
            !hosts.contains("1.2.3.4"),
            "literal IPs must not be scoped as domains"
        );
        // A domain from a DIFFERENT provider must never appear.
        assert!(!hosts.iter().any(|h| h.contains("other-provider")));
    }

    /// Two different subscriptions must produce disjoint node-domain scopes: applying profile B
    /// can never leave profile A's node domains resolvable through B's nameserver.
    #[test]
    fn node_host_scopes_of_two_profiles_are_disjoint() {
        let profile_a = r#"
[[outbounds]]
tag = "a1"
type = "trojan"
server = "node-a1.airport-a.test"
server_port = 443
password = "pw"
tls.enabled = true

[[outbounds]]
tag = "direct"
type = "direct"

[route]
final = "direct"
"#;
        let profile_b = r#"
[[outbounds]]
tag = "b1"
type = "trojan"
server = "node-b1.airport-b.test"
server_port = 443
password = "pw"
tls.enabled = true

[[outbounds]]
tag = "direct"
type = "direct"

[route]
final = "direct"
"#;
        let a = collect_node_hosts(&Config::parse_str(profile_a).expect("profile A parses"));
        let b = collect_node_hosts(&Config::parse_str(profile_b).expect("profile B parses"));
        assert!(
            a.is_disjoint(&b),
            "scopes must not overlap: a={a:?} b={b:?}"
        );
        assert!(!b.contains("node-a1.airport-a.test"));
        assert!(!a.contains("node-b1.airport-b.test"));
    }
}
