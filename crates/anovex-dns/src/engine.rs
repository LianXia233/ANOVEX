//! DNS engine: request pipeline (hosts -> rules -> reject/upstream), cache with
//! request coalescing, retry with failover and server health tracking.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use parking_lot::Mutex;
use tokio::sync::broadcast;

use anovex_common::stats::Counters;

use crate::cache::{CacheKey, CacheStats, DnsCache};
use crate::client::DnsError;
use crate::message::{Message, Question, Record, ResponseCode};
use crate::name::Name;
use crate::record::{RData, RecordType};
use crate::router::{DnsQueryMeta, DnsRouter, DnsTarget, Strategy};

const MAX_INFLIGHT_WAITERS: usize = 16;

/// Removes an in-flight singleflight entry even if the leader future is cancelled/dropped.
/// Without this, followers would wait on a broadcast channel whose sender is never dropped.
struct InflightGuard<'a> {
    inflight: &'a Mutex<HashMap<CacheKey, broadcast::Sender<Result<Message, DnsError>>>>,
    key: CacheKey,
}

impl Drop for InflightGuard<'_> {
    fn drop(&mut self) {
        self.inflight.lock().remove(&self.key);
    }
}
const FAILURE_THRESHOLD: u32 = 3;
const COOLDOWN: Duration = Duration::from_secs(5);

#[derive(Debug, Clone)]
pub struct DnsEngineConfig {
    pub router: Arc<DnsRouter>,
    pub cache: Option<Arc<DnsCache>>,
    pub timeout: Duration,
    pub retries: usize,
    pub counters: Arc<Counters>,
    /// Records `A`/`AAAA` answers as `IP → domain` mappings when enabled (`dns.reverse_mapping`).
    pub reverse_mapping: bool,
    /// EDNS Client Subnet CIDR (RFC 7871) attached to outgoing queries (`dns.client_subnet`).
    pub client_subnet: Option<String>,
    /// Optimistic-cache serving window (`dns.optimistic.interval`); defaults to 300s.
    pub optimistic_window: Option<Duration>,
}

#[derive(Debug, Default, Clone)]
struct Health {
    consecutive_failures: u32,
    cooldown_until: Option<Instant>,
    /// Lifetime (process-local) success/failure counters used for the per-server score.
    success_total: u64,
    failure_total: u64,
    /// Exponentially weighted moving average of successful exchange latency (milliseconds).
    ewma_latency_ms: f64,
}

impl Health {
    fn available(&self) -> bool {
        match self.cooldown_until {
            Some(until) => Instant::now() >= until,
            None => true,
        }
    }

    /// Higher is better. Cooling-down servers score negative so they are tried last; healthy
    /// servers are ranked by success ratio with a latency penalty (EWMA). Servers with no
    /// history get a neutral prior so a fresh backup is preferred over a known-slow one.
    fn score(&self) -> f64 {
        if !self.available() {
            return -1.0;
        }
        let total = self.success_total + self.failure_total;
        let success_ratio = if total == 0 {
            0.9
        } else {
            self.success_total as f64 / total as f64
        };
        let latency_ms = if total == 0 {
            50.0
        } else {
            self.ewma_latency_ms.max(1.0)
        };
        success_ratio * 1000.0 - latency_ms.min(5000.0) * 0.1
    }
}

#[derive(Debug)]
pub struct DnsEngine {
    config: DnsEngineConfig,
    audit: Arc<crate::audit::AuditLog>,
    reverse: Arc<crate::reverse::ReverseMapping>,
    client_subnet: Option<String>,
    optimistic_window: Duration,
    inflight: Mutex<HashMap<CacheKey, broadcast::Sender<Result<Message, DnsError>>>>,
    health: Mutex<HashMap<String, Health>>,
    /// Recovery-selected upstream. When set, it is tried first regardless of rule default and
    /// its cooldown is ignored for one probe, so a switch can actually take effect.
    preferred: Mutex<Option<String>>,
}

impl DnsEngine {
    pub fn new(config: DnsEngineConfig) -> Arc<Self> {
        let reverse_mapping = config.reverse_mapping;
        let client_subnet = config.client_subnet.clone();
        let optimistic_window = config
            .optimistic_window
            .unwrap_or_else(|| Duration::from_secs(300));
        Arc::new(Self {
            audit: crate::audit::AuditLog::new(4096),
            reverse: Arc::new(crate::reverse::ReverseMapping::new(reverse_mapping, 4096)),
            client_subnet,
            optimistic_window,
            config,
            inflight: Mutex::new(HashMap::new()),
            health: Mutex::new(HashMap::new()),
            preferred: Mutex::new(None),
        })
    }

    pub fn router(&self) -> &Arc<DnsRouter> {
        &self.config.router
    }

    /// Optimistic cache window: expired entries are still served for this long while refreshing.
    pub fn set_optimistic_window(&mut self, window: Duration) {
        self.optimistic_window = window;
    }

    pub fn audit(&self) -> &Arc<crate::audit::AuditLog> {
        &self.audit
    }

    /// Query log + per-upstream statistics, for the monitoring API.
    pub fn audit_recent(&self, limit: usize) -> Vec<crate::audit::QueryRecord> {
        self.audit.recent(limit)
    }

    pub fn upstream_stats(&self) -> Vec<(String, crate::audit::UpstreamStat)> {
        self.audit.upstream_stats()
    }

    /// Most-queried domains over the audit window, for ranking endpoints.
    pub fn top_domains(&self, limit: usize) -> Vec<(String, u64)> {
        self.audit.top_domains(limit)
    }

    /// Re-resolves `domains` every `interval` so caches stay warm for hot names.
    pub fn spawn_prewarm(
        self: &Arc<Self>,
        domains: Vec<String>,
        interval: Duration,
        cancel: tokio_util::sync::CancellationToken,
    ) -> tokio::task::JoinHandle<()> {
        let engine = self.clone();
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(interval);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                tokio::select! {
                    _ = cancel.cancelled() => break,
                    _ = ticker.tick() => {
                        for domain in &domains {
                            let meta = crate::router::DnsQueryMeta::default();
                            if let Err(e) = engine.resolve(domain, crate::router::Strategy::PreferIpv4, &meta).await {
                                tracing::debug!(%domain, error = %e, "prewarm resolve failed");
                            }
                        }
                    }
                }
            }
        })
    }

    pub fn cache(&self) -> Option<&Arc<DnsCache>> {
        self.config.cache.as_ref()
    }

    /// The IP → domain reverse map (enabled by `dns.reverse_mapping`).
    pub fn reverse(&self) -> &Arc<crate::reverse::ReverseMapping> {
        &self.reverse
    }

    /// Looks up a domain for `ip` from the reverse map, if enabled and a live entry exists.
    pub fn reverse_lookup(&self, ip: std::net::IpAddr) -> Option<String> {
        self.reverse.lookup(ip)
    }

    /// Returns all live domain associations (with CNAME chains) for `ip`.
    pub fn reverse_lookup_all(
        &self,
        ip: std::net::IpAddr,
    ) -> Vec<crate::reverse::DomainAssociation> {
        self.reverse.lookup_all(ip)
    }

    /// Records the A/AAAA answers and CNAME chain of a response as `IP <-> domain` associations.
    fn record_reverse(&self, domain: &str, response: &Message) {
        if !self.reverse.is_enabled() {
            return;
        }
        let ips = response.answer_ips();
        if ips.is_empty() {
            return;
        }
        let cnames: Vec<String> = response
            .answers
            .iter()
            .filter_map(|r| match &r.rdata {
                crate::record::RData::Cname(target) => Some(target.to_string()),
                _ => None,
            })
            .collect();
        let ttl = Duration::from_secs(response.min_answer_ttl() as u64);
        self.reverse.insert_with_cnames(domain, &cnames, &ips, ttl);
    }

    pub fn cache_stats(&self) -> Option<CacheStats> {
        self.config.cache.as_ref().map(|c| c.stats())
    }

    /// Empties the DNS cache entirely. Unlike `purge_expired`, this also drops unexpired
    /// entries, so both the `/dns/purge` API and the `FlushDnsCache` recovery action have a
    /// deterministic, verifiable effect (the cache is empty afterwards).
    pub fn purge_cache(&self) -> usize {
        match &self.config.cache {
            Some(cache) => {
                let purged = cache.len();
                cache.clear();
                purged
            }
            None => 0,
        }
    }

    /// Always produces a DNS response suitable for sending back to the client.
    pub async fn handle(self: &Arc<Self>, query: &Message, meta: &DnsQueryMeta<'_>) -> Message {
        if !query.header.is_response() && query.header.opcode() != 0 {
            return Message::response_for(query, ResponseCode::NOTIMP);
        }
        let Some(question) = query.question() else {
            return Message::response_for(query, ResponseCode::FORMERR);
        };
        if question.qclass != 1 && question.qclass != 255 {
            return Message::response_for(query, ResponseCode::NOTIMP);
        }
        let mut response = match self.query(query, meta).await {
            Ok(response) => response,
            Err(e) => {
                tracing::debug!(error = %e, question = %question.name, "DNS query failed");
                Message::response_for(query, ResponseCode::SERVFAIL)
            }
        };
        response.header.id = query.header.id;
        if query.edns().is_some() && response.edns().is_none() {
            response.set_edns(1232, query.dnssec_ok());
        }
        response
    }

    pub async fn query(
        self: &Arc<Self>,
        query: &Message,
        meta: &DnsQueryMeta<'_>,
    ) -> Result<Message, DnsError> {
        let started = std::time::Instant::now();
        let question = query
            .question()
            .cloned()
            .ok_or_else(|| DnsError::Protocol("query has no question".into()))?;
        self.config
            .counters
            .dns_queries
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let target = self.config.router.route(query, meta);
        let target_tag = match &target {
            DnsTarget::Server(tag) => tag.clone(),
            DnsTarget::Reject => "reject".to_string(),
            DnsTarget::Hosts => "hosts".to_string(),
        };
        let key = CacheKey::from_query(query);
        if let (Some(cache), Some(key)) = (&self.config.cache, &key) {
            if !matches!(target, DnsTarget::Reject) {
                if let Some((mut cached, stale)) = cache.get_optimistic(key, self.optimistic_window)
                {
                    cached.header.id = query.header.id;
                    let rcode = cached.response_code().code();
                    if stale {
                        // Serve the stale answer now and refresh it in the background.
                        let me = self.clone();
                        let q = query.clone();
                        let tag = target_tag.clone();
                        tokio::spawn(async move {
                            let _ = me.query_upstream(&tag, &q).await;
                        });
                    }
                    self.audit.record(crate::audit::QueryRecord {
                        name: question.name.to_string(),
                        qtype: question.qtype.code(),
                        upstream: target_tag,
                        rcode: rcode as i16,
                        latency_ms: 0,
                        cache_hit: true,
                        stale,
                        failure: false,
                        at_unix_ms: crate::audit::now_ms_public(),
                        answers: cached
                            .answer_ips()
                            .iter()
                            .take(4)
                            .map(|ip| ip.to_string())
                            .collect(),
                        answer_count: cached.answers.len(),
                    });
                    self.record_reverse(&question.name.to_string(), &cached);
                    return Ok(cached);
                }
            }
        }
        // Attach EDNS Client Subnet to the query sent upstream. The cache key is derived from
        // the question only, so the ECS hint does not fragment the cache (matching this core's
        // keying model); it still reaches the upstream for geo-steered answers.
        let upstream_query = match &self.client_subnet {
            Some(cidr) => {
                let mut q = query.clone();
                if let Err(e) = q.set_client_subnet(cidr) {
                    tracing::warn!(error = %e, "failed to apply dns.client_subnet");
                }
                q
            }
            None => query.clone(),
        };
        let outcome = self
            .dispatch(&upstream_query, &question, target, meta)
            .await;
        let latency_ms = started.elapsed().as_millis() as u64;
        self.audit.record(crate::audit::QueryRecord {
            name: question.name.to_string(),
            qtype: question.qtype.code(),
            upstream: target_tag,
            rcode: outcome
                .as_ref()
                .map(|r| r.response_code().code() as i16)
                .unwrap_or(-1),
            latency_ms,
            cache_hit: false,
            stale: false,
            failure: outcome.is_err(),
            at_unix_ms: crate::audit::now_ms_public(),
            answers: outcome
                .as_ref()
                .map(|r| {
                    r.answer_ips()
                        .iter()
                        .take(4)
                        .map(|ip| ip.to_string())
                        .collect()
                })
                .unwrap_or_default(),
            answer_count: outcome
                .as_ref()
                .map(|r| r.answers.len())
                .unwrap_or_default(),
        });
        if let Ok(response) = &outcome {
            self.record_reverse(&question.name.to_string(), response);
        }
        outcome
    }

    async fn dispatch(
        &self,
        query: &Message,
        question: &crate::message::Question,
        target: DnsTarget,
        _meta: &DnsQueryMeta<'_>,
    ) -> Result<Message, DnsError> {
        match target {
            DnsTarget::Reject => {
                let mut response = Message::response_for(query, ResponseCode::REFUSED);
                response.answers.clear();
                Ok(response)
            }
            DnsTarget::Hosts => {
                if let Some(response) = self.hosts_response(query, question) {
                    return Ok(response);
                }
                // Hosts miss: fall back to the first configured upstream.
                match self.fallback_server() {
                    Some(tag) => self.query_upstream(&tag, query).await,
                    None => Err(DnsError::NoServer(
                        "hosts miss and no upstream configured".into(),
                    )),
                }
            }
            DnsTarget::Server(tag) => self.query_upstream(&tag, query).await,
        }
    }

    fn fallback_server(&self) -> Option<String> {
        if let Some(preferred) = self.preferred.lock().clone() {
            if self.config.router.server(&preferred).is_some() {
                return Some(preferred);
            }
        }
        let mut tags = self.config.router.server_tags();
        tags.sort();
        tags.first().cloned()
    }

    async fn query_upstream(&self, tag: &str, query: &Message) -> Result<Message, DnsError> {
        let key = CacheKey::from_query(query);
        if let (Some(cache), Some(key)) = (&self.config.cache, &key) {
            if let Some(mut cached) = cache.get(key) {
                cached.header.id = query.header.id;
                return Ok(cached);
            }
        }
        let result = match &key {
            Some(key) => self.coalesced(key, query, tag).await,
            None => self.exchange_with_failover(tag, query).await,
        };
        let mut response = result?;
        response.header.id = query.header.id;
        Ok(response)
    }

    /// Ensures only one upstream request per cache key is in flight; concurrent callers wait.
    async fn coalesced(
        &self,
        key: &CacheKey,
        query: &Message,
        tag: &str,
    ) -> Result<Message, DnsError> {
        let waiter = {
            let mut inflight = self.inflight.lock();
            match inflight.get(key) {
                Some(tx) => Some(tx.subscribe()),
                None => {
                    let (tx, _) = broadcast::channel(MAX_INFLIGHT_WAITERS);
                    inflight.insert(key.clone(), tx);
                    None
                }
            }
        };
        if let Some(mut rx) = waiter {
            return match rx.recv().await {
                Ok(result) => result,
                Err(_) => Err(DnsError::NoServer("upstream request was cancelled".into())),
            };
        }

        // Leader: the guard guarantees the entry disappears even if this future is dropped
        // (connection aborted, shutdown, panic unwinding), closing the broadcast channel so
        // followers fail fast instead of hanging forever.
        let _guard = InflightGuard {
            inflight: &self.inflight,
            key: key.clone(),
        };
        let result = self.exchange_with_failover(tag, query).await;
        if let Ok(response) = &result {
            if let Some(cache) = &self.config.cache {
                cache.insert(key.clone(), response.clone());
            }
        }
        // Wake all current followers, then drop the entry.
        if let Some(tx) = self.inflight.lock().remove(key) {
            let _ = tx.send(result.clone());
        }
        result
    }

    /// Orders the failover candidates: the rule-selected upstream always comes first, then all
    /// other upstreams by health score (success ratio + EWMA latency), with the tag as a
    /// deterministic tie-breaker instead of the previous arbitrary `HashMap` iteration order.
    fn ordered_candidates(&self, preferred: &str) -> Vec<String> {
        let mut candidates = vec![preferred.to_string()];
        let health = self.health.lock();
        let mut others: Vec<(String, f64)> = self
            .config
            .router
            .server_tags()
            .into_iter()
            .filter(|tag| tag != preferred)
            .map(|tag| {
                let score = health
                    .get(&tag)
                    .map(Health::score)
                    .unwrap_or_else(|| Health::default().score());
                (tag, score)
            })
            .collect();
        others.sort_by(|a, b| {
            b.1.partial_cmp(&a.1)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| a.0.cmp(&b.0))
        });
        candidates.extend(others.into_iter().map(|(tag, _)| tag));
        candidates
    }

    async fn exchange_with_failover(
        &self,
        preferred: &str,
        query: &Message,
    ) -> Result<Message, DnsError> {
        // A recovery-selected upstream takes priority over the rule default.
        let preferred = self
            .preferred
            .lock()
            .clone()
            .unwrap_or_else(|| preferred.to_string());
        let mut candidates = self.ordered_candidates(&preferred);
        let mut last_error = None;
        let attempts = self.config.retries.max(1) + 1;
        for attempt in 0..attempts {
            for tag in &candidates {
                // Give the explicitly selected upstream one uncoolded probe per attempt so a
                // switch is not defeated by a cooldown recorded before the switch.
                if !self.server_available(tag) && *tag != preferred {
                    continue;
                }
                let Some(server) = self.config.router.server(tag) else {
                    continue;
                };
                let started = Instant::now();
                match server.exchange(query).await {
                    Ok(response) => {
                        if !response.response_code().is_success()
                            && !response.response_code().is_nxdomain()
                        {
                            self.record_failure(tag);
                            last_error = Some(DnsError::Rcode(response.response_code()));
                            continue;
                        }
                        self.record_success(tag, started.elapsed());
                        return Ok(response);
                    }
                    Err(e) => {
                        tracing::debug!(server = tag, attempt, error = %e, "upstream DNS failed");
                        self.record_failure(tag);
                        last_error = Some(e);
                    }
                }
            }
            // Reorder before the next attempt so a server that just failed moves behind one
            // that has been healthy.
            if attempt + 1 < attempts {
                candidates = self.ordered_candidates(&preferred);
                tokio::time::sleep(Duration::from_millis(50 * (attempt as u64 + 1))).await;
            }
        }
        Err(last_error.unwrap_or_else(|| DnsError::NoServer("no healthy upstream".into())))
    }

    fn server_available(&self, tag: &str) -> bool {
        self.health
            .lock()
            .get(tag)
            .map(|h| h.available())
            .unwrap_or(true)
    }

    fn record_failure(&self, tag: &str) {
        let mut health = self.health.lock();
        let entry = health.entry(tag.to_string()).or_default();
        entry.consecutive_failures += 1;
        entry.failure_total = entry.failure_total.saturating_add(1);
        if entry.consecutive_failures >= FAILURE_THRESHOLD {
            entry.cooldown_until = Some(Instant::now() + COOLDOWN);
            entry.consecutive_failures = 0;
            tracing::warn!(
                server = tag,
                "DNS upstream entering cooldown after repeated failures"
            );
        }
    }

    fn record_success(&self, tag: &str, latency: Duration) {
        let mut health = self.health.lock();
        let entry = health.entry(tag.to_string()).or_default();
        let sample = latency.as_secs_f64() * 1000.0;
        entry.ewma_latency_ms = if entry.success_total == 0 {
            sample
        } else {
            entry.ewma_latency_ms * 0.8 + sample * 0.2
        };
        entry.success_total = entry.success_total.saturating_add(1);
        entry.consecutive_failures = 0;
        entry.cooldown_until = None;
    }

    pub fn server_health(&self) -> Vec<(String, u32, bool)> {
        self.health
            .lock()
            .iter()
            .map(|(tag, h)| (tag.clone(), h.consecutive_failures, h.available()))
            .collect()
    }

    /// The recovery-selected upstream tag, or `None` when the rule default is in effect.
    pub fn preferred_server(&self) -> Option<String> {
        self.preferred.lock().clone()
    }

    /// Selects `tag` as the preferred upstream. Returns `false` (without changing anything) if
    /// `tag` is not a configured server, so a failed switch never reports success.
    pub fn switch_server(&self, tag: &str) -> bool {
        if self.config.router.server(tag).is_none() {
            return false;
        }
        *self.preferred.lock() = Some(tag.to_string());
        tracing::info!(server = tag, "recovery: preferred dns server switched");
        true
    }

    /// Clears the preferred upstream, returning to rule-based default selection.
    pub fn clear_preferred_server(&self) {
        *self.preferred.lock() = None;
    }

    /// Clears failure counters and cooldown for one or all servers. This is the concrete effect
    /// of `RestartDnsServer`: a supervised upstream is given a fresh, healthy state.
    pub fn reset_health(&self, tag: Option<&str>) -> bool {
        let mut health = self.health.lock();
        match tag {
            Some(tag) => match health.get_mut(tag) {
                Some(entry) => {
                    *entry = Health::default();
                    true
                }
                None => false,
            },
            None => {
                health.clear();
                true
            }
        }
    }

    /// Drops every pooled idle connection held by DNS upstreams. Returns the number of upstreams
    /// that actually held a connection (informational; an empty pool still counts as success).
    pub fn reset_pools(&self) -> usize {
        let mut dropped = 0;
        for tag in self.config.router.server_tags() {
            if let Some(server) = self.config.router.server(&tag) {
                server.reset_pool();
                dropped += 1;
            }
        }
        dropped
    }

    fn hosts_response(&self, query: &Message, question: &Question) -> Option<Message> {
        let hosts = self.config.router.hosts();
        let ips = hosts.lookup(&question.name.to_string())?;
        let mut response = Message::response_for(query, ResponseCode::NOERROR);
        for ip in ips {
            let rdata = match (ip, question.qtype) {
                (IpAddr::V4(v4), RecordType::A) => RData::A(*v4),
                (IpAddr::V6(v6), RecordType::Aaaa) => RData::Aaaa(*v6),
                (IpAddr::V4(v4), RecordType::Any) => RData::A(*v4),
                (IpAddr::V6(v6), RecordType::Any) => RData::Aaaa(*v6),
                _ => continue,
            };
            response.answers.push(Record {
                name: question.name.clone(),
                rtype: rdata.record_type(),
                class: 1,
                ttl: 3600,
                rdata,
            });
        }
        if response.answers.is_empty() {
            return None;
        }
        Some(response)
    }

    /// Resolves a domain to addresses following the configured strategy.
    pub async fn resolve(
        self: &Arc<Self>,
        domain: &str,
        strategy: Strategy,
        meta: &DnsQueryMeta<'_>,
    ) -> Result<Vec<IpAddr>, DnsError> {
        let name = Name::parse(domain).map_err(|e| DnsError::Protocol(e.to_string()))?;
        let mut families = Vec::new();
        if strategy.allow_ipv4() {
            families.push(RecordType::A);
        }
        if strategy.allow_ipv6() {
            families.push(RecordType::Aaaa);
        }
        if families.is_empty() {
            return Err(DnsError::Unsupported("no address family allowed".into()));
        }
        let mut queries = Vec::with_capacity(families.len());
        for (idx, qtype) in families.iter().enumerate() {
            let mut query =
                Message::new_query(rand::random::<u16>() ^ idx as u16, name.clone(), *qtype);
            query.set_edns(1232, false);
            queries.push(query);
        }
        let futures: Vec<_> = queries
            .iter()
            .map(|query| self.query(query, meta))
            .collect();
        let results = futures::future::join_all(futures).await;
        let mut ipv4 = Vec::new();
        let mut ipv6 = Vec::new();
        let mut last_error = None;
        for result in results {
            match result {
                Ok(response) => {
                    for ip in response.answer_ips() {
                        match ip {
                            IpAddr::V4(_) => ipv4.push(ip),
                            IpAddr::V6(_) => ipv6.push(ip),
                        }
                    }
                }
                Err(e) => last_error = Some(e),
            }
        }
        let mut ips = if strategy.prefer_ipv6() {
            ipv6.extend(ipv4);
            ipv6
        } else {
            ipv4.extend(ipv6);
            ipv4
        };
        ips.dedup();
        if ips.is_empty() {
            return Err(last_error.unwrap_or(DnsError::Rcode(ResponseCode::NXDOMAIN)));
        }
        Ok(ips)
    }
}
