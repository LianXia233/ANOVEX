//! DNS upstream groups: several upstreams behind one tag, queried concurrently, with an
//! independent cache per group (AtomDNS "exclusive routing group" semantics).
//!
//! The first successful response wins, so a slow or broken upstream never delays a healthy one.
//! Group results are cached separately from the global cache, which keeps a group's view of a
//! name stable regardless of what other groups resolved.

use std::pin::Pin;
use std::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use futures::stream::{FuturesUnordered, StreamExt};

use crate::cache::{CacheKey, DnsCache};
use crate::client::{DnsError, Exchange};
use crate::message::Message;
use crate::record::RecordType;
use crate::router::Strategy;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum GroupScheduleMode {
    #[default]
    Race,
    RoundRobin,
    Fallback,
}

#[derive(Debug, Default)]
struct MemberHealth {
    consecutive_failures: AtomicU32,
    cooldown_until_ms: AtomicU64,
    ewma_latency_us: AtomicU64,
}

impl MemberHealth {
    fn now_ms() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0)
    }

    fn is_healthy(&self) -> bool {
        let until = self.cooldown_until_ms.load(Ordering::Relaxed);
        until == 0 || Self::now_ms() >= until
    }

    fn record_success(&self, elapsed: Duration) {
        self.consecutive_failures.store(0, Ordering::Relaxed);
        self.cooldown_until_ms.store(0, Ordering::Relaxed);
        let us = elapsed.as_micros() as u64;
        let prev = self.ewma_latency_us.load(Ordering::Relaxed);
        let next = if prev == 0 { us } else { (prev * 3 + us) / 4 };
        self.ewma_latency_us.store(next, Ordering::Relaxed);
    }

    fn record_failure(&self) {
        let fails = self.consecutive_failures.fetch_add(1, Ordering::Relaxed) + 1;
        if fails >= 3 {
            self.cooldown_until_ms
                .store(Self::now_ms() + 15_000, Ordering::Relaxed);
        }
    }
}

pub struct GroupExchange {
    tag: String,
    members: Vec<Arc<dyn Exchange>>,
    health: Vec<MemberHealth>,
    cache: Arc<DnsCache>,
    timeout: Duration,
    strategy: Strategy,
    mode: GroupScheduleMode,
    rr_cursor: AtomicUsize,
}

impl std::fmt::Debug for GroupExchange {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GroupExchange")
            .field("tag", &self.tag)
            .field(
                "members",
                &self.members.iter().map(|m| m.tag()).collect::<Vec<_>>(),
            )
            .finish()
    }
}

impl GroupExchange {
    pub fn new(
        tag: impl Into<String>,
        members: Vec<Arc<dyn Exchange>>,
        cache: Arc<DnsCache>,
        timeout: Duration,
    ) -> Arc<Self> {
        Self::with_strategy(tag, members, cache, timeout, Strategy::PreferIpv4)
    }

    /// Constructs a group with an explicit address-family strategy. `prefer_*` reorders answer
    /// records so the preferred family comes first; `*_only` drops records of the other family.
    pub fn with_strategy(
        tag: impl Into<String>,
        members: Vec<Arc<dyn Exchange>>,
        cache: Arc<DnsCache>,
        timeout: Duration,
        strategy: Strategy,
    ) -> Arc<Self> {
        Self::with_schedule(
            tag,
            members,
            cache,
            timeout,
            strategy,
            GroupScheduleMode::Race,
        )
    }

    pub fn with_schedule(
        tag: impl Into<String>,
        members: Vec<Arc<dyn Exchange>>,
        cache: Arc<DnsCache>,
        timeout: Duration,
        strategy: Strategy,
        mode: GroupScheduleMode,
    ) -> Arc<Self> {
        let health = (0..members.len())
            .map(|_| MemberHealth::default())
            .collect();
        Arc::new(Self {
            tag: tag.into(),
            members,
            health,
            cache,
            timeout,
            strategy,
            mode,
            rr_cursor: AtomicUsize::new(0),
        })
    }

    pub fn cache(&self) -> &Arc<DnsCache> {
        &self.cache
    }

    pub fn members(&self) -> Vec<String> {
        self.members.iter().map(|m| m.tag().to_string()).collect()
    }

    pub fn strategy(&self) -> Strategy {
        self.strategy
    }

    /// Applies the group strategy to a member response. Returns `None` when an `*_only`
    /// strategy removed every address record, letting the caller try the next member.
    fn shape(&self, response: &mut Message) -> bool {
        let had_address = response
            .answers
            .iter()
            .any(|r| matches!(r.rtype, RecordType::A | RecordType::Aaaa));
        if !had_address {
            // NXDOMAIN/NODATA/CNAME-only: nothing to filter by address family.
            return true;
        }
        if !self.strategy.allow_ipv4() {
            response.answers.retain(|r| r.rtype != RecordType::A);
        }
        if !self.strategy.allow_ipv6() {
            response.answers.retain(|r| r.rtype != RecordType::Aaaa);
        }
        if self.strategy.prefer_ipv6() {
            response
                .answers
                .sort_by_key(|r| if r.rtype == RecordType::Aaaa { 0 } else { 1 });
        } else {
            response
                .answers
                .sort_by_key(|r| if r.rtype == RecordType::A { 0 } else { 1 });
        }
        response
            .answers
            .iter()
            .any(|r| matches!(r.rtype, RecordType::A | RecordType::Aaaa))
    }
}

#[async_trait]
impl Exchange for GroupExchange {
    async fn exchange(&self, query: &Message) -> Result<Message, DnsError> {
        let key = CacheKey::from_query(query);
        if let Some(key) = &key {
            if let Some(mut cached) = self.cache.get(key) {
                cached.header.id = query.header.id;
                return Ok(cached);
            }
        }
        if self.members.is_empty() {
            return Err(DnsError::NoServer(format!(
                "group `{}` has no members",
                self.tag
            )));
        }

        let mut indices: Vec<usize> = (0..self.members.len())
            .filter(|&i| self.health.get(i).map(|h| h.is_healthy()).unwrap_or(true))
            .collect();
        if indices.is_empty() {
            indices = (0..self.members.len()).collect();
        }

        if matches!(
            self.mode,
            GroupScheduleMode::RoundRobin | GroupScheduleMode::Fallback
        ) {
            if self.mode == GroupScheduleMode::RoundRobin && indices.len() > 1 {
                let offset = self.rr_cursor.fetch_add(1, Ordering::Relaxed) % indices.len();
                indices.rotate_left(offset);
            }
            let mut last_error = None;
            for idx in indices {
                let member = &self.members[idx];
                let started = Instant::now();
                match tokio::time::timeout(self.timeout, member.exchange(query)).await {
                    Ok(Ok(mut response)) => {
                        if let Some(h) = self.health.get(idx) {
                            h.record_success(started.elapsed());
                        }
                        if !self.shape(&mut response) {
                            continue;
                        }
                        response.header.id = query.header.id;
                        if let Some(key) = &key {
                            self.cache.insert(key.clone(), response.clone());
                        }
                        return Ok(response);
                    }
                    Ok(Err(e)) => {
                        if let Some(h) = self.health.get(idx) {
                            h.record_failure();
                        }
                        last_error = Some(e);
                    }
                    Err(_) => {
                        if let Some(h) = self.health.get(idx) {
                            h.record_failure();
                        }
                        last_error = Some(DnsError::Timeout);
                    }
                }
            }
            return Err(last_error.unwrap_or_else(|| {
                DnsError::NoServer(format!("group `{}` produced no response", self.tag))
            }));
        }

        let mut inflight: FuturesUnordered<
            Pin<
                Box<
                    dyn std::future::Future<Output = (usize, Instant, Result<Message, DnsError>)>
                        + Send
                        + '_,
                >,
            >,
        > = FuturesUnordered::new();
        for idx in indices {
            let member = &self.members[idx];
            inflight.push(Box::pin(async move {
                let started = Instant::now();
                let res = member.exchange(query).await;
                (idx, started, res)
            }));
        }

        let mut last_error = None;
        let deadline = tokio::time::Instant::now() + self.timeout;
        loop {
            let next = tokio::select! {
                item = inflight.next() => item,
                _ = tokio::time::sleep_until(deadline) => None,
            };
            match next {
                Some((idx, started, Ok(mut response))) => {
                    // A fast SERVFAIL/REFUSED from one member must not win the race against a
                    // slower healthy member. NXDOMAIN is a valid, cacheable answer.
                    let rcode = response.response_code();
                    if !rcode.is_success() && !rcode.is_nxdomain() {
                        if let Some(h) = self.health.get(idx) {
                            h.record_failure();
                        }
                        last_error = Some(DnsError::Rcode(rcode));
                        continue;
                    }
                    if let Some(h) = self.health.get(idx) {
                        h.record_success(started.elapsed());
                    }
                    if !self.shape(&mut response) {
                        // Strategy removed every address record; try the next member.
                        continue;
                    }
                    response.header.id = query.header.id;
                    if let Some(key) = &key {
                        self.cache.insert(key.clone(), response.clone());
                    }
                    return Ok(response);
                }
                Some((idx, _, Err(e))) => {
                    if let Some(h) = self.health.get(idx) {
                        h.record_failure();
                    }
                    last_error = Some(e);
                }
                None => break,
            }
        }
        Err(last_error.unwrap_or_else(|| {
            DnsError::NoServer(format!("group `{}` produced no response in time", self.tag))
        }))
    }

    fn tag(&self) -> &str {
        &self.tag
    }

    fn kind(&self) -> &'static str {
        "group"
    }

    fn default_timeout(&self) -> Duration {
        self.timeout
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    #[derive(Debug)]
    struct Fake {
        tag: String,
        delay: Duration,
        fail: bool,
        calls: AtomicU64,
    }

    #[async_trait]
    impl Exchange for Fake {
        async fn exchange(&self, query: &Message) -> Result<Message, DnsError> {
            self.calls.fetch_add(1, Ordering::Relaxed);
            tokio::time::sleep(self.delay).await;
            if self.fail {
                return Err(DnsError::Protocol("upstream down".into()));
            }
            let mut response = Message::response_for(query, crate::message::ResponseCode::NOERROR);
            response.answers = query.answers.clone();
            Ok(response)
        }
        fn tag(&self) -> &str {
            &self.tag
        }
        fn kind(&self) -> &'static str {
            "fake"
        }
    }

    fn query() -> Message {
        Message::new_query(
            7,
            crate::name::Name::parse("example.com").unwrap(),
            crate::record::RecordType::A,
        )
    }

    #[tokio::test]
    async fn fastest_member_wins_and_cache_serves_afterwards() {
        let slow = Arc::new(Fake {
            tag: "slow".into(),
            delay: Duration::from_millis(80),
            fail: false,
            calls: AtomicU64::new(0),
        });
        let fast = Arc::new(Fake {
            tag: "fast".into(),
            delay: Duration::from_millis(1),
            fail: false,
            calls: AtomicU64::new(0),
        });
        let group = GroupExchange::new(
            "work",
            vec![slow.clone(), fast.clone()],
            DnsCache::new(64, 5, 300),
            Duration::from_secs(2),
        );
        let start = std::time::Instant::now();
        let response = group.exchange(&query()).await.unwrap();
        assert!(
            start.elapsed() < Duration::from_millis(70),
            "group waited for the slow member"
        );
        assert_eq!(response.header.id, 7);
        // Second query is served from the group cache; no upstream call happens.
        let hits_before = fast.calls.load(Ordering::Relaxed);
        let _ = group.exchange(&query()).await.unwrap();
        assert_eq!(fast.calls.load(Ordering::Relaxed), hits_before);
        assert_eq!(group.cache().stats().hits, 1);
    }

    #[tokio::test]
    async fn failing_member_does_not_block_success() {
        let down = Arc::new(Fake {
            tag: "down".into(),
            delay: Duration::from_millis(1),
            fail: true,
            calls: AtomicU64::new(0),
        });
        let healthy = Arc::new(Fake {
            tag: "healthy".into(),
            delay: Duration::from_millis(30),
            fail: false,
            calls: AtomicU64::new(0),
        });
        let group = GroupExchange::new(
            "g",
            vec![down, healthy],
            DnsCache::new(16, 1, 60),
            Duration::from_secs(2),
        );
        assert!(group.exchange(&query()).await.is_ok());
    }

    /// Member returning both A and AAAA records, with the AAAA first.
    #[derive(Debug)]
    struct DualStack;
    #[async_trait]
    impl Exchange for DualStack {
        async fn exchange(&self, query: &Message) -> Result<Message, DnsError> {
            let mut response = Message::response_for(query, crate::message::ResponseCode::NOERROR);
            let name = query.question().unwrap().name.clone();
            response.answers.push(crate::message::Record {
                name: name.clone(),
                rtype: RecordType::Aaaa,
                class: 1,
                ttl: 120,
                rdata: crate::record::RData::Aaaa("2001:db8::1".parse().unwrap()),
            });
            response.answers.push(crate::message::Record {
                name,
                rtype: RecordType::A,
                class: 1,
                ttl: 120,
                rdata: crate::record::RData::A(std::net::Ipv4Addr::new(1, 1, 1, 1)),
            });
            Ok(response)
        }
        fn tag(&self) -> &str {
            "dual"
        }
        fn kind(&self) -> &'static str {
            "fake"
        }
    }

    #[tokio::test]
    async fn ipv4_only_drops_aaaa_and_prefer_ipv6_reorders() {
        let member: Arc<dyn Exchange> = Arc::new(DualStack);

        let v4only = GroupExchange::with_strategy(
            "v4only",
            vec![member.clone()],
            DnsCache::new(16, 1, 60),
            Duration::from_secs(2),
            Strategy::Ipv4Only,
        );
        let resp = v4only.exchange(&query()).await.unwrap();
        assert!(
            resp.answers.iter().all(|r| r.rtype != RecordType::Aaaa),
            "ipv4_only must drop AAAA records"
        );
        assert_eq!(resp.answers.len(), 1);

        let prefer6 = GroupExchange::with_strategy(
            "prefer6",
            vec![member],
            DnsCache::new(16, 1, 60),
            Duration::from_secs(2),
            Strategy::PreferIpv6,
        );
        let resp = prefer6.exchange(&query()).await.unwrap();
        assert_eq!(resp.answers.len(), 2);
        assert_eq!(resp.answers[0].rtype, RecordType::Aaaa, "AAAA sorted first");
    }

    /// Member returning only an A record.
    #[derive(Debug)]
    struct OnlyV4;
    #[async_trait]
    impl Exchange for OnlyV4 {
        async fn exchange(&self, query: &Message) -> Result<Message, DnsError> {
            let mut response = Message::response_for(query, crate::message::ResponseCode::NOERROR);
            let name = query.question().unwrap().name.clone();
            response.answers.push(crate::message::Record {
                name,
                rtype: RecordType::A,
                class: 1,
                ttl: 120,
                rdata: crate::record::RData::A(std::net::Ipv4Addr::new(2, 2, 2, 2)),
            });
            Ok(response)
        }
        fn tag(&self) -> &str {
            "only-v4"
        }
        fn kind(&self) -> &'static str {
            "fake"
        }
    }

    #[tokio::test]
    async fn ipv6_only_group_rejects_ipv4_only_member() {
        let member: Arc<dyn Exchange> = Arc::new(OnlyV4);
        let group = GroupExchange::with_strategy(
            "v6only",
            vec![member],
            DnsCache::new(16, 1, 60),
            Duration::from_secs(2),
            Strategy::Ipv6Only,
        );
        // The only address record is A, which ipv6_only filters out, so no member can satisfy
        // the group and it returns an error rather than leaking A records.
        assert!(group.exchange(&query()).await.is_err());
    }
}
