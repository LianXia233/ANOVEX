//! DNS upstream groups: several upstreams behind one tag, queried concurrently, with an
//! independent cache per group (AtomDNS "exclusive routing group" semantics).
//!
//! The first successful response wins, so a slow or broken upstream never delays a healthy one.
//! Group results are cached separately from the global cache, which keeps a group's view of a
//! name stable regardless of what other groups resolved.

use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use futures::stream::{FuturesUnordered, StreamExt};

use crate::cache::{CacheKey, DnsCache};
use crate::client::{DnsError, Exchange};
use crate::message::Message;
use crate::record::RecordType;
use crate::router::Strategy;

pub struct GroupExchange {
    tag: String,
    members: Vec<Arc<dyn Exchange>>,
    cache: Arc<DnsCache>,
    timeout: Duration,
    strategy: Strategy,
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
        Arc::new(Self {
            tag: tag.into(),
            members,
            cache,
            timeout,
            strategy,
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

        let mut inflight: FuturesUnordered<
            Pin<Box<dyn std::future::Future<Output = Result<Message, DnsError>> + Send + '_>>,
        > = FuturesUnordered::new();
        for member in &self.members {
            inflight.push(Box::pin(async move { member.exchange(query).await }));
        }

        let mut last_error = None;
        let deadline = tokio::time::Instant::now() + self.timeout;
        loop {
            let next = tokio::select! {
                item = inflight.next() => item,
                _ = tokio::time::sleep_until(deadline) => None,
            };
            match next {
                Some(Ok(mut response)) => {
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
                Some(Err(e)) => last_error = Some(e),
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
