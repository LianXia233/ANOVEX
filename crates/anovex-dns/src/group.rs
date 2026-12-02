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

pub struct GroupExchange {
    tag: String,
    members: Vec<Arc<dyn Exchange>>,
    cache: Arc<DnsCache>,
    timeout: Duration,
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
        Arc::new(Self {
            tag: tag.into(),
            members,
            cache,
            timeout,
        })
    }

    pub fn cache(&self) -> &Arc<DnsCache> {
        &self.cache
    }

    pub fn members(&self) -> Vec<String> {
        self.members.iter().map(|m| m.tag().to_string()).collect()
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
}
