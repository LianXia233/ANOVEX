//! Many-to-many IP <-> domain association (`dns.reverse_mapping`) with CNAME chains and TTL expiry.
//!
//! When enabled, every resolved A/AAAA answer records `address <-> (domain, cname_chain)` with the
//! answer's TTL. Multiple domains (e.g. CDN shared IPs) are preserved per IP, ordered by most
//! recent observation, and automatically expire with their DNS TTL.

use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::time::{Duration, Instant};

use parking_lot::RwLock;

const MAX_DOMAINS_PER_IP: usize = 16;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DomainAssociation {
    pub domain: String,
    pub cname_chain: Vec<String>,
}

#[derive(Debug, Clone)]
struct ReverseEntry {
    domain: String,
    cname_chain: Vec<String>,
    expires: Instant,
}

/// Thread-safe, TTL-bounded many-to-many IP-domain association table.
#[derive(Debug)]
pub struct ReverseMapping {
    inner: RwLock<HashMap<IpAddr, VecDeque<ReverseEntry>>>,
    capacity: usize,
    enabled: bool,
}

impl ReverseMapping {
    pub fn new(enabled: bool, capacity: usize) -> Self {
        Self {
            inner: RwLock::new(HashMap::new()),
            capacity: capacity.max(1),
            enabled,
        }
    }

    pub fn is_enabled(&self) -> bool {
        self.enabled
    }

    /// Records `domain -> each ip` for `ttl`. No-op when disabled or ttl is zero.
    pub fn insert(&self, domain: &str, ips: &[IpAddr], ttl: Duration) {
        self.insert_with_cnames(domain, &[], ips, ttl);
    }

    /// Records `domain` (and its CNAME chain) <-> `ips` for `ttl`.
    pub fn insert_with_cnames(
        &self,
        domain: &str,
        cname_chain: &[String],
        ips: &[IpAddr],
        ttl: Duration,
    ) {
        if !self.enabled || ttl.is_zero() || ips.is_empty() || domain.is_empty() {
            return;
        }
        let now = Instant::now();
        let expires = now + ttl;
        let mut guard = self.inner.write();
        if guard.len() >= self.capacity {
            guard.retain(|_, list| {
                list.retain(|entry| entry.expires > now);
                !list.is_empty()
            });
            if guard.len() >= self.capacity {
                return;
            }
        }
        for ip in ips {
            let list = guard.entry(*ip).or_default();
            list.retain(|e| e.expires > now && !e.domain.eq_ignore_ascii_case(domain));
            if list.len() >= MAX_DOMAINS_PER_IP {
                list.pop_front();
            }
            list.push_back(ReverseEntry {
                domain: domain.to_string(),
                cname_chain: cname_chain.to_vec(),
                expires,
            });
        }
    }

    /// Returns the most recently associated live domain for `ip`.
    pub fn lookup(&self, ip: IpAddr) -> Option<String> {
        let now = Instant::now();
        let guard = self.inner.read();
        guard.get(&ip).and_then(|list| {
            list.iter()
                .rev()
                .find(|entry| entry.expires > now)
                .map(|entry| entry.domain.clone())
        })
    }

    /// Returns all live domain associations (newest first) for `ip`, including CNAME chains.
    pub fn lookup_all(&self, ip: IpAddr) -> Vec<DomainAssociation> {
        let now = Instant::now();
        let guard = self.inner.read();
        guard
            .get(&ip)
            .map(|list| {
                list.iter()
                    .rev()
                    .filter(|entry| entry.expires > now)
                    .map(|entry| DomainAssociation {
                        domain: entry.domain.clone(),
                        cname_chain: entry.cname_chain.clone(),
                    })
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Removes expired entries and returns how many IPs were dropped.
    pub fn purge_expired(&self) -> usize {
        let now = Instant::now();
        let mut guard = self.inner.write();
        let before = guard.len();
        guard.retain(|_, list| {
            list.retain(|entry| entry.expires > now);
            !list.is_empty()
        });
        before - guard.len()
    }

    pub fn len(&self) -> usize {
        self.inner.read().len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn clear(&self) {
        self.inner.write().clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn insert_lookup_and_expiry() {
        let map = ReverseMapping::new(true, 16);
        let ip: IpAddr = Ipv4Addr::new(1, 2, 3, 4).into();
        map.insert("example.com", &[ip], Duration::from_secs(60));
        assert_eq!(map.lookup(ip).as_deref(), Some("example.com"));
        // Zero TTL inserts nothing.
        map.insert("short.example", &[ip], Duration::ZERO);
        assert_eq!(map.lookup(ip).as_deref(), Some("example.com"));
    }

    #[test]
    fn many_to_many_and_cname_chain() {
        let map = ReverseMapping::new(true, 16);
        let ip: IpAddr = Ipv4Addr::new(104, 16, 1, 1).into();
        map.insert_with_cnames(
            "a.example.com",
            &["cdn.example.net".into()],
            &[ip],
            Duration::from_secs(60),
        );
        map.insert_with_cnames(
            "b.example.com",
            &["edge.example.net".into()],
            &[ip],
            Duration::from_secs(60),
        );
        assert_eq!(map.lookup(ip).as_deref(), Some("b.example.com"));
        let all = map.lookup_all(ip);
        assert_eq!(all.len(), 2);
        assert_eq!(all[0].domain, "b.example.com");
        assert_eq!(all[0].cname_chain, vec!["edge.example.net"]);
        assert_eq!(all[1].domain, "a.example.com");
    }

    #[test]
    fn disabled_mapping_is_noop() {
        let map = ReverseMapping::new(false, 16);
        let ip: IpAddr = Ipv4Addr::new(5, 6, 7, 8).into();
        map.insert("x.example", &[ip], Duration::from_secs(60));
        assert!(map.lookup(ip).is_none());
        assert!(map.lookup_all(ip).is_empty());
        assert!(map.is_empty());
    }
}
