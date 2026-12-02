//! IP → domain reverse mapping (`dns.reverse_mapping`).
//!
//! When enabled, every resolved A/AAAA answer records `address → domain` with the answer's TTL.
//! Consumers (connection metadata, control API) can then recover a human-readable host for a
//! connection whose target is a bare IP. Entries expire with the DNS TTL, so a stale mapping
//! never outlives the record that created it.

use std::collections::HashMap;
use std::net::IpAddr;
use std::time::{Duration, Instant};

use parking_lot::RwLock;

#[derive(Debug, Clone)]
struct ReverseEntry {
    domain: String,
    expires: Instant,
}

/// Thread-safe, TTL-bounded reverse map. A fixed capacity bounds memory; when full, expired
/// entries are purged and new records are dropped rather than evicting live mappings.
#[derive(Debug)]
pub struct ReverseMapping {
    inner: RwLock<HashMap<IpAddr, ReverseEntry>>,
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

    /// Records `domain → each ip` for `ttl`. No-op when disabled or ttl is zero.
    pub fn insert(&self, domain: &str, ips: &[IpAddr], ttl: Duration) {
        if !self.enabled || ttl.is_zero() || ips.is_empty() {
            return;
        }
        let expires = Instant::now() + ttl;
        let mut guard = self.inner.write();
        if guard.len() >= self.capacity {
            guard.retain(|_, entry| entry.expires > Instant::now());
            if guard.len() >= self.capacity {
                return;
            }
        }
        for ip in ips {
            guard.insert(
                *ip,
                ReverseEntry {
                    domain: domain.to_string(),
                    expires,
                },
            );
        }
    }

    /// Returns the domain for `ip` if a live mapping exists.
    pub fn lookup(&self, ip: IpAddr) -> Option<String> {
        let guard = self.inner.read();
        match guard.get(&ip) {
            Some(entry) if entry.expires > Instant::now() => Some(entry.domain.clone()),
            _ => None,
        }
    }

    /// Removes expired entries and returns how many were dropped.
    pub fn purge_expired(&self) -> usize {
        let mut guard = self.inner.write();
        let before = guard.len();
        guard.retain(|_, entry| entry.expires > Instant::now());
        before - guard.len()
    }

    pub fn len(&self) -> usize {
        let guard = self.inner.read();
        guard.len()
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
    fn disabled_mapping_is_noop() {
        let map = ReverseMapping::new(false, 16);
        let ip: IpAddr = Ipv4Addr::new(5, 6, 7, 8).into();
        map.insert("x.example", &[ip], Duration::from_secs(60));
        assert!(map.lookup(ip).is_none());
        assert!(map.is_empty());
    }

    #[test]
    fn expired_entry_is_not_returned() {
        let map = ReverseMapping::new(true, 16);
        let ip: IpAddr = Ipv4Addr::new(9, 9, 9, 9).into();
        map.insert("expired.example", &[ip], Duration::from_millis(1));
        std::thread::sleep(Duration::from_millis(5));
        assert!(map.lookup(ip).is_none());
        assert_eq!(map.purge_expired(), 1);
    }
}
