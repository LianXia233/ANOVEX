//! FakeIP allocator: maps domains to synthetic addresses so traffic can be routed before
//! the real destination is known.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;

use parking_lot::Mutex;
use serde::{Deserialize, Serialize};

#[derive(Debug, Default, Serialize, Deserialize)]
struct FakeIpState {
    next: u32,
    entries: Vec<(String, String)>,
}

#[derive(Debug)]
pub struct FakeIpPool {
    v4_start: u32,
    v4_size: u32,
    v6_base: Option<u128>,
    v6_prefix_len: u8,
    next: AtomicU32,
    next_v6: AtomicU32,
    forward: Mutex<HashMap<String, IpAddr>>,
    reverse: Mutex<HashMap<IpAddr, String>>,
}

impl FakeIpPool {
    pub fn new(inet4_range: Option<&str>, inet6_range: Option<&str>) -> Result<Arc<Self>, String> {
        let (v4_start, v4_size) = parse_v4_range(inet4_range.unwrap_or("198.18.0.0/15"))?;
        let v6 = inet6_range.map(parse_v6_range).transpose()?;
        Ok(Arc::new(Self {
            v4_start,
            v4_size,
            v6_base: v6.map(|(base, _)| base),
            v6_prefix_len: v6.map(|(_, len)| len).unwrap_or(0),
            next: AtomicU32::new(0),
            next_v6: AtomicU32::new(0),
            forward: Mutex::new(HashMap::new()),
            reverse: Mutex::new(HashMap::new()),
        }))
    }

    pub fn capacity(&self) -> u32 {
        self.v4_size
    }

    pub fn len(&self) -> usize {
        self.forward.lock().len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn is_fake_ip(&self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(v4) => {
                let value = u32::from(v4);
                value >= self.v4_start && value < self.v4_start.saturating_add(self.v4_size)
            }
            IpAddr::V6(v6) => match self.v6_base {
                Some(base) => {
                    let bits = u128::from(v6);
                    let mask = if self.v6_prefix_len == 0 {
                        0
                    } else {
                        u128::MAX << (128 - self.v6_prefix_len as u32)
                    };
                    bits & mask == base & mask
                }
                None => false,
            },
        }
    }

    /// Allocates (or reuses) the synthetic address for `domain`.
    pub fn allocate(&self, domain: &str, ipv6: bool) -> Option<IpAddr> {
        let key = domain.trim_end_matches('.').to_ascii_lowercase();
        if let Some(existing) = self.forward.lock().get(&key).copied() {
            return Some(existing);
        }
        let ip = if ipv6 {
            let base = self.v6_base?;
            let index = self.next_v6.fetch_add(1, Ordering::Relaxed) % 0xFFFF;
            IpAddr::V6(Ipv6Addr::from(base | (index as u128) | 1))
        } else {
            if self.v4_size == 0 {
                return None;
            }
            let index = self.next.fetch_add(1, Ordering::Relaxed) % self.v4_size;
            let value = self.v4_start + index;
            IpAddr::V4(Ipv4Addr::from(value))
        };
        let mut forward = self.forward.lock();
        let mut reverse = self.reverse.lock();
        if reverse.contains_key(&ip) {
            // Pool wrapped around: evict the previous owner of this address.
            if let Some(prev) = reverse.remove(&ip) {
                forward.remove(&prev);
            }
        }
        forward.insert(key.clone(), ip);
        reverse.insert(ip, key);
        Some(ip)
    }

    /// Resolves a synthetic address back to its domain.
    pub fn lookup(&self, ip: IpAddr) -> Option<String> {
        if !self.is_fake_ip(ip) {
            return None;
        }
        self.reverse.lock().get(&ip).cloned()
    }

    pub fn clear(&self) {
        self.forward.lock().clear();
        self.reverse.lock().clear();
    }

    pub fn snapshot(&self) -> serde_json::Value {
        let forward = self.forward.lock();
        let entries: Vec<(String, String)> = forward
            .iter()
            .map(|(domain, ip)| (domain.clone(), ip.to_string()))
            .collect();
        serde_json::json!({ "next": self.next.load(Ordering::Relaxed), "entries": entries })
    }

    /// Persists the mapping table so a restart keeps resolving the same domains.
    pub fn save(&self, path: &Path) -> std::io::Result<()> {
        let forward = self.forward.lock();
        let state = FakeIpState {
            next: self.next.load(Ordering::Relaxed),
            entries: forward
                .iter()
                .map(|(d, ip)| (d.clone(), ip.to_string()))
                .collect(),
        };
        let json = serde_json::to_vec(&state).map_err(std::io::Error::other)?;
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(path, json)
    }

    pub fn load(&self, path: &Path) -> std::io::Result<()> {
        let bytes = std::fs::read(path)?;
        let state: FakeIpState = serde_json::from_slice(&bytes).map_err(std::io::Error::other)?;
        self.restore_state(state);
        Ok(())
    }

    /// Restores the allocation table from a `serde_json::Value` produced by [`Self::snapshot`].
    /// Used by the unified cache file, which stores FakeIP and DNS state in a single document.
    pub fn restore_value(&self, value: &serde_json::Value) -> std::io::Result<usize> {
        if value.is_null() {
            return Ok(0);
        }
        let state: FakeIpState =
            serde_json::from_value(value.clone()).map_err(std::io::Error::other)?;
        let count = state.entries.len();
        self.restore_state(state);
        Ok(count)
    }

    fn restore_state(&self, state: FakeIpState) {
        let mut forward = self.forward.lock();
        let mut reverse = self.reverse.lock();
        for (domain, ip) in state.entries {
            if let Ok(ip) = ip.parse::<IpAddr>() {
                forward.insert(domain.clone(), ip);
                reverse.insert(ip, domain);
            }
        }
        self.next.store(state.next, Ordering::Relaxed);
    }
}

fn parse_v4_range(input: &str) -> Result<(u32, u32), String> {
    let net: ipnet::Ipv4Net = input
        .parse()
        .map_err(|e| format!("invalid fakeip IPv4 range `{input}`: {e}"))?;
    let start = u32::from(net.network());
    let size = match net.prefix_len() {
        0 => u32::MAX,
        p => 1u32 << (32 - p as u32),
    };
    Ok((start, size))
}

fn parse_v6_range(input: &str) -> Result<(u128, u8), String> {
    let net: ipnet::Ipv6Net = input
        .parse()
        .map_err(|e| format!("invalid fakeip IPv6 range `{input}`: {e}"))?;
    if net.prefix_len() > 112 {
        return Err(format!("fakeip IPv6 range `{input}` must be at most /112"));
    }
    Ok((u128::from(net.network()), net.prefix_len()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allocates_and_reverses() {
        let pool = FakeIpPool::new(None, None).unwrap();
        let a = pool.allocate("example.com", false).unwrap();
        assert!(pool.is_fake_ip(a));
        assert_eq!(
            pool.allocate("example.com", false).unwrap(),
            a,
            "same domain -> same ip"
        );
        assert_eq!(pool.lookup(a).as_deref(), Some("example.com"));
        let b = pool.allocate("other.com", false).unwrap();
        assert_ne!(a, b);
        assert!(!pool.is_fake_ip("8.8.8.8".parse().unwrap()));
    }

    #[test]
    fn wrap_around_evicts_old_mapping() {
        let pool = FakeIpPool::new(Some("198.18.0.0/30"), None).unwrap();
        assert_eq!(pool.capacity(), 4);
        let first = pool.allocate("one.com", false).unwrap();
        for i in 0..4 {
            pool.allocate(&format!("extra{i}.com"), false).unwrap();
        }
        // The pool has wrapped; the first domain lost its address to a newer domain.
        assert_ne!(pool.lookup(first).as_deref(), Some("one.com"));
        assert_eq!(pool.len(), 4, "pool never exceeds its capacity");
    }

    #[test]
    fn ipv6_pool() {
        let pool = FakeIpPool::new(None, Some("2001:2::/48")).unwrap();
        let ip = pool.allocate("v6.example", true).unwrap();
        assert!(pool.is_fake_ip(ip));
        assert!(pool.lookup(ip).is_some());
    }
}
