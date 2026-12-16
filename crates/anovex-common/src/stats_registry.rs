//! Named traffic counters for the v2ray StatsService API.
//!
//! v2ray-compatible dashboards query counters by hierarchical names such as
//! `inbound>>>socks-in>>>traffic>>>uplink` and `outbound>>>direct>>>traffic>>>downlink`.
//! [`StatsRegistry`] keeps those counters independently of live connections so values survive
//! connection teardown (v2ray stats are cumulative until explicitly reset).
//!
//! The registry is lock-light: one `RwLock` over a name→`AtomicU64` map. Hot-path writes take
//! a read lock (shared) and an atomic increment; only first-touch of a new name takes a write
//! lock. `query` supports the prefix/regex patterns dashboards rely on.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use parking_lot::RwLock;
use serde::Serialize;

/// One named counter snapshot.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct StatEntry {
    pub name: String,
    pub value: u64,
}

/// Builds a v2ray-style hierarchical counter name.
pub fn traffic_name(scope: &str, tag: &str, direction: &str) -> String {
    format!("{scope}>>>{tag}>>>traffic>>>{direction}")
}

/// Upper bound on a QueryStats pattern length. Dashboards send short prefix/regex patterns;
/// unbounded patterns let a single RPC trigger expensive regex compilation and matching.
pub const MAX_QUERY_PATTERN_LEN: usize = 512;

/// Small cache of compiled query regexes (bounded, cleared when full) so repeated dashboard
/// polls do not recompile the same pattern on every `QueryStats` call.
const REGEX_CACHE_CAPACITY: usize = 32;

/// Thread-safe registry of named cumulative counters.
#[derive(Debug, Default)]
pub struct StatsRegistry {
    counters: RwLock<HashMap<String, Arc<AtomicU64>>>,
    regex_cache: parking_lot::Mutex<HashMap<String, Arc<regex::Regex>>>,
}

impl StatsRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds `delta` to the named counter, creating it on first touch.
    pub fn add(&self, name: &str, delta: u64) {
        if delta == 0 {
            return;
        }
        // Fast path: existing entry under a shared read lock.
        if let Some(counter) = self.counters.read().get(name) {
            counter.fetch_add(delta, Ordering::Relaxed);
            return;
        }
        // Slow path: insert, racing other first-touch writers.
        let mut map = self.counters.write();
        map.entry(name.to_string())
            .or_default()
            .fetch_add(delta, Ordering::Relaxed);
    }

    /// Returns a stable handle to a named counter, creating it on first touch.
    ///
    /// Hot data-path callers resolve the handle once at setup (cold path) and then increment the
    /// returned `AtomicU64` directly, avoiding a `RwLock` acquisition and a `String` hash lookup
    /// on every read/write. The handle stays valid across `query(reset=true)`: reset swaps the
    /// value to zero but never removes the entry, so all clones still point at the same counter.
    pub fn counter_handle(&self, name: &str) -> Arc<AtomicU64> {
        // Fast path: existing entry under a shared read lock.
        if let Some(counter) = self.counters.read().get(name) {
            return Arc::clone(counter);
        }
        // Slow path: insert, racing other first-touch writers.
        let mut map = self.counters.write();
        Arc::clone(map.entry(name.to_string()).or_default())
    }

    /// Sets a named counter to `value` (used for gauges like active connections).
    pub fn set(&self, name: &str, value: u64) {
        let mut map = self.counters.write();
        map.entry(name.to_string())
            .or_default()
            .store(value, Ordering::Relaxed);
    }

    /// Reads a single counter. `reset` atomically zeroes it after reading (v2ray semantics).
    pub fn get(&self, name: &str, reset: bool) -> u64 {
        let guard = self.counters.read();
        match guard.get(name) {
            Some(counter) => {
                if reset {
                    counter.swap(0, Ordering::Relaxed)
                } else {
                    counter.load(Ordering::Relaxed)
                }
            }
            None => 0,
        }
    }

    /// All counters as a stable, sorted snapshot.
    pub fn list(&self, reset: bool) -> Vec<StatEntry> {
        let guard = self.counters.read();
        let mut entries: Vec<StatEntry> = guard
            .iter()
            .map(|(name, counter)| {
                let value = if reset {
                    counter.swap(0, Ordering::Relaxed)
                } else {
                    counter.load(Ordering::Relaxed)
                };
                StatEntry {
                    name: name.clone(),
                    value,
                }
            })
            .collect();
        entries.sort_by(|a, b| a.name.cmp(&b.name));
        entries
    }

    fn compiled_pattern(&self, pattern: &str) -> Result<Arc<regex::Regex>, String> {
        if pattern.len() > MAX_QUERY_PATTERN_LEN {
            return Err(format!(
                "pattern too long ({} bytes, max {MAX_QUERY_PATTERN_LEN})",
                pattern.len()
            ));
        }
        {
            let cache = self.regex_cache.lock();
            if let Some(re) = cache.get(pattern) {
                return Ok(Arc::clone(re));
            }
        }
        let re = Arc::new(
            regex::Regex::new(pattern).map_err(|e| format!("invalid pattern `{pattern}`: {e}"))?,
        );
        let mut cache = self.regex_cache.lock();
        if cache.len() >= REGEX_CACHE_CAPACITY {
            cache.clear();
        }
        cache.insert(pattern.to_string(), Arc::clone(&re));
        Ok(re)
    }

    /// Queries counters whose name matches `pattern` (a regular expression). An empty pattern
    /// matches everything. `reset` zeroes matched counters after reading.
    pub fn query(&self, pattern: &str, reset: bool) -> Result<Vec<StatEntry>, String> {
        let re = if pattern.is_empty() {
            None
        } else {
            Some(self.compiled_pattern(pattern)?)
        };
        Ok(self
            .list(reset)
            .into_iter()
            .filter(|entry| re.as_ref().is_none_or(|r| r.is_match(&entry.name)))
            .collect())
    }

    /// Number of distinct named counters (diagnostics).
    pub fn len(&self) -> usize {
        self.counters.read().len()
    }

    pub fn is_empty(&self) -> bool {
        self.counters.read().is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn add_get_and_reset() {
        let r = StatsRegistry::new();
        r.add("inbound>>>socks>>>traffic>>>uplink", 10);
        r.add("inbound>>>socks>>>traffic>>>uplink", 5);
        assert_eq!(r.get("inbound>>>socks>>>traffic>>>uplink", false), 15);
        assert_eq!(r.get("inbound>>>socks>>>traffic>>>uplink", true), 15);
        assert_eq!(r.get("inbound>>>socks>>>traffic>>>uplink", false), 0);
    }

    #[test]
    fn list_is_sorted_and_query_filters() {
        let r = StatsRegistry::new();
        r.add(&traffic_name("outbound", "b", "downlink"), 2);
        r.add(&traffic_name("inbound", "a", "uplink"), 1);
        let all = r.list(false);
        assert_eq!(all[0].name, traffic_name("inbound", "a", "uplink"));
        assert_eq!(all.len(), 2);
        let q = r.query("^inbound>>>", false).unwrap();
        assert_eq!(q.len(), 1);
        assert_eq!(q[0].name, traffic_name("inbound", "a", "uplink"));
        assert!(r.query("[", false).is_err());
        // Oversized patterns are rejected before regex compilation.
        let too_long = "a".repeat(MAX_QUERY_PATTERN_LEN + 1);
        assert!(r.query(&too_long, false).is_err());
        // Repeated queries reuse the cached compiled pattern and still filter correctly.
        assert_eq!(r.query("^inbound>>>", false).unwrap().len(), 1);
        assert_eq!(r.query("^inbound>>>", false).unwrap().len(), 1);
    }

    #[test]
    fn counter_handle_survives_reset_and_shares_value() {
        let r = StatsRegistry::new();
        let h = r.counter_handle("inbound>>>x>>>traffic>>>uplink");
        h.fetch_add(10, Ordering::Relaxed);
        assert_eq!(r.get("inbound>>>x>>>traffic>>>uplink", false), 10);
        // Direct handle increments are visible through the registry query API.
        assert_eq!(r.query("uplink", false).unwrap()[0].value, 10);
        // Reset swaps the value in place; the cached handle must still target the same counter.
        assert_eq!(r.get("inbound>>>x>>>traffic>>>uplink", true), 10);
        h.fetch_add(3, Ordering::Relaxed);
        assert_eq!(r.get("inbound>>>x>>>traffic>>>uplink", false), 3);
        // A second handle resolves to the same underlying counter.
        let h2 = r.counter_handle("inbound>>>x>>>traffic>>>uplink");
        h2.fetch_add(2, Ordering::Relaxed);
        assert_eq!(r.get("inbound>>>x>>>traffic>>>uplink", false), 5);
    }

    #[test]
    fn set_gauge_and_zero_delta() {
        let r = StatsRegistry::new();
        r.add("x", 0);
        assert!(r.is_empty(), "zero delta must not create a counter");
        r.set("active", 3);
        assert_eq!(r.get("active", false), 3);
        r.set("active", 0);
        assert_eq!(r.get("active", false), 0);
    }
}
