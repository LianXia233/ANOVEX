//! Runtime counters shared by inbound/outbound/DNS/probe subsystems.

use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};

#[derive(Debug, Default)]
pub struct Counters {
    pub connections_total: AtomicU64,
    pub connections_active: AtomicU64,
    pub bytes_up: AtomicU64,
    pub bytes_down: AtomicU64,
    pub dns_queries: AtomicU64,
    pub dns_cache_hits: AtomicU64,
    pub dns_failures: AtomicU64,
    pub probes_total: AtomicU64,
    pub probes_failed: AtomicU64,
    pub recoveries_total: AtomicU64,
    pub recoveries_failed: AtomicU64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct CountersSnapshot {
    pub connections_total: u64,
    pub connections_active: u64,
    pub bytes_up: u64,
    pub bytes_down: u64,
    pub dns_queries: u64,
    pub dns_cache_hits: u64,
    pub dns_failures: u64,
    pub probes_total: u64,
    pub probes_failed: u64,
    pub recoveries_total: u64,
    pub recoveries_failed: u64,
}

impl Counters {
    pub fn snapshot(&self) -> CountersSnapshot {
        CountersSnapshot {
            connections_total: self.connections_total.load(Ordering::Relaxed),
            connections_active: self.connections_active.load(Ordering::Relaxed),
            bytes_up: self.bytes_up.load(Ordering::Relaxed),
            bytes_down: self.bytes_down.load(Ordering::Relaxed),
            dns_queries: self.dns_queries.load(Ordering::Relaxed),
            dns_cache_hits: self.dns_cache_hits.load(Ordering::Relaxed),
            dns_failures: self.dns_failures.load(Ordering::Relaxed),
            probes_total: self.probes_total.load(Ordering::Relaxed),
            probes_failed: self.probes_failed.load(Ordering::Relaxed),
            recoveries_total: self.recoveries_total.load(Ordering::Relaxed),
            recoveries_failed: self.recoveries_failed.load(Ordering::Relaxed),
        }
    }

    pub fn add_up(&self, n: u64) {
        self.bytes_up.fetch_add(n, Ordering::Relaxed);
    }

    pub fn add_down(&self, n: u64) {
        self.bytes_down.fetch_add(n, Ordering::Relaxed);
    }

    pub fn connection_opened(&self) {
        self.connections_total.fetch_add(1, Ordering::Relaxed);
        self.connections_active.fetch_add(1, Ordering::Relaxed);
    }

    pub fn connection_closed(&self) {
        // Saturating decrement without `fetch_update` (renamed to `try_update` on newer Rust):
        // a plain CAS loop is portable across toolchains and never underflows below zero.
        let mut current = self.connections_active.load(Ordering::Relaxed);
        loop {
            if current == 0 {
                return;
            }
            match self.connections_active.compare_exchange_weak(
                current,
                current - 1,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => return,
                Err(actual) => current = actual,
            }
        }
    }

    pub fn cache_hit_ratio(&self) -> f64 {
        let q = self.dns_queries.load(Ordering::Relaxed);
        if q == 0 {
            0.0
        } else {
            self.dns_cache_hits.load(Ordering::Relaxed) as f64 / q as f64
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counters_track_active() {
        let c = Counters::default();
        c.connection_opened();
        c.connection_opened();
        assert_eq!(c.snapshot().connections_active, 2);
        c.connection_closed();
        assert_eq!(c.snapshot().connections_active, 1);
    }
}
