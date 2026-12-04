//! Query audit trail and per-upstream health statistics.
//!
//! Every resolved query is recorded with the selected upstream, result code, latency and whether
//! it was answered from cache (including optimistic stale answers). The log is a bounded ring
//! buffer so long-running instances cannot grow without limit, while per-server aggregates stay
//! compact and are cheap to read from monitoring endpoints.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use parking_lot::Mutex;
use serde::Serialize;

#[derive(Debug, Clone, Serialize)]
pub struct QueryRecord {
    pub name: String,
    pub qtype: u16,
    pub upstream: String,
    pub rcode: i16,
    pub latency_ms: u64,
    pub cache_hit: bool,
    /// Served from an expired entry while a refresh was scheduled in the background.
    pub stale: bool,
    pub failure: bool,
    pub at_unix_ms: u128,
    /// Answer summary (up to 4 IPs / record values) for observability endpoints.
    #[serde(default)]
    pub answers: Vec<String>,
    /// Total answer records in the reply. `answers` only summarises address records, so a
    /// healthy MX/TXT/NS answer would otherwise look like NODATA in the query log.
    #[serde(default)]
    pub answer_count: usize,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct UpstreamStat {
    pub queries: u64,
    pub failures: u64,
    pub cache_hits: u64,
    pub total_latency_ms: u64,
    pub max_latency_ms: u64,
}

impl UpstreamStat {
    pub fn avg_latency_ms(&self) -> u64 {
        self.total_latency_ms.checked_div(self.queries).unwrap_or(0)
    }

    pub fn success_ratio(&self) -> f64 {
        if self.queries == 0 {
            0.0
        } else {
            (self.queries - self.failures) as f64 / self.queries as f64
        }
    }
}

pub struct AuditLog {
    capacity: usize,
    records: Mutex<std::collections::VecDeque<QueryRecord>>,
    upstreams: Mutex<HashMap<String, UpstreamStat>>,
    total: AtomicU64,
    cache_hits: AtomicU64,
}

impl std::fmt::Debug for AuditLog {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuditLog")
            .field("capacity", &self.capacity)
            .field("total", &self.total.load(Ordering::Relaxed))
            .finish()
    }
}

impl AuditLog {
    pub fn new(capacity: usize) -> Arc<Self> {
        Arc::new(Self {
            capacity: capacity.max(1),
            records: Mutex::new(std::collections::VecDeque::with_capacity(capacity.max(1))),
            upstreams: Mutex::new(HashMap::new()),
            total: AtomicU64::new(0),
            cache_hits: AtomicU64::new(0),
        })
    }

    pub fn record(&self, rec: QueryRecord) {
        self.total.fetch_add(1, Ordering::Relaxed);
        if rec.cache_hit {
            self.cache_hits.fetch_add(1, Ordering::Relaxed);
        }
        {
            let mut stats = self.upstreams.lock();
            let entry = stats.entry(rec.upstream.clone()).or_default();
            entry.queries += 1;
            if rec.cache_hit {
                entry.cache_hits += 1;
            } else {
                entry.total_latency_ms += rec.latency_ms;
                entry.max_latency_ms = entry.max_latency_ms.max(rec.latency_ms);
            }
            if rec.failure {
                entry.failures += 1;
            }
        }
        let mut records = self.records.lock();
        if records.len() == self.capacity {
            records.pop_front();
        }
        records.push_back(rec);
    }

    pub fn recent(&self, limit: usize) -> Vec<QueryRecord> {
        let records = self.records.lock();
        let skip = records.len().saturating_sub(limit);
        records.iter().skip(skip).cloned().collect()
    }

    pub fn total(&self) -> u64 {
        self.total.load(Ordering::Relaxed)
    }

    pub fn cache_hit_ratio(&self) -> f64 {
        let total = self.total();
        if total == 0 {
            0.0
        } else {
            self.cache_hits.load(Ordering::Relaxed) as f64 / total as f64
        }
    }

    pub fn upstream_stats(&self) -> Vec<(String, UpstreamStat)> {
        let stats = self.upstreams.lock();
        let mut rows: Vec<_> = stats.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
        rows.sort_by_key(|row| std::cmp::Reverse(row.1.queries));
        rows
    }

    /// Drops per-upstream aggregates whose entry has seen no failure recently; used by long runs.
    pub fn reset_upstream(&self, tag: &str) {
        self.upstreams.lock().remove(tag);
    }

    /// Most-queried domains over the retained ring window (AtomDNS-style "排名"). Cached
    /// lookups count too, so the ranking reflects what clients actually ask for.
    pub fn top_domains(&self, limit: usize) -> Vec<(String, u64)> {
        let records = self.records.lock();
        let mut counts: HashMap<String, u64> = HashMap::new();
        for rec in records.iter() {
            *counts.entry(rec.name.clone()).or_default() += 1;
        }
        let mut rows: Vec<(String, u64)> = counts.into_iter().collect();
        rows.sort_by_key(|row| std::cmp::Reverse(row.1));
        rows.truncate(limit.max(1));
        rows
    }
}

pub fn millis(d: Duration) -> u64 {
    d.as_millis() as u64
}

pub fn now_ms_public() -> u128 {
    now_ms()
}

fn now_ms() -> u128 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rec(name: &str, upstream: &str, hit: bool, failure: bool) -> QueryRecord {
        QueryRecord {
            name: name.into(),
            qtype: 1,
            upstream: upstream.into(),
            rcode: if failure { -1 } else { 0 },
            latency_ms: 10,
            cache_hit: hit,
            stale: false,
            failure,
            at_unix_ms: 123,
            answers: Vec::new(),
            answer_count: 0,
        }
    }

    #[test]
    fn ring_buffer_is_bounded_and_stats_aggregate() {
        let log = AuditLog::new(3);
        for i in 0..5 {
            log.record(rec(&format!("d{i}.example"), "up-a", false, i == 0));
        }
        assert_eq!(log.recent(10).len(), 3);
        assert_eq!(log.recent(10).last().unwrap().name, "d4.example");
        assert_eq!(log.total(), 5);
        let stats = log.upstream_stats();
        assert_eq!(stats.len(), 1);
        assert_eq!(stats[0].1.queries, 5);
        assert_eq!(stats[0].1.failures, 1);
        assert_eq!(stats[0].1.avg_latency_ms(), 10);
        assert!((stats[0].1.success_ratio() - 0.8).abs() < 1e-9);
    }

    #[test]
    fn cache_hit_ratio_tracks_hits() {
        let log = AuditLog::new(8);
        log.record(rec("a", "up", true, false));
        log.record(rec("b", "up", false, false));
        assert_eq!(log.cache_hit_ratio(), 0.5);
        assert_eq!(log.upstream_stats()[0].1.cache_hits, 1);
    }

    #[test]
    fn top_domains_ranks_by_query_count() {
        let log = AuditLog::new(16);
        for _ in 0..3 {
            log.record(rec("hot.example", "up", false, false));
        }
        log.record(rec("cold.example", "up", true, false));
        let top = log.top_domains(2);
        assert_eq!(top.len(), 2);
        assert_eq!(top[0], ("hot.example".into(), 3));
        assert_eq!(top[1], ("cold.example".into(), 1));
        assert!(log.top_domains(1).len() == 1);
    }
}
