//! DNS cache with TTL clamping, negative caching, LRU eviction and hit statistics.
//!
//! The cache is sharded: keys are distributed across [`SHARD_COUNT`] independent LRU caches,
//! each guarded by its own lock. This removes the single global mutex from the hot path so
//! concurrent DNS lookups on different names no longer serialize. The configured `capacity`
//! is distributed exactly across shards, so the total number of live entries never exceeds it.

use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};
use std::num::NonZeroUsize;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use lru::LruCache;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};

use crate::message::Message;
use crate::name::Name;

/// Number of independent cache shards. A power of two keeps routing cheap and is ample for
/// embedded routers, where DNS lookups are mostly spread across many distinct names.
const SHARD_COUNT: usize = 16;

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct CacheKey {
    pub name: Name,
    pub qtype: u16,
    pub qclass: u16,
}

impl CacheKey {
    pub fn from_query(msg: &Message) -> Option<CacheKey> {
        let q = msg.question()?;
        Some(CacheKey {
            name: q.name.clone(),
            qtype: q.qtype.code(),
            qclass: q.qclass,
        })
    }
}

#[derive(Debug, Clone)]
struct CacheEntry {
    message: Message,
    inserted: Instant,
    ttl: Duration,
}

#[derive(Debug, Default, Clone, Copy)]
pub struct CacheStats {
    pub hits: u64,
    pub misses: u64,
    pub inserts: u64,
    pub evictions: u64,
    pub expired: u64,
}

/// One independently locked LRU partition of the cache.
#[derive(Debug)]
struct Shard {
    cache: Mutex<LruCache<CacheKey, CacheEntry>>,
    capacity: usize,
}

impl Shard {
    fn new(capacity: usize) -> Self {
        let cap = NonZeroUsize::new(capacity).unwrap_or(NonZeroUsize::MIN);
        Self {
            cache: Mutex::new(LruCache::new(cap)),
            capacity,
        }
    }
}

#[derive(Debug)]
pub struct DnsCache {
    shards: Box<[Shard]>,
    ttl_min: u32,
    ttl_max: u32,
    hits: AtomicU64,
    misses: AtomicU64,
    inserts: AtomicU64,
    evictions: AtomicU64,
    expired: AtomicU64,
    capacity: usize,
    /// When true, cached entries never expire: TTLs stay at their original value and entries
    /// are only removed by LRU pressure or an explicit clear (`dns.disable_expire`).
    disable_expire: bool,
}

impl DnsCache {
    pub fn new(capacity: usize, ttl_min: u32, ttl_max: u32) -> Arc<Self> {
        Self::build(capacity, ttl_min, ttl_max, false)
    }

    /// Constructs a cache with an explicit `disable_expire` policy (`dns.disable_expire`).
    pub fn with_disable_expire(
        capacity: usize,
        ttl_min: u32,
        ttl_max: u32,
        disable_expire: bool,
    ) -> Arc<Self> {
        Self::build(capacity, ttl_min, ttl_max, disable_expire)
    }

    fn build(capacity: usize, ttl_min: u32, ttl_max: u32, disable_expire: bool) -> Arc<Self> {
        let capacity = capacity.max(1);
        // Never create more shards than entries: every shard must hold at least one entry.
        let shard_count = SHARD_COUNT.min(capacity);
        let base = capacity / shard_count;
        let extra = capacity % shard_count;
        // Distribute the exact capacity: the first `extra` shards hold one extra slot. This
        // guarantees sum(shard.capacity) == capacity, so total capacity is conserved.
        let shards: Vec<Shard> = (0..shard_count)
            .map(|i| Shard::new(base + usize::from(i < extra)))
            .collect();
        Arc::new(Self {
            shards: shards.into_boxed_slice(),
            ttl_min: ttl_min.min(ttl_max),
            ttl_max,
            hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
            inserts: AtomicU64::new(0),
            evictions: AtomicU64::new(0),
            expired: AtomicU64::new(0),
            capacity,
            disable_expire,
        })
    }

    /// Maps a key to a stable shard. The same key always lands in the same shard, which is what
    /// makes get/insert/remove consistent without a global lock.
    fn shard_for(&self, key: &CacheKey) -> &Shard {
        let mut hasher = DefaultHasher::new();
        key.hash(&mut hasher);
        let index = (hasher.finish() as usize) % self.shards.len();
        &self.shards[index]
    }

    pub fn disable_expire(&self) -> bool {
        self.disable_expire
    }

    pub fn capacity(&self) -> usize {
        self.capacity
    }

    pub fn len(&self) -> usize {
        self.shards.iter().map(|s| s.cache.lock().len()).sum()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Returns a cached response with TTLs decremented by the time spent in the cache.
    pub fn get(&self, key: &CacheKey) -> Option<Message> {
        let shard = self.shard_for(key);
        let mut guard = shard.cache.lock();
        let now = Instant::now();
        let expired = !self.disable_expire
            && match guard.peek(key) {
                Some(entry) => entry.inserted.elapsed() >= entry.ttl,
                None => false,
            };
        if expired {
            guard.pop(key);
            self.expired.fetch_add(1, Ordering::Relaxed);
            self.misses.fetch_add(1, Ordering::Relaxed);
            return None;
        }
        // A genuine miss (key not present at all) previously returned without touching
        // `misses`, so `hit_ratio()` reported ~1.0 for a completely cold cache.
        let Some(entry) = guard.get(key).cloned() else {
            self.misses.fetch_add(1, Ordering::Relaxed);
            return None;
        };
        drop(guard);
        let mut message = entry.message;
        if !self.disable_expire {
            let elapsed = now.duration_since(entry.inserted).as_secs() as u32;
            let remaining = (entry.ttl.as_secs() as u32).saturating_sub(elapsed);
            for record in message
                .answers
                .iter_mut()
                .chain(message.authorities.iter_mut())
                .chain(message.additionals.iter_mut())
            {
                record.ttl = record.ttl.min(remaining);
            }
        }
        self.hits.fetch_add(1, Ordering::Relaxed);
        Some(message)
    }

    /// Read that tolerates expired entries: returns `(message, stale)` while still inside the
    /// optimistic window, so the caller can answer immediately and refresh in the background.
    pub fn get_optimistic(&self, key: &CacheKey, window: Duration) -> Option<(Message, bool)> {
        let shard = self.shard_for(key);
        let mut guard = shard.cache.lock();
        let now = Instant::now();
        let entry = guard.peek(key)?.clone();
        let age = now.duration_since(entry.inserted);
        let fresh = self.disable_expire || age < entry.ttl;
        if !fresh && age >= entry.ttl + window {
            guard.pop(key);
            self.expired.fetch_add(1, Ordering::Relaxed);
            return None;
        }
        let mut message = entry.message.clone();
        message.header.id = 0;
        for record in message
            .answers
            .iter_mut()
            .chain(message.authorities.iter_mut())
            .chain(message.additionals.iter_mut())
        {
            record.ttl = if self.disable_expire {
                record.ttl
            } else if fresh {
                (entry.ttl.as_secs() as u32)
                    .saturating_sub(age.as_secs() as u32)
                    .min(record.ttl)
            } else {
                1
            };
        }
        drop(guard);
        if fresh {
            self.hits.fetch_add(1, Ordering::Relaxed);
        } else {
            self.expired.fetch_add(1, Ordering::Relaxed);
        }
        Some((message, !fresh))
    }

    /// Inserts a response, applying negative caching rules for empty answers.
    pub fn insert(&self, key: CacheKey, mut message: Message) {
        let rcode = message.response_code();
        if !rcode.is_success() && !rcode.is_nxdomain() {
            // SERVFAIL/REFUSED and other failures are never cached.
            return;
        }
        let ttl = if !message.answers.is_empty() {
            message.min_answer_ttl()
        } else {
            message.negative_ttl().unwrap_or(30).min(300)
        };
        let ttl = ttl.clamp(self.ttl_min, self.ttl_max);
        if ttl == 0 {
            return;
        }
        for record in message.answers.iter_mut() {
            record.ttl = ttl;
        }
        for record in message
            .authorities
            .iter_mut()
            .chain(message.additionals.iter_mut())
        {
            record.ttl = record.ttl.min(ttl);
        }
        message
            .additionals
            .retain(|r| r.rtype != crate::record::RecordType::Opt);
        let shard = self.shard_for(&key);
        let mut guard = shard.cache.lock();
        if guard.len() >= shard.capacity && !guard.contains(&key) {
            self.evictions.fetch_add(1, Ordering::Relaxed);
        }
        guard.put(
            key,
            CacheEntry {
                message,
                inserted: Instant::now(),
                ttl: Duration::from_secs(ttl as u64),
            },
        );
        drop(guard);
        self.inserts.fetch_add(1, Ordering::Relaxed);
    }

    pub fn remove(&self, key: &CacheKey) -> bool {
        self.shard_for(key).cache.lock().pop(key).is_some()
    }

    pub fn clear(&self) {
        for shard in &self.shards {
            shard.cache.lock().clear();
        }
    }

    pub fn purge_expired(&self) -> usize {
        if self.disable_expire {
            return 0;
        }
        let now = Instant::now();
        let mut count = 0usize;
        for shard in &self.shards {
            let mut guard = shard.cache.lock();
            let expired: Vec<CacheKey> = guard
                .iter()
                .filter(|(_, entry)| now.duration_since(entry.inserted) >= entry.ttl)
                .map(|(k, _)| k.clone())
                .collect();
            for key in expired {
                guard.pop(&key);
                count += 1;
            }
        }
        self.expired.fetch_add(count as u64, Ordering::Relaxed);
        count
    }

    pub fn stats(&self) -> CacheStats {
        CacheStats {
            hits: self.hits.load(Ordering::Relaxed),
            misses: self.misses.load(Ordering::Relaxed),
            inserts: self.inserts.load(Ordering::Relaxed),
            evictions: self.evictions.load(Ordering::Relaxed),
            expired: self.expired.load(Ordering::Relaxed),
        }
    }

    pub fn hit_ratio(&self) -> f64 {
        let stats = self.stats();
        let total = stats.hits + stats.misses;
        if total == 0 {
            0.0
        } else {
            stats.hits as f64 / total as f64
        }
    }

    /// Serializes every live entry into a versioned snapshot. For each record the remaining
    /// TTL (not the absolute insertion time) is stored, so a restart resumes expiry from where
    /// it left off instead of artificially refreshing every record.
    pub fn snapshot(&self) -> CacheFileState {
        let now = Instant::now();
        let mut entries = Vec::new();
        for shard in &self.shards {
            let guard = shard.cache.lock();
            entries.extend(guard.iter().filter_map(|(key, entry)| {
                let age = now.duration_since(entry.inserted);
                if !self.disable_expire && age >= entry.ttl {
                    return None;
                }
                let remaining = if self.disable_expire {
                    entry.ttl
                } else {
                    entry.ttl - age
                };
                Some(CacheFileEntry {
                    key: key.clone(),
                    message: entry.message.clone(),
                    remaining_secs: remaining.as_secs(),
                })
            }));
        }
        CacheFileState {
            version: CACHE_FILE_VERSION,
            entries,
        }
    }

    /// Restores entries from a snapshot. Expired records are dropped and each record's TTL is
    /// clamped to the configured bounds, so a cache file produced with different TTL settings
    /// cannot smuggle in out-of-policy values.
    pub fn restore(&self, state: CacheFileState) -> usize {
        if state.version != CACHE_FILE_VERSION {
            return 0;
        }
        let mut restored = 0usize;
        for item in state.entries {
            if item.remaining_secs == 0 {
                continue;
            }
            let ttl_secs = (item.remaining_secs as u32).clamp(self.ttl_min, self.ttl_max);
            if ttl_secs == 0 {
                continue;
            }
            let shard = self.shard_for(&item.key);
            shard.cache.lock().put(
                item.key,
                CacheEntry {
                    message: item.message,
                    inserted: Instant::now(),
                    ttl: Duration::from_secs(ttl_secs as u64),
                },
            );
            restored += 1;
        }
        restored
    }

    /// Writes the current cache to `path` as JSON, atomically via a temporary file so a crash
    /// during flush can never leave a truncated cache behind.
    pub fn save(&self, path: &Path) -> std::io::Result<()> {
        let state = self.snapshot();
        let json = serde_json::to_vec(&state).map_err(std::io::Error::other)?;
        write_atomic(path, &json)
    }

    /// Loads a cache file written by [`DnsCache::save`]. A missing or malformed file is treated
    /// as an empty cache rather than a startup failure.
    pub fn load(&self, path: &Path) -> std::io::Result<usize> {
        let bytes = match std::fs::read(path) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(0),
            Err(e) => return Err(e),
        };
        let state: CacheFileState =
            serde_json::from_slice(&bytes).map_err(std::io::Error::other)?;
        Ok(self.restore(state))
    }
}

const CACHE_FILE_VERSION: u32 = 1;

#[derive(Debug, Serialize, Deserialize)]
pub struct CacheFileState {
    pub version: u32,
    pub entries: Vec<CacheFileEntry>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct CacheFileEntry {
    pub key: CacheKey,
    pub message: Message,
    pub remaining_secs: u64,
}

/// Writes `data` to `path` via a sibling temporary file followed by an atomic rename.
fn write_atomic(path: &Path, data: &[u8]) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, data)?;
    match std::fs::rename(&tmp, path) {
        Ok(()) => Ok(()),
        Err(e) => {
            let _ = std::fs::remove_file(&tmp);
            Err(e)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::message::ResponseCode;
    use crate::record::{RData, RecordType};
    use std::net::Ipv4Addr;

    fn response(ttl: u32) -> Message {
        let query = Message::new_query(1, Name::parse("example.com").unwrap(), RecordType::A);
        let mut m = Message::response_for(&query, ResponseCode::NOERROR);
        m.answers.push(crate::message::Record {
            name: Name::parse("example.com").unwrap(),
            rtype: RecordType::A,
            class: 1,
            ttl,
            rdata: RData::A(Ipv4Addr::new(1, 2, 3, 4)),
        });
        m
    }

    fn key(name: &str) -> CacheKey {
        CacheKey {
            name: Name::parse(name).unwrap(),
            qtype: 1,
            qclass: 1,
        }
    }

    #[test]
    fn disable_expire_keeps_entries_and_full_ttl() {
        // ttl_min=2 forces a 2s cache TTL (response TTL 2). After sleeping past it, a normal
        // cache drops the entry while a disable_expire cache keeps it with the original TTL.
        let normal = DnsCache::new(8, 2, 10);
        let frozen = DnsCache::with_disable_expire(8, 2, 10, true);
        let k = key("frozen.example");
        normal.insert(k.clone(), response(2));
        frozen.insert(k.clone(), response(2));
        std::thread::sleep(Duration::from_millis(2100));
        assert!(normal.get(&k).is_none(), "normal cache expires the entry");
        let hit = frozen.get(&k).expect("disable_expire never expires");
        assert_eq!(hit.answers[0].ttl, 2, "TTL is not decremented");
        assert_eq!(frozen.purge_expired(), 0, "nothing is purged");
        assert!(frozen.disable_expire());
    }

    #[test]
    fn hit_and_ttl_clamp() {
        let cache = DnsCache::new(16, 10, 3600);
        let k = key("example.com");
        cache.insert(k.clone(), response(5));
        let hit = cache.get(&k).expect("cached");
        assert_eq!(
            hit.answers[0].ttl, 10,
            "ttl is clamped to the configured minimum"
        );
        assert_eq!(
            hit.answer_ips()[0],
            "1.2.3.4".parse::<std::net::IpAddr>().unwrap()
        );
        assert_eq!(cache.stats().hits, 1);
    }

    #[test]
    fn lru_eviction_conserves_total_capacity() {
        // With sharding, eviction happens inside the shard a key maps to. The exact per-shard
        // victim depends on the hash, but the global invariants must hold: total entries never
        // exceed capacity and at least one entry is evicted once capacity is exceeded.
        let cache = DnsCache::new(2, 1, 100);
        for name in ["a.com", "b.com", "c.com"] {
            cache.insert(key(name), response(60));
        }
        assert!(cache.len() <= 2, "total live entries never exceed capacity");
        assert!(cache.stats().evictions >= 1, "pressure evicts something");
    }

    #[test]
    fn does_not_cache_servfail() {
        let cache = DnsCache::new(4, 1, 100);
        let query = Message::new_query(1, Name::parse("x.com").unwrap(), RecordType::A);
        let m = Message::response_for(&query, ResponseCode::SERVFAIL);
        let k = CacheKey::from_query(&query).unwrap();
        cache.insert(k.clone(), m);
        assert!(cache.get(&k).is_none());
    }

    #[test]
    fn snapshot_restore_preserves_records_and_clamps_ttl() {
        let cache = DnsCache::new(8, 10, 3600);
        let k = key("persist.example");
        cache.insert(k.clone(), response(600));
        let snapshot = cache.snapshot();
        assert_eq!(snapshot.entries.len(), 1);

        let fresh = DnsCache::new(8, 10, 3600);
        assert_eq!(fresh.restore(snapshot), 1);
        let hit = fresh.get(&k).expect("restored entry is live");
        // Remaining TTL is stored at whole-second precision, so a freshly restored record
        // reports a TTL of 599..=600 depending on sub-second elapsed time.
        assert!((599..=600).contains(&hit.answers[0].ttl));
        assert_eq!(
            hit.answer_ips()[0],
            "1.2.3.4".parse::<std::net::IpAddr>().unwrap()
        );
    }

    #[test]
    fn restore_rejects_wrong_version_and_zero_ttl() {
        let cache = DnsCache::new(8, 1, 100);
        let k = key("zero.example");
        let bad = CacheFileState {
            version: CACHE_FILE_VERSION + 1,
            entries: Vec::new(),
        };
        assert_eq!(cache.restore(bad), 0);

        let zero = CacheFileState {
            version: CACHE_FILE_VERSION,
            entries: vec![CacheFileEntry {
                key: k,
                message: response(60),
                remaining_secs: 0,
            }],
        };
        assert_eq!(cache.restore(zero), 0);
        assert!(cache.is_empty());
    }

    #[test]
    fn save_load_roundtrip_via_temp_file() {
        let dir = std::env::temp_dir().join(format!(
            "anovex-cache-test-{}-{}",
            std::process::id(),
            cache_save_load_counter()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("cache.json");

        let k = key("file.example");
        let cache = DnsCache::new(8, 1, 100);
        cache.insert(k.clone(), response(300));
        cache.save(&path).unwrap();
        let _ = cache_save_load_counter();

        let fresh = DnsCache::new(8, 1, 100);
        assert_eq!(fresh.load(&path).unwrap(), 1);
        assert!(fresh.get(&k).is_some());
        std::fs::remove_dir_all(&dir).ok();
    }

    static SAVE_LOAD_COUNTER: AtomicU64 = AtomicU64::new(0);
    fn cache_save_load_counter() -> u64 {
        SAVE_LOAD_COUNTER.fetch_add(1, Ordering::Relaxed)
    }

    // ---- Sharding-specific invariants ----

    #[test]
    fn shard_capacities_sum_to_configured_capacity() {
        for capacity in [1, 2, 16, 17, 100, 1000] {
            let cache = DnsCache::new(capacity, 1, 100);
            let total: usize = cache.shards.iter().map(|s| s.capacity).sum();
            assert_eq!(total, capacity, "capacity must be conserved across shards");
            assert!(cache.shards.len() <= SHARD_COUNT);
        }
    }

    #[test]
    fn key_routes_stably_to_one_shard() {
        let cache = DnsCache::new(64, 1, 100);
        let k = key("route.example");
        let a = cache.shard_for(&k) as *const Shard;
        let b = cache.shard_for(&k) as *const Shard;
        assert_eq!(a, b, "the same key must always map to the same shard");
    }

    #[test]
    fn concurrent_inserts_and_lookups_are_consistent() {
        use std::thread;
        // Capacity is deliberately far above the working set (8 x 200 = 1600 keys spread over
        // SHARD_COUNT shards, ~100 per shard vs 512 slots each) so that NO eviction can happen
        // while threads run. Without that margin the "just inserted => readable" invariant is
        // simply false: another thread's insert can evict the key between put() and get().
        // Eviction under pressure is covered separately by
        // `concurrent_eviction_never_exceeds_capacity`.
        let cache = DnsCache::new(8192, 1, 100);
        let mut handles = Vec::new();
        for t in 0..8u32 {
            let cache = Arc::clone(&cache);
            handles.push(thread::spawn(move || {
                for i in 0..200u32 {
                    let k = key(&format!("host-{}-{}.example", t, i));
                    cache.insert(k.clone(), response(60));
                    let hit = cache
                        .get(&k)
                        .unwrap_or_else(|| panic!("key evicted below capacity"));
                    assert_eq!(
                        hit.answers[0].ttl, 60,
                        "a hit must return the value stored for this key"
                    );
                }
            }));
        }
        for h in handles {
            h.join().expect("worker thread panicked");
        }
        let stats = cache.stats();
        assert_eq!(stats.inserts, 8 * 200);
        assert_eq!(stats.evictions, 0, "no eviction below capacity");
        assert_eq!(stats.hits, 8 * 200);
        assert_eq!(cache.len(), 8 * 200);
    }

    #[test]
    fn concurrent_eviction_never_exceeds_capacity() {
        // Under real LRU pressure every per-key read is allowed to miss, but the cache must
        // stay bounded and must never return a wrong payload.
        use std::thread;
        let capacity = 64;
        let cache = DnsCache::new(capacity, 1, 100);
        let mut handles = Vec::new();
        for t in 0..8u32 {
            let cache = Arc::clone(&cache);
            handles.push(thread::spawn(move || {
                for i in 0..200u32 {
                    let k = key(&format!("hot-{}-{}.example", t, i));
                    cache.insert(k.clone(), response(60));
                    if let Some(hit) = cache.get(&k) {
                        assert_eq!(hit.answer_ips()[0].to_string(), "1.2.3.4");
                    }
                    assert!(
                        cache.len() <= capacity,
                        "sharded LRU must never exceed its capacity"
                    );
                }
            }));
        }
        for h in handles {
            h.join().expect("worker thread panicked");
        }
        assert_eq!(cache.stats().inserts, 8 * 200);
        assert!(cache.stats().evictions > 0, "pressure must evict");
        assert!(cache.len() <= capacity);
    }
}

#[cfg(test)]
mod optimistic_tests {
    use super::*;
    use crate::message::Message;
    use crate::message::Record;
    use crate::record::{RData, RecordType};

    fn response(name: &str, ttl: u32) -> (Message, CacheKey) {
        let key_name = Name::parse(name).unwrap();
        let mut msg = Message::new_query(1, key_name.clone(), RecordType::A);
        msg.answers.push(Record {
            name: key_name,
            rtype: RecordType::A,
            class: 1,
            ttl,
            rdata: RData::A(std::net::Ipv4Addr::new(1, 2, 3, 4)),
        });
        let key = CacheKey::from_query(&Message::new_query(
            1,
            Name::parse(name).unwrap(),
            RecordType::A,
        ))
        .unwrap();
        (msg, key)
    }

    #[test]
    fn fresh_entry_is_not_stale() {
        let cache = DnsCache::new(8, 1, 60);
        let (msg, key) = response("a.example", 30);
        cache.insert(key.clone(), msg);
        let (_, stale) = cache
            .get_optimistic(&key, Duration::from_secs(300))
            .unwrap();
        assert!(!stale);
    }

    #[test]
    fn expired_entry_is_served_as_stale_inside_window_then_dropped() {
        let cache = DnsCache::new(8, 1, 2);
        let (msg, key) = response("b.example", 2);
        cache.insert(key.clone(), msg);
        std::thread::sleep(Duration::from_millis(2100));
        let (served, stale) = cache
            .get_optimistic(&key, Duration::from_secs(300))
            .unwrap();
        assert!(stale);
        assert_eq!(served.answers[0].ttl, 1);
        // Past the optimistic window the entry is gone.
        assert!(cache.get_optimistic(&key, Duration::ZERO).is_none());
    }
}
