//! Unified on-disk cache file (`experimental.cache_file`).
//!
//! A single versioned JSON document holds the DNS response cache. A `cache_id` is written on
//! save and verified on load: when it differs from the running configuration the whole file is
//! ignored, so stale entries cannot survive a routing change.

use std::path::Path;
use std::sync::Arc;

use serde::{Deserialize, Serialize};

use crate::cache::{CacheFileState, DnsCache};

const CACHE_FILE_VERSION: u32 = 1;

/// Options controlling which parts of the cache are persisted and how the file is validated.
#[derive(Debug, Clone, Default)]
pub struct CacheFileSettings {
    pub path: std::path::PathBuf,
    pub cache_id: Option<String>,
    pub store_dns: bool,
}

#[derive(Debug, Serialize, Deserialize)]
struct CacheFileDocument {
    version: u32,
    cache_id: Option<String>,
    #[serde(default)]
    dns: Option<CacheFileState>,
}

/// A handle to a cache file. Cloning shares the same settings; no locks are held between calls.
#[derive(Debug, Clone)]
pub struct CacheFile {
    settings: Arc<CacheFileSettings>,
}

impl CacheFile {
    pub fn new(settings: CacheFileSettings) -> Self {
        Self {
            settings: Arc::new(settings),
        }
    }

    pub fn path(&self) -> &Path {
        &self.settings.path
    }

    /// Loads the cache file into the given cache. Returns the number of restored DNS entries.
    /// A missing, malformed or id-mismatched file yields `0` and is never a startup failure.
    pub fn load_into(&self, dns: Option<&Arc<DnsCache>>) -> usize {
        let bytes = match std::fs::read(&self.settings.path) {
            Ok(bytes) => bytes,
            Err(_) => return 0,
        };
        let doc: CacheFileDocument = match serde_json::from_slice(&bytes) {
            Ok(doc) => doc,
            Err(_) => return 0,
        };
        if doc.version != CACHE_FILE_VERSION {
            return 0;
        }
        if doc.cache_id.as_deref() != self.settings.cache_id.as_deref() {
            return 0;
        }
        if self.settings.store_dns {
            dns.and_then(|cache| doc.dns.map(|state| cache.restore(state)))
                .unwrap_or(0)
        } else {
            0
        }
    }

    /// Flushes the current in-memory cache to disk atomically.
    pub fn flush(&self, dns: Option<&Arc<DnsCache>>) -> std::io::Result<()> {
        let doc = CacheFileDocument {
            version: CACHE_FILE_VERSION,
            cache_id: self.settings.cache_id.clone(),
            dns: if self.settings.store_dns {
                dns.map(|cache| cache.snapshot())
            } else {
                None
            },
        };
        let json = serde_json::to_vec(&doc).map_err(std::io::Error::other)?;
        let path = &self.settings.path;
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let tmp = path.with_extension("tmp");
        std::fs::write(&tmp, &json)?;
        match std::fs::rename(&tmp, path) {
            Ok(()) => Ok(()),
            Err(e) => {
                let _ = std::fs::remove_file(&tmp);
                Err(e)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cache::CacheKey;
    use crate::message::{Message, Record};
    use crate::name::Name;
    use crate::record::{RData, RecordType};
    use std::net::Ipv4Addr;
    use std::sync::atomic::{AtomicU64, Ordering};

    static COUNTER: AtomicU64 = AtomicU64::new(0);
    fn tmp_path() -> std::path::PathBuf {
        std::env::temp_dir().join(format!(
            "anovex-cachefile-{}-{}.json",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ))
    }

    fn dns_entry(cache: &Arc<DnsCache>, name: &str) {
        let key = CacheKey {
            name: Name::parse(name).unwrap(),
            qtype: 1,
            qclass: 1,
        };
        let mut msg = Message::new_query(1, Name::parse(name).unwrap(), RecordType::A);
        msg.answers.push(Record {
            name: Name::parse(name).unwrap(),
            rtype: RecordType::A,
            class: 1,
            ttl: 120,
            rdata: RData::A(Ipv4Addr::new(5, 6, 7, 8)),
        });
        cache.insert(key, msg);
    }

    #[test]
    fn dns_roundtrip_respects_cache_id() {
        let path = tmp_path();
        let cache = DnsCache::new(8, 1, 1000);
        dns_entry(&cache, "id.example");

        let writer = CacheFile::new(CacheFileSettings {
            path: path.clone(),
            cache_id: Some("v1".into()),
            store_dns: true,
        });
        writer.flush(Some(&cache)).unwrap();

        // Matching id restores the entry.
        let reader = CacheFile::new(CacheFileSettings {
            path: path.clone(),
            cache_id: Some("v1".into()),
            store_dns: true,
        });
        let fresh = DnsCache::new(8, 1, 1000);
        let dns = reader.load_into(Some(&fresh));
        assert_eq!(dns, 1);
        assert!(fresh
            .get(&CacheKey {
                name: Name::parse("id.example").unwrap(),
                qtype: 1,
                qclass: 1,
            })
            .is_some());

        // Mismatched id discards the file.
        let wrong = CacheFile::new(CacheFileSettings {
            path,
            cache_id: Some("v2".into()),
            store_dns: true,
        });
        let fresh2 = DnsCache::new(8, 1, 1000);
        assert_eq!(wrong.load_into(Some(&fresh2)), 0);
    }
}
