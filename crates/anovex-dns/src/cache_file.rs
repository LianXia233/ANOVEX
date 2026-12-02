//! Unified on-disk cache file (`experimental.cache_file`).
//!
//! A single versioned JSON document holds the DNS response cache and, optionally, the FakeIP
//! allocation table. A `cache_id` is written on save and verified on load: when it differs from
//! the running configuration the whole file is ignored, so stale entries cannot survive a
//! routing change. This mirrors the reference project's cache-file semantics while keeping the
//! entire implementation in native Rust with `serde_json`.

use std::path::Path;
use std::sync::Arc;

use serde::{Deserialize, Serialize};

use crate::cache::{CacheFileState, DnsCache};
use crate::fakeip::FakeIpPool;

const CACHE_FILE_VERSION: u32 = 1;

/// Options controlling which parts of the cache are persisted and how the file is validated.
#[derive(Debug, Clone, Default)]
pub struct CacheFileSettings {
    pub path: std::path::PathBuf,
    pub cache_id: Option<String>,
    pub store_dns: bool,
    pub store_fakeip: bool,
}

#[derive(Debug, Serialize, Deserialize)]
struct CacheFileDocument {
    version: u32,
    cache_id: Option<String>,
    #[serde(default)]
    dns: Option<CacheFileState>,
    #[serde(default)]
    fakeip: Option<serde_json::Value>,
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

    /// Loads the cache file into the given caches. Returns the number of restored DNS entries
    /// and FakeIP mappings. A missing, malformed or id-mismatched file yields `(0, 0)` and is
    /// never a startup failure.
    pub fn load_into(
        &self,
        dns: Option<&Arc<DnsCache>>,
        fakeip: Option<&Arc<FakeIpPool>>,
    ) -> (usize, usize) {
        let bytes = match std::fs::read(&self.settings.path) {
            Ok(bytes) => bytes,
            Err(_) => return (0, 0),
        };
        let doc: CacheFileDocument = match serde_json::from_slice(&bytes) {
            Ok(doc) => doc,
            Err(_) => return (0, 0),
        };
        if doc.version != CACHE_FILE_VERSION {
            return (0, 0);
        }
        if doc.cache_id.as_deref() != self.settings.cache_id.as_deref() {
            return (0, 0);
        }
        let dns_count = if self.settings.store_dns {
            dns.and_then(|cache| doc.dns.map(|state| cache.restore(state)))
                .unwrap_or(0)
        } else {
            0
        };
        let fakeip_count = if self.settings.store_fakeip {
            fakeip
                .and_then(|pool| {
                    doc.fakeip
                        .as_ref()
                        .and_then(|value| pool.restore_value(value).ok())
                })
                .unwrap_or(0)
        } else {
            0
        };
        (dns_count, fakeip_count)
    }

    /// Flushes the current in-memory caches to disk atomically.
    pub fn flush(
        &self,
        dns: Option<&Arc<DnsCache>>,
        fakeip: Option<&Arc<FakeIpPool>>,
    ) -> std::io::Result<()> {
        let doc = CacheFileDocument {
            version: CACHE_FILE_VERSION,
            cache_id: self.settings.cache_id.clone(),
            dns: if self.settings.store_dns {
                dns.map(|cache| cache.snapshot())
            } else {
                None
            },
            fakeip: if self.settings.store_fakeip {
                fakeip.map(|pool| pool.snapshot())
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
            store_fakeip: false,
        });
        writer.flush(Some(&cache), None).unwrap();

        // Matching id restores the entry.
        let reader = CacheFile::new(CacheFileSettings {
            path: path.clone(),
            cache_id: Some("v1".into()),
            store_dns: true,
            store_fakeip: false,
        });
        let fresh = DnsCache::new(8, 1, 1000);
        let (dns, fakeip) = reader.load_into(Some(&fresh), None);
        assert_eq!((dns, fakeip), (1, 0));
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
            store_fakeip: false,
        });
        let fresh2 = DnsCache::new(8, 1, 1000);
        assert_eq!(wrong.load_into(Some(&fresh2), None), (0, 0));
    }

    #[test]
    fn fakeip_roundtrip() {
        let path = tmp_path();
        let pool = FakeIpPool::new(Some("198.18.0.0/16"), None).unwrap();
        let allocated = pool.allocate("fy.example", false).unwrap();

        let writer = CacheFile::new(CacheFileSettings {
            path: path.clone(),
            cache_id: None,
            store_dns: false,
            store_fakeip: true,
        });
        writer.flush(None, Some(&pool)).unwrap();

        let reader = CacheFile::new(CacheFileSettings {
            path,
            cache_id: None,
            store_dns: false,
            store_fakeip: true,
        });
        let fresh = FakeIpPool::new(Some("198.18.0.0/16"), None).unwrap();
        let (dns, fakeip) = reader.load_into(None, Some(&fresh));
        assert_eq!((dns, fakeip), (0, 1));
        assert_eq!(fresh.lookup(allocated).as_deref(), Some("fy.example"));
    }
}
