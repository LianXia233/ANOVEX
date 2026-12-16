//! Core-managed GeoIP / GeoSite databases.
//!
//! A legacy `geoip.dat` / `geosite.dat` section may point at a file that does not exist yet
//! (fresh install, cleaned `/etc`, or a relative path from a newly generated config). The core
//! provisions it before routers are compiled: sources are tried in order (configured mirrors
//! first, built-in CDN/upstream fallbacks last), each response is validated as a real database,
//! and only then atomically renamed into place. A background task refreshes the files on disk
//! on a configurable interval; already-compiled matchers pick up the new data on next reload.
//!
//! Download failures never abort startup — the router keeps its existing behaviour of leaving
//! geo rules unmatched instead of turning the whole proxy into a fail-closed black hole.

use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anovex_option::route::{
    GeoDatabaseOptions, DEFAULT_GEOIP_DOWNLOAD_URLS, DEFAULT_GEOSITE_DOWNLOAD_URLS,
};
use anovex_option::Config;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

const MAX_DATABASE_BYTES: usize = 128 * 1024 * 1024;
const MIN_DATABASE_BYTES: usize = 1024;
const DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(30);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(8);

#[derive(Debug, Clone, Default)]
pub struct GeoPaths {
    pub geoip: Option<PathBuf>,
    pub geosite: Option<PathBuf>,
}

#[derive(Debug, Clone)]
pub struct GeoUpdater {
    client: reqwest::Client,
}

impl GeoUpdater {
    pub fn new() -> Result<Self, String> {
        let client = reqwest::Client::builder()
            .timeout(DOWNLOAD_TIMEOUT)
            .connect_timeout(CONNECT_TIMEOUT)
            // These are direct CDN/upstream fetches; ambient HTTP_PROXY must not
            // turn a missing geo database into a proxy-bootstrap loop.
            .no_proxy()
            .build()
            .map_err(|e| format!("geo database HTTP client: {e}"))?;
        Ok(Self { client })
    }

    /// Ensures every configured database exists, returning the resolved paths for the router
    /// builder. Missing files are downloaded; existing files are left untouched at startup.
    pub async fn ensure(&self, config: &Config) -> GeoPaths {
        let base = config
            .source_path
            .as_deref()
            .and_then(Path::parent)
            .filter(|dir| !dir.as_os_str().is_empty());
        GeoPaths {
            geoip: self
                .ensure_one(
                    base,
                    config.route.geoip.as_ref(),
                    DEFAULT_GEOIP_DOWNLOAD_URLS,
                    "GeoIP.dat",
                    "geoip",
                )
                .await,
            geosite: self
                .ensure_one(
                    base,
                    config.route.geosite.as_ref(),
                    DEFAULT_GEOSITE_DOWNLOAD_URLS,
                    "GeoSite.dat",
                    "geosite",
                )
                .await,
        }
    }

    async fn ensure_one(
        &self,
        base: Option<&Path>,
        options: Option<&GeoDatabaseOptions>,
        defaults: &[&str],
        filename: &str,
        kind: &str,
    ) -> Option<PathBuf> {
        let options = options?;
        if let Some(detour) = &options.download_detour {
            tracing::warn!(
                kind,
                detour,
                "geo download_detour is not supported; using the direct network path"
            );
        }
        let path = resolve_path(base, options.path.as_deref(), filename);
        if has_data(&path) {
            return Some(path);
        }
        tracing::info!(kind, path = %path.display(), "geo database missing, downloading");
        self.download(&path, &options.source_urls(defaults), kind)
            .await;
        // A still-missing file must not be handed to the protobuf reader: that used to
        // turn a failed optional download into a hard start-up error.
        if has_data(&path) {
            Some(path)
        } else {
            tracing::warn!(kind, path = %path.display(), "geo database unavailable; geo rules will not match");
            None
        }
    }

    /// Tries every source in order until one yields a valid database. The destination is only
    /// replaced by an atomically renamed, fully validated file.
    async fn download(&self, path: &Path, urls: &[String], kind: &str) -> bool {
        let Some(parent) = path.parent() else {
            return false;
        };
        if let Err(e) = tokio::fs::create_dir_all(parent).await {
            tracing::warn!(kind, error = %e, "cannot create geo database directory");
            return false;
        }
        let tmp = temp_path(path);
        for url in urls {
            match self.fetch_validated(url, &tmp, kind).await {
                Ok(()) => match tokio::fs::rename(&tmp, path).await {
                    Ok(()) => {
                        tracing::info!(kind, url, path = %path.display(), "geo database installed");
                        return true;
                    }
                    Err(e) => {
                        tracing::warn!(kind, error = %e, "cannot install geo database");
                        let _ = tokio::fs::remove_file(&tmp).await;
                    }
                },
                Err(e) => {
                    tracing::warn!(kind, url, error = %e, "geo database source failed");
                    let _ = tokio::fs::remove_file(&tmp).await;
                }
            }
        }
        tracing::warn!(kind, "all geo database sources failed");
        false
    }

    async fn fetch_validated(&self, url: &str, tmp: &Path, kind: &str) -> Result<(), String> {
        let response = self
            .client
            .get(url)
            .timeout(DOWNLOAD_TIMEOUT)
            .send()
            .await
            .map_err(|e| e.to_string())?;
        if !response.status().is_success() {
            return Err(format!("HTTP {}", response.status()));
        }
        let bytes = response.bytes().await.map_err(|e| e.to_string())?;
        if !(MIN_DATABASE_BYTES..=MAX_DATABASE_BYTES).contains(&bytes.len()) {
            return Err(format!("unexpected database size {}", bytes.len()));
        }
        tokio::fs::write(tmp, &bytes)
            .await
            .map_err(|e| e.to_string())?;
        let name = tmp.to_string_lossy().into_owned();
        let kind = kind.to_string();
        let parsed = tokio::task::spawn_blocking(move || {
            if kind == "geoip" {
                anovex_match::GeoDatabase::from_paths(Some(name.as_str()), None)
            } else {
                anovex_match::GeoDatabase::from_paths(None, Some(name.as_str()))
            }
        })
        .await
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())?;
        if parsed.is_empty() {
            return Err("downloaded database has no entries".into());
        }
        Ok(())
    }
}

/// Spawns periodic refresh tasks. Updates land on disk; in-memory matchers are rebuilt on the
/// next config reload/restart, which is logged explicitly to avoid the illusion of hot swap.
pub fn spawn_periodic(config: &Config, shutdown: CancellationToken) -> Vec<JoinHandle<()>> {
    let Ok(updater) = GeoUpdater::new() else {
        return Vec::new();
    };
    let base = config
        .source_path
        .as_deref()
        .and_then(Path::parent)
        .filter(|dir| !dir.as_os_str().is_empty());
    let mut tasks = Vec::new();
    for (options, defaults, filename, kind) in [
        (
            config.route.geoip.as_ref(),
            DEFAULT_GEOIP_DOWNLOAD_URLS,
            "GeoIP.dat",
            "geoip",
        ),
        (
            config.route.geosite.as_ref(),
            DEFAULT_GEOSITE_DOWNLOAD_URLS,
            "GeoSite.dat",
            "geosite",
        ),
    ] {
        let Some(options) = options else { continue };
        let interval = options.effective_update_interval();
        if interval.is_zero() {
            continue;
        }
        let path = resolve_path(base, options.path.as_deref(), filename);
        let urls = options.source_urls(defaults);
        let updater = updater.clone();
        let token = shutdown.clone();
        tasks.push(tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = token.cancelled() => break,
                    _ = tokio::time::sleep(interval) => {}
                }
                if updater.download(&path, &urls, kind).await {
                    tracing::info!(
                        kind,
                        "geo database refreshed on disk; reload to update in-memory rules"
                    );
                }
            }
        }));
    }
    tasks
}

fn resolve_path(base: Option<&Path>, configured: Option<&str>, filename: &str) -> PathBuf {
    let path = PathBuf::from(configured.unwrap_or(filename));
    if path.is_absolute() {
        path
    } else {
        base.unwrap_or_else(|| Path::new(".")).join(path)
    }
}

fn has_data(path: &Path) -> bool {
    std::fs::metadata(path)
        .map(|meta| meta.is_file() && meta.len() > 0)
        .unwrap_or(false)
}

fn temp_path(path: &Path) -> PathBuf {
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis();
    path.with_file_name(format!("{name}.{}.{stamp}.tmp", std::process::id()))
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use super::*;

    #[test]
    fn configured_sources_come_first_and_defaults_fill_in() {
        let opts = GeoDatabaseOptions {
            download_url: Some("https://mirror.example/geoip.dat".into()),
            download_urls: vec![
                " https://mirror2.example/geoip.dat ".into(),
                "https://mirror.example/geoip.dat".into(),
            ],
            ..Default::default()
        };
        let urls = opts.source_urls(DEFAULT_GEOIP_DOWNLOAD_URLS);
        assert_eq!(urls[0], "https://mirror.example/geoip.dat");
        assert_eq!(urls[1], "https://mirror2.example/geoip.dat");
        assert!(urls.iter().any(|u| u == DEFAULT_GEOIP_DOWNLOAD_URLS[0]));
        assert_eq!(
            urls.iter()
                .filter(|u| *u == "https://mirror.example/geoip.dat")
                .count(),
            1
        );
    }

    #[test]
    fn relative_paths_resolve_against_config_directory() {
        let base = Path::new("/etc/anovex");
        assert_eq!(
            resolve_path(Some(base), Some("GeoIP.dat"), "GeoIP.dat"),
            PathBuf::from("/etc/anovex/GeoIP.dat")
        );
        assert_eq!(
            resolve_path(Some(base), Some("/tmp/GeoIP.dat"), "GeoIP.dat"),
            PathBuf::from("/tmp/GeoIP.dat")
        );
        assert_eq!(
            resolve_path(None, None, "GeoSite.dat"),
            PathBuf::from("./GeoSite.dat")
        );
    }

    fn varint(mut value: usize, out: &mut Vec<u8>) {
        while value >= 0x80 {
            out.push((value as u8) | 0x80);
            value >>= 7;
        }
        out.push(value as u8);
    }

    fn field_bytes(field: u8, value: &[u8], out: &mut Vec<u8>) {
        varint(((field as usize) << 3) | 2, out);
        varint(value.len(), out);
        out.extend_from_slice(value);
    }

    /// Minimal valid `GeoSiteList` with a `cn` category and enough entries to be plausible.
    fn synthetic_geosite() -> Vec<u8> {
        let mut entry = Vec::new();
        field_bytes(1, b"cn", &mut entry);
        for i in 0..100 {
            let mut domain = Vec::new();
            varint(8, &mut domain); // field 1 = Plain (varint 0)
            varint(0, &mut domain);
            let value = format!("example-{i:03}.test");
            field_bytes(2, value.as_bytes(), &mut domain);
            field_bytes(2, &domain, &mut entry);
        }
        let mut list = Vec::new();
        field_bytes(1, &entry, &mut list);
        list
    }

    #[tokio::test]
    async fn missing_database_falls_back_to_next_source_and_validates_payload() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let payload = Arc::new(synthetic_geosite());
        tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = listener.accept().await else {
                    break;
                };
                let payload = Arc::clone(&payload);
                tokio::spawn(async move {
                    let mut buf = [0u8; 8192];
                    let n = socket.read(&mut buf).await.unwrap_or(0);
                    let bad = String::from_utf8_lossy(&buf[..n]).starts_with("GET /bad ");
                    let body: &[u8] = if bad { b"not found" } else { &payload };
                    let status = if bad {
                        "HTTP/1.1 404 Not Found"
                    } else {
                        "HTTP/1.1 200 OK"
                    };
                    let header = format!(
                        "{status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = socket.write_all(header.as_bytes()).await;
                    let _ = socket.write_all(body).await;
                });
            }
        });

        let dir = std::env::temp_dir().join(format!("anovex-geo-e2e-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("GeoSite.dat");
        let urls = vec![format!("http://{addr}/bad"), format!("http://{addr}/good")];
        let updater = GeoUpdater::new().unwrap();
        assert!(updater.download(&path, &urls, "geosite").await);
        let db = anovex_match::GeoDatabase::from_paths(None, Some(path.to_str().unwrap())).unwrap();
        assert!(!db.is_empty());
        assert!(db.geosite_matches(&["cn".to_string()], "example-007.test"));

        // A failed re-provisioning must yield no path so the protobuf reader is never
        // handed a missing file (which used to be a hard start-up error).
        std::fs::remove_file(&path).unwrap();
        let failed = GeoDatabaseOptions {
            path: Some(path.to_string_lossy().into_owned()),
            download_urls: vec![format!("http://{addr}/bad")],
            ..Default::default()
        };
        let resolved = updater
            .ensure_one(None, Some(&failed), &[], "GeoSite.dat", "geosite")
            .await;
        assert!(resolved.is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn empty_file_is_not_a_loaded_database() {
        let dir = std::env::temp_dir().join(format!("anovex-geo-test-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let empty = dir.join("empty.dat");
        std::fs::write(&empty, b"").unwrap();
        assert!(!has_data(&empty));
        std::fs::write(&empty, b"0123456789").unwrap();
        assert!(has_data(&empty));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
