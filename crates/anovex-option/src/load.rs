//! Loading, hot-reload watching and structural diffing of configuration files.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use serde::Serialize;
use toml::{Table, Value};

use crate::{Config, ConfigError};

pub fn load_file(path: &Path) -> Result<Config, ConfigError> {
    let text = std::fs::read_to_string(path).map_err(|source| ConfigError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    Config::parse_with_path(&text, Some(path.to_path_buf()))
}

/// Polling watcher: avoids extra dependencies and works reliably on network filesystems.
pub struct ConfigWatcher {
    path: PathBuf,
    poll_interval: Duration,
    last: Option<(SystemTime, u64)>,
    last_config: Option<Config>,
}

impl ConfigWatcher {
    pub fn new(path: impl Into<PathBuf>, poll_interval: Duration) -> Self {
        Self {
            path: path.into(),
            poll_interval,
            last: None,
            last_config: None,
        }
    }

    pub fn poll_interval(&self) -> Duration {
        self.poll_interval
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Returns a freshly loaded config when the file changed since the last observation.
    pub fn poll(&mut self) -> Option<Result<(Config, ConfigDiff), ConfigError>> {
        let meta = match std::fs::metadata(&self.path) {
            Ok(m) => m,
            Err(e) => {
                return Some(Err(ConfigError::Io {
                    path: self.path.clone(),
                    source: e,
                }))
            }
        };
        let stamp = (
            meta.modified().unwrap_or(SystemTime::UNIX_EPOCH),
            meta.len(),
        );
        if self.last == Some(stamp) {
            return None;
        }
        let config = match load_file(&self.path) {
            Ok(c) => c,
            Err(e) => return Some(Err(e)),
        };
        let diff = match &self.last_config {
            Some(old) => diff(old, &config),
            None => ConfigDiff::full(&config),
        };
        self.last = Some(stamp);
        self.last_config = Some(config.clone());
        Some(Ok((config, diff)))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ChangeKind {
    Added,
    Removed,
    Updated,
}

#[derive(Debug, Clone, Serialize)]
pub struct TagChange {
    pub tag: String,
    pub change: ChangeKind,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct ConfigDiff {
    pub log: bool,
    pub dns: bool,
    pub route: bool,
    pub experimental: bool,
    pub testing: bool,
    pub recovery: bool,
    pub inbounds: Vec<TagChange>,
    pub outbounds: Vec<TagChange>,
    pub dns_servers: Vec<TagChange>,
    pub rule_sets: Vec<TagChange>,
    /// Listener or protocol changes that cannot be applied without restarting the process.
    pub requires_restart: bool,
}

impl ConfigDiff {
    pub fn full(config: &Config) -> Self {
        Self {
            log: true,
            dns: true,
            route: true,
            experimental: true,
            testing: true,
            recovery: true,
            inbounds: config
                .inbounds
                .iter()
                .map(|i| TagChange {
                    tag: i.tag.clone(),
                    change: ChangeKind::Added,
                })
                .collect(),
            outbounds: config
                .outbounds
                .iter()
                .map(|o| TagChange {
                    tag: o.tag.clone(),
                    change: ChangeKind::Added,
                })
                .collect(),
            dns_servers: config
                .dns
                .servers
                .iter()
                .map(|s| TagChange {
                    tag: s.tag.clone(),
                    change: ChangeKind::Added,
                })
                .collect(),
            rule_sets: config
                .route
                .rule_set
                .iter()
                .map(|r| TagChange {
                    tag: r.tag.clone(),
                    change: ChangeKind::Added,
                })
                .collect(),
            requires_restart: true,
        }
    }

    pub fn is_empty(&self) -> bool {
        !self.log
            && !self.dns
            && !self.route
            && !self.experimental
            && !self.testing
            && !self.recovery
            && self.inbounds.is_empty()
            && self.outbounds.is_empty()
            && self.dns_servers.is_empty()
            && self.rule_sets.is_empty()
    }

    pub fn summary(&self) -> String {
        if self.is_empty() {
            return "no changes".to_string();
        }
        let mut parts = Vec::new();
        for (name, changed) in [
            ("log", self.log),
            ("dns", self.dns),
            ("route", self.route),
            ("experimental", self.experimental),
            ("testing", self.testing),
            ("recovery", self.recovery),
        ] {
            if changed {
                parts.push(name.to_string());
            }
        }
        for (name, changes) in [
            ("inbounds", &self.inbounds),
            ("outbounds", &self.outbounds),
            ("dns.servers", &self.dns_servers),
            ("rule_sets", &self.rule_sets),
        ] {
            if !changes.is_empty() {
                let desc = changes
                    .iter()
                    .map(|c| format!("{}:{:?}", c.tag, c.change))
                    .collect::<Vec<_>>()
                    .join(",");
                parts.push(format!("{name}[{desc}]"));
            }
        }
        let mut s = parts.join("; ");
        if self.requires_restart {
            s.push_str(" (restart required)");
        }
        s
    }
}

pub fn diff(old: &Config, new: &Config) -> ConfigDiff {
    let mut diff = ConfigDiff {
        log: section_changed(old, new, "log"),
        dns: dns_section_changed(old, new),
        route: section_changed(old, new, "route"),
        experimental: section_changed(old, new, "experimental"),
        testing: section_changed(old, new, "testing"),
        recovery: section_changed(old, new, "recovery"),
        ..Default::default()
    };
    diff.inbounds = tag_diff(
        &tables(old.raw.get("inbounds")),
        &tables(new.raw.get("inbounds")),
    );
    diff.outbounds = tag_diff(
        &tables(old.raw.get("outbounds")),
        &tables(new.raw.get("outbounds")),
    );
    diff.dns_servers = tag_diff(
        &nested_tables(old.raw.get("dns"), "servers"),
        &nested_tables(new.raw.get("dns"), "servers"),
    );
    diff.rule_sets = tag_diff(
        &nested_tables(old.raw.get("route"), "rule_set"),
        &nested_tables(new.raw.get("route"), "rule_set"),
    );
    // The runtime has no component-level reconfiguration: route rules, DNS upstreams/rules,
    // testing/recovery settings and even an updated outbound's server/password/TLS cannot be
    // swapped into the live objects. Reporting "hot applied" for these would be false, so any
    // real change requires a restart.
    diff.requires_restart = !diff.inbounds.is_empty()
        || !diff.outbounds.is_empty()
        || !diff.dns_servers.is_empty()
        || !diff.rule_sets.is_empty()
        || diff.log
        || diff.dns
        || diff.route
        || diff.experimental
        || diff.testing
        || diff.recovery;
    diff
}

fn section_changed(old: &Config, new: &Config, key: &str) -> bool {
    old.raw.get(key).map(canonical) != new.raw.get(key).map(canonical)
}

fn dns_section_changed(old: &Config, new: &Config) -> bool {
    let old_dns = old.raw.get("dns").cloned();
    let new_dns = new.raw.get("dns").cloned();
    match (old_dns, new_dns) {
        (Some(mut a), Some(mut b)) => {
            if let (Value::Table(a), Value::Table(b)) = (&mut a, &mut b) {
                a.remove("servers");
                b.remove("servers");
                return canonical(&Value::Table(a.clone())) != canonical(&Value::Table(b.clone()));
            }
            canonical(&a) != canonical(&b)
        }
        (None, None) => false,
        _ => true,
    }
}

fn canonical(value: &Value) -> String {
    format!("{value:?}")
}

fn tables(value: Option<&Value>) -> Vec<Table> {
    match value {
        Some(Value::Array(items)) => items
            .iter()
            .filter_map(|v| match v {
                Value::Table(t) => Some(t.clone()),
                _ => None,
            })
            .collect(),
        _ => Vec::new(),
    }
}

fn nested_tables(value: Option<&Value>, key: &str) -> Vec<Table> {
    match value {
        Some(Value::Table(t)) => tables(t.get(key)),
        _ => Vec::new(),
    }
}

fn tag_diff(old: &[Table], new: &[Table]) -> Vec<TagChange> {
    let old_map: BTreeMap<String, Table> = old
        .iter()
        .filter_map(|t| {
            t.get("tag")
                .and_then(|v| v.as_str())
                .map(|s| (s.to_string(), t.clone()))
        })
        .collect();
    let new_map: BTreeMap<String, Table> = new
        .iter()
        .filter_map(|t| {
            t.get("tag")
                .and_then(|v| v.as_str())
                .map(|s| (s.to_string(), t.clone()))
        })
        .collect();
    let mut changes = Vec::new();
    for (tag, table) in &new_map {
        match old_map.get(tag) {
            None => changes.push(TagChange {
                tag: tag.clone(),
                change: ChangeKind::Added,
            }),
            Some(old_table) if format!("{old_table:?}") != format!("{table:?}") => {
                changes.push(TagChange {
                    tag: tag.clone(),
                    change: ChangeKind::Updated,
                })
            }
            Some(_) => {}
        }
    }
    for tag in old_map.keys() {
        if !new_map.contains_key(tag) {
            changes.push(TagChange {
                tag: tag.clone(),
                change: ChangeKind::Removed,
            });
        }
    }
    changes
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn diff_detects_inbound_add() {
        let base = r#"
[[inbounds]]
tag = "socks-in"
type = "socks"
listen = "127.0.0.1"
listen_port = 1080

[[outbounds]]
tag = "direct"
type = "direct"
"#;
        let old = Config::parse_str(base).unwrap();
        let new = Config::parse_str(&format!(
            "{base}\n[[inbounds]]\ntag = \"http-in\"\ntype = \"http\"\nlisten_port = 8080\n"
        ))
        .unwrap();
        let d = diff(&old, &new);
        assert_eq!(d.inbounds.len(), 1);
        assert_eq!(d.inbounds[0].tag, "http-in");
        assert_eq!(d.inbounds[0].change, ChangeKind::Added);
        assert!(d.requires_restart);
    }
}
