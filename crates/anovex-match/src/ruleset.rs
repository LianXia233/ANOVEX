//! Compiled rule sets: inline, local files and remote downloads.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use parking_lot::RwLock;
use serde::Deserialize;

use crate::domain::DomainMatcher;
use crate::ip::IpMatcher;
use crate::port::PortSet;
use crate::rule::{CompiledRule, FieldMatcher, Matcher};
use crate::MatchContext;

#[derive(Debug, thiserror::Error)]
pub enum RuleSetError {
    #[error("rule set `{tag}`: {message}")]
    Invalid { tag: String, message: String },
    #[error("rule set `{tag}`: I/O error: {source}")]
    Io {
        tag: String,
        #[source]
        source: std::io::Error,
    },
    #[error("rule set `{tag}`: download failed: {message}")]
    Download { tag: String, message: String },
}

#[derive(Debug, Default, Clone)]
pub struct CompiledRuleSet {
    pub tag: String,
    pub domains: DomainMatcher,
    pub ips: IpMatcher,
    pub(crate) rules: Vec<CompiledRule>,
}

impl CompiledRuleSet {
    pub fn len(&self) -> usize {
        self.rules.len() + self.domains.len() + self.ips.len()
    }

    pub fn is_empty(&self) -> bool {
        self.rules.is_empty() && self.domains.is_empty() && self.ips.is_empty()
    }

    pub fn matches(&self, ctx: &MatchContext<'_>) -> bool {
        if let Some(domain) = ctx.domain {
            if self.domains.matches(domain) {
                return true;
            }
        }
        if let Some(ip) = ctx.dest_ip {
            if self.ips.matches(ip) {
                return true;
            }
        }
        self.rules.iter().any(|r| r.matches(ctx))
    }

    pub fn ip_matcher(&self) -> Option<&IpMatcher> {
        if self.ips.is_empty() {
            None
        } else {
            Some(&self.ips)
        }
    }

    pub fn domain_matcher(&self) -> Option<&DomainMatcher> {
        if self.domains.is_empty() {
            None
        } else {
            Some(&self.domains)
        }
    }
}

/// Thread-safe registry of rule sets, hot-swappable during reloads.
#[derive(Debug, Default)]
pub struct RuleSetTable {
    inner: RwLock<HashMap<String, Arc<CompiledRuleSet>>>,
}

impl RuleSetTable {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&self, set: Arc<CompiledRuleSet>) {
        self.inner.write().insert(set.tag.clone(), set);
    }

    pub fn remove(&self, tag: &str) {
        self.inner.write().remove(tag);
    }

    pub fn get(&self, tag: &str) -> Option<Arc<CompiledRuleSet>> {
        self.inner.read().get(tag).cloned()
    }

    pub fn tags(&self) -> Vec<String> {
        self.inner.read().keys().cloned().collect()
    }

    pub fn len(&self) -> usize {
        self.inner.read().len()
    }

    pub fn is_empty(&self) -> bool {
        self.inner.read().is_empty()
    }
}

/// Rule set source JSON (sing-box "source" format): `{ "version": N, "rules": [...] }`.
#[derive(Debug, Deserialize)]
struct SourceFile {
    #[serde(default)]
    version: Option<u32>,
    #[serde(default)]
    rules: Vec<SourceRule>,
}

#[derive(Debug, Default, Deserialize)]
struct SourceRule {
    #[serde(default)]
    domain: Option<Vec<String>>,
    #[serde(default)]
    domain_suffix: Option<Vec<String>>,
    #[serde(default)]
    domain_keyword: Option<Vec<String>>,
    #[serde(default)]
    domain_regex: Option<Vec<String>>,
    #[serde(default)]
    ip_cidr: Option<Vec<String>>,
    #[serde(default)]
    source_ip_cidr: Option<Vec<String>>,
    #[serde(default)]
    port: Option<Vec<u16>>,
    #[serde(default)]
    port_range: Option<Vec<String>>,
    #[serde(default)]
    source_port: Option<Vec<u16>>,
    #[serde(default)]
    source_port_range: Option<Vec<String>>,
    #[serde(default)]
    inbound: Option<Vec<String>>,
    #[serde(default)]
    network: Option<Vec<String>>,
    #[serde(default)]
    protocol: Option<Vec<String>>,
    #[serde(default)]
    process_name: Option<Vec<String>>,
    #[serde(default)]
    process_path: Option<Vec<String>>,
}

pub fn parse_source(tag: &str, text: &str) -> Result<CompiledRuleSet, RuleSetError> {
    let file: SourceFile = serde_json::from_str(text).map_err(|e| RuleSetError::Invalid {
        tag: tag.to_string(),
        message: format!("invalid source rule set JSON: {e}"),
    })?;
    if let Some(version) = file.version {
        if !(1..=5).contains(&version) {
            return Err(RuleSetError::Invalid {
                tag: tag.to_string(),
                message: format!("unsupported rule set version {version}"),
            });
        }
    }
    let (domains, ips) = aggregate(&file.rules).map_err(|e| RuleSetError::Invalid {
        tag: tag.to_string(),
        message: e,
    })?;
    let mut rules = Vec::with_capacity(file.rules.len());
    for (idx, entry) in file.rules.iter().enumerate() {
        rules.push(build_rule(entry, idx).map_err(|e| RuleSetError::Invalid {
            tag: tag.to_string(),
            message: e,
        })?);
    }
    Ok(CompiledRuleSet {
        tag: tag.to_string(),
        domains,
        ips,
        rules,
    })
}

fn aggregate(entries: &[SourceRule]) -> Result<(DomainMatcher, IpMatcher), String> {
    let mut exact = Vec::new();
    let mut suffix = Vec::new();
    let mut keyword = Vec::new();
    let mut regex = Vec::new();
    let mut cidrs = Vec::new();
    for entry in entries {
        exact.extend(entry.domain.clone().unwrap_or_default());
        suffix.extend(entry.domain_suffix.clone().unwrap_or_default());
        keyword.extend(entry.domain_keyword.clone().unwrap_or_default());
        regex.extend(entry.domain_regex.clone().unwrap_or_default());
        cidrs.extend(entry.ip_cidr.clone().unwrap_or_default());
    }
    Ok((
        DomainMatcher::build(&exact, &suffix, &keyword, &regex)?,
        IpMatcher::build(&cidrs)?,
    ))
}

fn build_rule(entry: &SourceRule, index: usize) -> Result<CompiledRule, String> {
    let domains = DomainMatcher::build(
        entry.domain.as_deref().unwrap_or_default(),
        entry.domain_suffix.as_deref().unwrap_or_default(),
        entry.domain_keyword.as_deref().unwrap_or_default(),
        entry.domain_regex.as_deref().unwrap_or_default(),
    )?;
    let ip_cidr = IpMatcher::build(entry.ip_cidr.as_deref().unwrap_or_default())?;
    let source_ip_cidr = IpMatcher::build(entry.source_ip_cidr.as_deref().unwrap_or_default())?;
    let ports = PortSet::build(
        entry.port.as_deref().unwrap_or_default(),
        entry.port_range.as_deref().unwrap_or_default(),
    )?;
    let source_ports = PortSet::build(
        entry.source_port.as_deref().unwrap_or_default(),
        entry.source_port_range.as_deref().unwrap_or_default(),
    )?;
    let has_condition = !domains.is_empty()
        || !ip_cidr.is_empty()
        || !source_ip_cidr.is_empty()
        || !ports.is_empty()
        || !source_ports.is_empty()
        || entry.inbound.is_some()
        || entry.network.is_some()
        || entry.protocol.is_some()
        || entry.process_name.is_some()
        || entry.process_path.is_some();
    Ok(CompiledRule {
        matcher: Matcher::Fields(Box::new(FieldMatcher {
            domains,
            ip_cidr,
            source_ip_cidr,
            ports,
            source_ports,
            inbounds: entry
                .inbound
                .as_deref()
                .map(|v| v.iter().cloned().collect()),
            networks: entry.network.clone(),
            protocols: entry.protocol.clone(),
            process_names: entry
                .process_name
                .as_deref()
                .map(|v| v.iter().cloned().collect()),
            process_paths: entry
                .process_path
                .as_deref()
                .map(|v| v.iter().cloned().collect()),
            has_condition,
            ..Default::default()
        })),
        invert: false,
        action: crate::rule::RuleAction::NoAction,
        index,
    })
}

/// Loads rule sets from configuration, with an on-disk cache for remote sets.
pub struct RuleSetLoader {
    client: reqwest::Client,
    cache_dir: PathBuf,
}

impl RuleSetLoader {
    pub fn new(client: reqwest::Client, cache_dir: impl Into<PathBuf>) -> Self {
        Self {
            client,
            cache_dir: cache_dir.into(),
        }
    }

    pub async fn load(
        &self,
        opt: &anovex_option::route::RuleSetOptions,
    ) -> Result<CompiledRuleSet, RuleSetError> {
        use anovex_option::route::{FORMAT_BINARY, RULESET_INLINE, RULESET_LOCAL, RULESET_REMOTE};
        let tag = opt.tag.as_str();
        let set_type = if opt.set_type.is_empty() {
            RULESET_INLINE
        } else {
            opt.set_type.as_str()
        };
        match set_type {
            RULESET_INLINE => {
                let rules = opt.rules.as_deref().unwrap_or_default();
                crate::compile_rule_set(tag, rules, RuleSetLoader::empty_store())
            }
            RULESET_LOCAL => {
                let path = opt.path.as_ref().ok_or_else(|| RuleSetError::Invalid {
                    tag: tag.into(),
                    message: "local rule set requires `path`".into(),
                })?;
                let bytes = tokio::fs::read(path)
                    .await
                    .map_err(|source| RuleSetError::Io {
                        tag: tag.into(),
                        source,
                    })?;
                if opt.effective_format() == FORMAT_BINARY {
                    return crate::srs::parse_srs(tag, &bytes);
                }
                let text = String::from_utf8(bytes).map_err(|e| RuleSetError::Invalid {
                    tag: tag.into(),
                    message: format!("rule set is not valid UTF-8: {e}"),
                })?;
                parse_source(tag, &text)
            }
            RULESET_REMOTE => {
                let url = opt.url.as_ref().ok_or_else(|| RuleSetError::Invalid {
                    tag: tag.into(),
                    message: "remote rule set requires `url`".into(),
                })?;
                let binary = opt.effective_format() == FORMAT_BINARY;
                let cache_path = self.cache_path(tag, binary);
                let downloaded = self.download(url).await;
                match downloaded {
                    Ok(bytes) => {
                        if let Err(e) = self.write_cache(&cache_path, &bytes).await {
                            tracing::warn!(tag, error = %e, "failed to write rule set cache");
                        }
                        self.parse_bytes(tag, &bytes, binary)
                    }
                    Err(e) => match tokio::fs::read(&cache_path).await {
                        Ok(bytes) => {
                            tracing::warn!(tag, url, error = %e, "download failed, using cached rule set");
                            self.parse_bytes(tag, &bytes, binary)
                        }
                        Err(_) => Err(e),
                    },
                }
            }
            other => Err(RuleSetError::Invalid {
                tag: tag.into(),
                message: format!("unknown rule set type `{other}`"),
            }),
        }
    }

    fn empty_store() -> &'static RuleSetTable {
        static EMPTY: std::sync::OnceLock<RuleSetTable> = std::sync::OnceLock::new();
        EMPTY.get_or_init(RuleSetTable::new)
    }

    fn parse_bytes(
        &self,
        tag: &str,
        bytes: &[u8],
        binary: bool,
    ) -> Result<CompiledRuleSet, RuleSetError> {
        if binary {
            return crate::srs::parse_srs(tag, bytes);
        }
        let text = std::str::from_utf8(bytes).map_err(|e| RuleSetError::Invalid {
            tag: tag.into(),
            message: format!("rule set is not valid UTF-8: {e}"),
        })?;
        parse_source(tag, text)
    }

    fn cache_path(&self, tag: &str, binary: bool) -> PathBuf {
        let safe: String = tag
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        let ext = if binary { "srs" } else { "json" };
        self.cache_dir.join(format!("{safe}.{ext}"))
    }

    async fn download(&self, url: &str) -> Result<Vec<u8>, RuleSetError> {
        let response = self
            .client
            .get(url)
            .timeout(std::time::Duration::from_secs(30))
            .send()
            .await
            .map_err(|e| RuleSetError::Download {
                tag: url.to_string(),
                message: e.to_string(),
            })?;
        if !response.status().is_success() {
            return Err(RuleSetError::Download {
                tag: url.to_string(),
                message: format!("HTTP {}", response.status()),
            });
        }
        let bytes = response.bytes().await.map_err(|e| RuleSetError::Download {
            tag: url.to_string(),
            message: e.to_string(),
        })?;
        Ok(bytes.to_vec())
    }

    async fn write_cache(&self, path: &Path, bytes: &[u8]) -> std::io::Result<()> {
        if let Some(parent) = path.parent() {
            tokio::fs::create_dir_all(parent).await?;
        }
        let tmp = path.with_extension("tmp");
        tokio::fs::write(&tmp, bytes).await?;
        tokio::fs::rename(&tmp, path).await
    }
}
