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

/// Parses a Mihomo/Clash rule-provider (`yaml` with `payload:` or plain `text` lines) into a
/// compiled rule set according to `behavior` (`domain` | `ipcidr` | `classical`).
pub fn parse_mihomo_provider(
    tag: &str,
    text: &str,
    format: &str,
    behavior: Option<&str>,
) -> Result<CompiledRuleSet, RuleSetError> {
    use anovex_option::route::{BEHAVIOR_CLASSICAL, BEHAVIOR_DOMAIN, BEHAVIOR_IPCIDR, FORMAT_YAML};

    let entries: Vec<String> = if format == FORMAT_YAML {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum YamlProvider {
            Map { payload: Vec<String> },
            List(Vec<String>),
        }
        match serde_yaml::from_str::<YamlProvider>(text) {
            Ok(YamlProvider::Map { payload }) => payload,
            Ok(YamlProvider::List(items)) => items,
            Err(e) => {
                return Err(RuleSetError::Invalid {
                    tag: tag.to_string(),
                    message: format!("invalid Mihomo YAML rule provider: {e}"),
                })
            }
        }
    } else {
        text.lines()
            .map(|line| {
                let trimmed = line.trim();
                let no_comment = trimmed.split('#').next().unwrap_or("").trim();
                no_comment
                    .trim_matches(|c| c == '\'' || c == '"')
                    .to_string()
            })
            .filter(|s| !s.is_empty())
            .collect()
    };

    let mut source_rules = Vec::new();
    let behavior = behavior.unwrap_or(BEHAVIOR_CLASSICAL);
    match behavior {
        BEHAVIOR_DOMAIN => {
            let mut exact = Vec::new();
            let mut suffix = Vec::new();
            for raw in entries {
                let item = raw.trim();
                if item.is_empty() {
                    continue;
                }
                if let Some(rest) = item.strip_prefix("+.").or_else(|| item.strip_prefix('.')) {
                    if !rest.is_empty() {
                        suffix.push(rest.to_string());
                    }
                } else {
                    exact.push(item.to_string());
                }
            }
            if !exact.is_empty() || !suffix.is_empty() {
                source_rules.push(SourceRule {
                    domain: (!exact.is_empty()).then_some(exact),
                    domain_suffix: (!suffix.is_empty()).then_some(suffix),
                    ..Default::default()
                });
            }
        }
        BEHAVIOR_IPCIDR => {
            let cidrs: Vec<String> = entries
                .into_iter()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
            if !cidrs.is_empty() {
                source_rules.push(SourceRule {
                    ip_cidr: Some(cidrs),
                    ..Default::default()
                });
            }
        }
        BEHAVIOR_CLASSICAL => {
            for raw in entries {
                if let Some(rule) = parse_classical_provider_entry(&raw) {
                    source_rules.push(rule);
                }
            }
        }
        other => {
            return Err(RuleSetError::Invalid {
                tag: tag.to_string(),
                message: format!("unknown Mihomo rule-provider behavior `{other}`"),
            })
        }
    }

    let (domains, ips) = aggregate(&source_rules).map_err(|e| RuleSetError::Invalid {
        tag: tag.to_string(),
        message: e,
    })?;
    let mut rules = Vec::with_capacity(source_rules.len());
    for (idx, entry) in source_rules.iter().enumerate() {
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

fn parse_classical_provider_entry(raw: &str) -> Option<SourceRule> {
    let parts: Vec<&str> = raw.split(',').map(str::trim).collect();
    let kind = parts.first()?.to_ascii_uppercase();
    let value = (*parts.get(1)?).to_string();
    if value.is_empty() {
        return None;
    }
    let mut rule = SourceRule::default();
    match kind.as_str() {
        "DOMAIN" => rule.domain = Some(vec![value]),
        "DOMAIN-SUFFIX" => rule.domain_suffix = Some(vec![value]),
        "DOMAIN-KEYWORD" => rule.domain_keyword = Some(vec![value]),
        "DOMAIN-REGEX" => rule.domain_regex = Some(vec![value]),
        "IP-CIDR" | "IP-CIDR6" | "IP-SUFFIX" => rule.ip_cidr = Some(vec![value]),
        "SRC-IP-CIDR" | "SRC-IP-CIDR6" => rule.source_ip_cidr = Some(vec![value]),
        "DST-PORT" => rule.port = value.parse::<u16>().ok().map(|p| vec![p]),
        "SRC-PORT" => rule.source_port = value.parse::<u16>().ok().map(|p| vec![p]),
        "NETWORK" => rule.network = Some(vec![value.to_ascii_lowercase()]),
        "PROCESS-NAME" => rule.process_name = Some(vec![value]),
        "PROCESS-PATH" => rule.process_path = Some(vec![value]),
        _ => return None,
    }
    Some(rule)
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

/// Result of a remote rule set fetch.
enum Download {
    Fresh {
        bytes: Vec<u8>,
        etag: Option<String>,
        last_modified: Option<String>,
    },
    NotModified,
}

/// Validators cached next to the rule set body so the next fetch can be conditional.
struct CacheMeta {
    etag: Option<String>,
    last_modified: Option<String>,
}

impl CacheMeta {
    async fn read(path: &Path) -> Option<Self> {
        let text = tokio::fs::read_to_string(path).await.ok()?;
        let mut meta = CacheMeta {
            etag: None,
            last_modified: None,
        };
        for line in text.lines() {
            if let Some(value) = line.strip_prefix("etag=") {
                meta.etag = Some(value.to_string());
            } else if let Some(value) = line.strip_prefix("last_modified=") {
                meta.last_modified = Some(value.to_string());
            }
        }
        if meta.etag.is_none() && meta.last_modified.is_none() {
            return None;
        }
        Some(meta)
    }

    async fn write(&self, path: &Path) {
        let mut text = String::new();
        if let Some(etag) = self.etag.as_deref() {
            text.push_str(&format!("etag={etag}\n"));
        }
        if let Some(last_modified) = self.last_modified.as_deref() {
            text.push_str(&format!("last_modified={last_modified}\n"));
        }
        if text.is_empty() {
            return;
        }
        if let Some(parent) = path.parent() {
            let _ = tokio::fs::create_dir_all(parent).await;
        }
        if let Err(e) = tokio::fs::write(path, text).await {
            tracing::warn!(path = %path.display(), error = %e, "failed to write rule set cache metadata");
        }
    }
}

/// Sidecar path holding the validators for `cache_path`.
fn meta_path(cache_path: &Path) -> PathBuf {
    let mut name = cache_path
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| "ruleset".to_string());
    name.push_str(".meta");
    cache_path.with_file_name(name)
}

/// Loads rule sets from configuration, with an on-disk cache for remote sets.
#[derive(Clone)]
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
        use anovex_option::route::{RULESET_INLINE, RULESET_LOCAL, RULESET_REMOTE};
        let tag = opt.tag.as_str();
        let format = opt.effective_format();
        let behavior = opt.behavior.as_deref();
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
                self.parse_bytes(tag, &bytes, format, behavior).await
            }
            RULESET_REMOTE => {
                let url = opt.url.as_ref().ok_or_else(|| RuleSetError::Invalid {
                    tag: tag.into(),
                    message: "remote rule set requires `url`".into(),
                })?;
                let cache_path = self.cache_path(tag, format);
                let meta = CacheMeta::read(&meta_path(&cache_path)).await;
                let downloaded = self.download(url, &cache_path, meta.as_ref()).await;
                match downloaded {
                    Ok(Download::Fresh {
                        bytes,
                        etag,
                        last_modified,
                    }) => {
                        if let Err(e) = self.write_cache(&cache_path, &bytes).await {
                            tracing::warn!(tag, error = %e, "failed to write rule set cache");
                        }
                        CacheMeta {
                            etag,
                            last_modified,
                        }
                        .write(&meta_path(&cache_path))
                        .await;
                        self.parse_bytes(tag, &bytes, format, behavior).await
                    }
                    Ok(Download::NotModified) => match tokio::fs::read(&cache_path).await {
                        Ok(bytes) => {
                            tracing::debug!(tag, url, "rule set not modified, cache is current");
                            self.parse_bytes(tag, &bytes, format, behavior).await
                        }
                        // A 304 without a usable cache means our validator no longer matches
                        // the file on disk: refetch unconditionally.
                        Err(_) => match self.download(url, &cache_path, None).await {
                            Ok(Download::Fresh {
                                bytes,
                                etag,
                                last_modified,
                            }) => {
                                if let Err(e) = self.write_cache(&cache_path, &bytes).await {
                                    tracing::warn!(tag, error = %e, "failed to write rule set cache");
                                }
                                CacheMeta {
                                    etag,
                                    last_modified,
                                }
                                .write(&meta_path(&cache_path))
                                .await;
                                self.parse_bytes(tag, &bytes, format, behavior).await
                            }
                            Ok(Download::NotModified) | Err(_) => Err(RuleSetError::Download {
                                tag: url.to_string(),
                                message: "cache missing after 304".into(),
                            }),
                        },
                    },
                    Err(e) => match tokio::fs::read(&cache_path).await {
                        Ok(bytes) => {
                            tracing::warn!(tag, url, error = %e, "download failed, using cached rule set");
                            self.parse_bytes(tag, &bytes, format, behavior).await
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

    /// Parses the rule set payload on a blocking worker thread: SRS/YAML/source parsing is
    /// CPU-bound and used to run inline on the async runtime, stalling every other task
    /// (including in-flight proxy connections) while a large set was decoded.
    async fn parse_bytes(
        &self,
        tag: &str,
        bytes: &[u8],
        format: &str,
        behavior: Option<&str>,
    ) -> Result<CompiledRuleSet, RuleSetError> {
        let tag = tag.to_string();
        let bytes = bytes.to_vec();
        let format = format.to_string();
        let behavior = behavior.map(str::to_string);
        tokio::task::spawn_blocking(move || {
            Self::parse_bytes_sync(&tag, &bytes, &format, behavior.as_deref())
        })
        .await
        .map_err(|e| RuleSetError::Invalid {
            tag: "rule_set".into(),
            message: format!("rule set parser task failed: {e}"),
        })?
    }

    fn parse_bytes_sync(
        tag: &str,
        bytes: &[u8],
        format: &str,
        behavior: Option<&str>,
    ) -> Result<CompiledRuleSet, RuleSetError> {
        use anovex_option::route::{FORMAT_BINARY, FORMAT_TEXT, FORMAT_YAML};
        if format == FORMAT_BINARY {
            return crate::srs::parse_srs(tag, bytes);
        }
        let text = std::str::from_utf8(bytes).map_err(|e| RuleSetError::Invalid {
            tag: tag.into(),
            message: format!("rule set is not valid UTF-8: {e}"),
        })?;
        match format {
            FORMAT_YAML | FORMAT_TEXT => parse_mihomo_provider(tag, text, format, behavior),
            _ => parse_source(tag, text),
        }
    }

    fn cache_path(&self, tag: &str, format: &str) -> PathBuf {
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
        let ext = match format {
            "binary" => "srs",
            "yaml" => "yaml",
            "text" => "txt",
            _ => "json",
        };
        self.cache_dir.join(format!("{safe}.{ext}"))
    }

    /// Fetches a remote rule set, using `If-None-Match`/`If-Modified-Since` when a cached copy
    /// and its validators are present so unchanged sets cost a 304 instead of a full body.
    async fn download(
        &self,
        url: &str,
        cache_path: &Path,
        meta: Option<&CacheMeta>,
    ) -> Result<Download, RuleSetError> {
        let mut request = self
            .client
            .get(url)
            .timeout(std::time::Duration::from_secs(30));
        // Only send validators when the cache they describe still exists.
        if let Some(meta) = meta {
            if tokio::fs::metadata(cache_path).await.is_ok() {
                if let Some(etag) = meta.etag.as_deref() {
                    request = request.header(reqwest::header::IF_NONE_MATCH, etag);
                }
                if let Some(last_modified) = meta.last_modified.as_deref() {
                    request = request.header(reqwest::header::IF_MODIFIED_SINCE, last_modified);
                }
            }
        }
        let response = request.send().await.map_err(|e| RuleSetError::Download {
            tag: url.to_string(),
            message: e.to_string(),
        })?;
        if response.status() == reqwest::StatusCode::NOT_MODIFIED {
            return Ok(Download::NotModified);
        }
        if !response.status().is_success() {
            return Err(RuleSetError::Download {
                tag: url.to_string(),
                message: format!("HTTP {}", response.status()),
            });
        }
        let etag = response
            .headers()
            .get(reqwest::header::ETAG)
            .and_then(|value| value.to_str().ok())
            .map(str::to_string);
        let last_modified = response
            .headers()
            .get(reqwest::header::LAST_MODIFIED)
            .and_then(|value| value.to_str().ok())
            .map(str::to_string);
        let bytes = response.bytes().await.map_err(|e| RuleSetError::Download {
            tag: url.to_string(),
            message: e.to_string(),
        })?;
        Ok(Download::Fresh {
            bytes: bytes.to_vec(),
            etag,
            last_modified,
        })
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mihomo_yaml_and_text_providers_compile_and_match() {
        let yaml_domain = "payload:\n  - '+.ads.example'\n  - 'exact.example'\n";
        let set = parse_mihomo_provider("ads", yaml_domain, "yaml", Some("domain"))
            .expect("yaml domain provider");
        assert!(set.matches(&MatchContext {
            domain: Some("sub.ads.example"),
            ..Default::default()
        }));
        assert!(set.matches(&MatchContext {
            domain: Some("exact.example"),
            ..Default::default()
        }));
        assert!(!set.matches(&MatchContext {
            domain: Some("clean.example"),
            ..Default::default()
        }));

        let text_ipcidr = "# comment\n192.168.0.0/16\n10.0.0.0/8\n";
        let ip_set = parse_mihomo_provider("lan", text_ipcidr, "text", Some("ipcidr"))
            .expect("text ipcidr provider");
        assert!(ip_set.matches(&MatchContext {
            dest_ip: Some("192.168.1.10".parse().unwrap()),
            ..Default::default()
        }));
        assert!(!ip_set.matches(&MatchContext {
            dest_ip: Some("1.1.1.1".parse().unwrap()),
            ..Default::default()
        }));

        let yaml_classical = "payload:\n  - DOMAIN-SUFFIX,google.com\n  - DST-PORT,443\n";
        let cls_set = parse_mihomo_provider("cls", yaml_classical, "yaml", Some("classical"))
            .expect("yaml classical provider");
        assert!(cls_set.matches(&MatchContext {
            domain: Some("mail.google.com"),
            ..Default::default()
        }));
        assert!(cls_set.matches(&MatchContext {
            dest_port: Some(443),
            ..Default::default()
        }));
    }
}

#[cfg(test)]
mod remote_cache_tests {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use super::*;

    /// Minimal HTTP/1.1 origin that answers 200 with an ETag on the first hit and 304 whenever
    /// the client sends the matching `If-None-Match`.
    async fn origin(body: &'static str) -> (String, Arc<AtomicUsize>, Arc<AtomicUsize>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let requests = Arc::new(AtomicUsize::new(0));
        let conditional = Arc::new(AtomicUsize::new(0));
        let counter = requests.clone();
        let conditional_counter = conditional.clone();
        tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = listener.accept().await else {
                    break;
                };
                let counter = counter.clone();
                let conditional_counter = conditional_counter.clone();
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 4096];
                    let n = socket.read(&mut buf).await.unwrap_or(0);
                    let request = String::from_utf8_lossy(&buf[..n]).to_ascii_lowercase();
                    counter.fetch_add(1, Ordering::SeqCst);
                    let if_none_match = request
                        .lines()
                        .find(|line| line.starts_with("if-none-match:"))
                        .map(|line| line["if-none-match:".len()..].trim().to_string());
                    if if_none_match.as_deref() == Some("\"v1\"") {
                        conditional_counter.fetch_add(1, Ordering::SeqCst);
                        let _ = socket
                            .write_all(
                                b"HTTP/1.1 304 Not Modified\r\nETag: \"v1\"\r\nConnection: close\r\n\r\n",
                            )
                            .await;
                    } else {
                        let response = format!(
                            "HTTP/1.1 200 OK\r\nETag: \"v1\"\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = socket.write_all(response.as_bytes()).await;
                    }
                    let _ = socket.shutdown().await;
                });
            }
        });
        (format!("http://{addr}/rules.yaml"), requests, conditional)
    }

    fn remote_opt(url: &str) -> anovex_option::route::RuleSetOptions {
        anovex_option::route::RuleSetOptions {
            tag: "ads".into(),
            set_type: "remote".into(),
            format: Some("yaml".into()),
            behavior: Some("domain".into()),
            url: Some(url.to_string()),
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn second_load_is_conditional_and_reuses_cache() {
        let (url, requests, conditional) = origin("payload:\n  - '+.ads.example'\n").await;
        let dir = std::env::temp_dir().join(format!(
            "anovex-ruleset-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let loader = RuleSetLoader::new(reqwest::Client::new(), &dir);
        let opt = remote_opt(&url);

        let first = loader.load(&opt).await.expect("first load");
        assert!(first.matches(&MatchContext {
            domain: Some("x.ads.example"),
            ..Default::default()
        }));
        assert_eq!(requests.load(Ordering::SeqCst), 1);

        let second = loader.load(&opt).await.expect("second load");
        assert!(!second.matches(&MatchContext {
            domain: Some("y.example"),
            ..Default::default()
        }));
        assert_eq!(requests.load(Ordering::SeqCst), 2, "second load refetches");
        assert_eq!(
            conditional.load(Ordering::SeqCst),
            1,
            "second load must be conditional"
        );

        // A validator mismatch (cache deleted between runs) still yields a usable set.
        tokio::fs::remove_dir_all(&dir).await.ok();
        let third = loader.load(&opt).await.expect("third load");
        assert!(third.matches(&MatchContext {
            domain: Some("ads.example"),
            ..Default::default()
        }));
        let _ = tokio::fs::remove_dir_all(&dir).await;
    }
}
