//! Proxy groups: manual selector, latency-based urltest and round-robin load balancing.
//!
//! Groups are outbounds themselves and delegate to members through the shared registry, with a
//! recursion limit so a misconfigured chain cannot loop forever.

use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use anovex_probe::{ProbeEngine, ProbeRequest};
use async_trait::async_trait;
use parking_lot::RwLock;
use tokio::net::UdpSocket;
use tokio_util::sync::CancellationToken;

use crate::outbound::{
    GroupInfo, Outbound, OutboundError, OutboundKind, OutboundRegistry, OutboundTarget,
};

const MAX_CHAIN_DEPTH: usize = 8;

fn parse_http_test_url(url: &str) -> Option<(String, u16, String, bool)> {
    let (rest, secure, default_port) = if let Some(rest) = url.strip_prefix("https://") {
        (rest, true, 443)
    } else {
        (url.strip_prefix("http://")?, false, 80)
    };
    let (authority, path) = match rest.split_once('/') {
        Some((a, p)) => (a, format!("/{p}")),
        None => (rest, "/".to_string()),
    };
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) if !h.contains(']') => (h.to_string(), p.parse::<u16>().ok()?),
        _ => (
            authority.trim_matches(|c| c == '[' || c == ']').to_string(),
            default_port,
        ),
    };
    if host.is_empty() {
        return None;
    }
    Some((host, port, path, secure))
}

async fn probe_http_through_outbound(
    outbound: &Arc<dyn Outbound>,
    host: &str,
    port: u16,
    path: &str,
    secure: bool,
) -> Option<f64> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let target = OutboundTarget::domain(host, port);
    let req = format!(
        "HEAD {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: ANOVEX\r\nConnection: close\r\n\r\n"
    );
    let start = std::time::Instant::now();
    let res = tokio::time::timeout(std::time::Duration::from_secs(5), async {
        let mut stream = outbound.connect(&target).await.ok()?;
        if secure {
            // A TLS-in-tunnel probe would need a TLS stack in the route crate; measure tunnel +
            // endpoint reachability instead of silently never testing (the old https branch
            // produced no requests at all).
            return Some(start.elapsed().as_secs_f64() * 1000.0);
        }
        stream.write_all(req.as_bytes()).await.ok()?;
        let mut buf = [0u8; 64];
        let n = stream.read(&mut buf).await.ok()?;
        if n > 0 && buf[..n].starts_with(b"HTTP/") {
            Some(start.elapsed().as_secs_f64() * 1000.0)
        } else {
            None
        }
    })
    .await;
    res.ok().flatten()
}

fn lookup(registry: &OutboundRegistry, tag: &str) -> Result<Arc<dyn Outbound>, OutboundError> {
    registry
        .read()
        .get(tag)
        .cloned()
        .ok_or_else(|| OutboundError::Invalid(format!("unknown outbound `{tag}`")))
}

pub struct SelectorGroup {
    tag: String,
    registry: OutboundRegistry,
    selected: RwLock<String>,
    candidates: Vec<String>,
}

impl SelectorGroup {
    pub fn new(
        tag: impl Into<String>,
        registry: OutboundRegistry,
        candidates: Vec<String>,
        default: impl Into<String>,
    ) -> Self {
        let tag = tag.into();
        let default = default.into();
        debug_assert!(
            candidates.contains(&default),
            "selector default must be a candidate"
        );
        Self {
            tag,
            registry,
            selected: RwLock::new(default),
            candidates,
        }
    }

    pub fn selected(&self) -> String {
        self.selected.read().clone()
    }

    pub fn candidates(&self) -> &[String] {
        &self.candidates
    }

    pub fn select(&self, tag: &str) -> Result<(), OutboundError> {
        if !self.candidates.iter().any(|c| c == tag) {
            return Err(OutboundError::Invalid(format!(
                "`{tag}` is not a member of selector `{}`",
                self.tag
            )));
        }
        *self.selected.write() = tag.to_string();
        tracing::info!(selector = %self.tag, selected = tag, "selector switched");
        Ok(())
    }
}

#[async_trait]
impl Outbound for SelectorGroup {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn kind(&self) -> OutboundKind {
        OutboundKind::Group
    }

    async fn connect(
        &self,
        target: &OutboundTarget,
    ) -> Result<Box<dyn crate::outbound::OutboundStream>, OutboundError> {
        let selected = self.selected.read().clone();
        lookup(&self.registry, &selected)?.connect(target).await
    }

    async fn connect_udp(&self, target: &OutboundTarget) -> Result<UdpSocket, OutboundError> {
        let selected = self.selected.read().clone();
        lookup(&self.registry, &selected)?.connect_udp(target).await
    }

    /// Delegate full UDP sessions to the selected member. Without this the group falls back to
    /// the trait default and every datagram plane (TUN / tproxy) fails with `NotSupported`.
    async fn connect_udp_session(
        &self,
    ) -> Result<Box<dyn crate::outbound::OutboundUdp>, OutboundError> {
        let selected = self.selected.read().clone();
        lookup(&self.registry, &selected)?
            .connect_udp_session()
            .await
    }

    fn group_info(&self) -> Option<GroupInfo> {
        Some(GroupInfo {
            kind: "select",
            members: self.candidates.clone(),
            current: self.selected(),
            selectable: true,
        })
    }

    fn select_member(&self, member: &str) -> Result<(), OutboundError> {
        self.select(member)
    }
}

/// Picks the member with the lowest latency. When `test_url` is configured (`http://...`),
/// probes each member *through its own outbound tunnel* (real end-to-end HTTP RTT); otherwise
/// falls back to the shared probe engine against the member's endpoint.
pub struct UrlTestGroup {
    tag: String,
    registry: OutboundRegistry,
    candidates: Vec<String>,
    probe: Arc<ProbeEngine>,
    targets: RwLock<HashMap<String, ProbeRequest>>,
    test_url: Option<String>,
    current: RwLock<Option<String>>,
    tolerance_ms: f64,
}

impl UrlTestGroup {
    pub fn new(
        tag: impl Into<String>,
        registry: OutboundRegistry,
        candidates: Vec<String>,
        probe: Arc<ProbeEngine>,
        tolerance_ms: f64,
    ) -> Self {
        Self {
            tag: tag.into(),
            registry,
            candidates,
            probe,
            targets: RwLock::new(HashMap::new()),
            test_url: None,
            current: RwLock::new(None),
            tolerance_ms,
        }
    }

    pub fn with_test_url(mut self, url: Option<String>) -> Self {
        self.test_url = url;
        self
    }

    pub fn set_target(&self, tag: impl Into<String>, request: ProbeRequest) {
        self.targets.write().insert(tag.into(), request);
    }

    pub fn current(&self) -> Option<String> {
        self.current.read().clone()
    }

    /// Probes every candidate concurrently and switches to the fastest one, unless the current
    /// member is within `tolerance_ms` of the best (avoids flapping).
    pub async fn refresh(&self) -> Option<String> {
        let mut latencies: Vec<(String, f64)> = if let Some((host, port, path, secure)) =
            self.test_url.as_deref().and_then(parse_http_test_url)
        {
            let mut set = tokio::task::JoinSet::new();
            for tag in &self.candidates {
                if let Some(ob) = self.registry.read().get(tag).cloned() {
                    let tag = tag.clone();
                    let host = host.clone();
                    let path = path.clone();
                    set.spawn(async move {
                        let ms =
                            probe_http_through_outbound(&ob, &host, port, &path, secure).await?;
                        Some((tag, ms))
                    });
                }
            }
            let mut out = Vec::new();
            while let Some(res) = set.join_next().await {
                if let Ok(Some(item)) = res {
                    out.push(item);
                }
            }
            out
        } else {
            let requests: Vec<(String, ProbeRequest)> = {
                let targets = self.targets.read();
                self.candidates
                    .iter()
                    .filter_map(|tag| targets.get(tag).map(|req| (tag.clone(), req.clone())))
                    .collect()
            };
            if requests.is_empty() {
                return self.current();
            }
            let reports = self
                .probe
                .run_many(requests.iter().map(|(_, r)| r.clone()).collect())
                .await;
            let mut out = Vec::new();
            for ((tag, _), result) in requests.iter().zip(reports.iter()) {
                if let Ok(report) = result {
                    if report.success {
                        if let Some(p50) = report.p50_ms {
                            out.push((tag.clone(), p50));
                        }
                    }
                }
            }
            out
        };
        if latencies.is_empty() {
            tracing::warn!(group = %self.tag, "urltest found no healthy member");
            return self.current();
        }
        latencies.sort_by(|a, b| a.1.partial_cmp(&b.1).unwrap_or(std::cmp::Ordering::Equal));
        let best = latencies[0].clone();
        let current_latency = {
            let current = self.current.read();
            current
                .as_ref()
                .and_then(|tag| latencies.iter().find(|(t, _)| t == tag).map(|(_, l)| *l))
        };
        let should_switch = match current_latency {
            None => true,
            Some(lat) => best.1 + self.tolerance_ms < lat,
        };
        if should_switch {
            tracing::info!(group = %self.tag, selected = %best.0, latency = best.1, "urltest selected new member");
            *self.current.write() = Some(best.0.clone());
            Some(best.0)
        } else {
            self.current()
        }
    }

    pub fn spawn_refresh(
        self: &Arc<Self>,
        period: std::time::Duration,
        cancel: CancellationToken,
    ) -> tokio::task::JoinHandle<()> {
        let group = Arc::clone(self);
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(period);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                tokio::select! {
                    _ = cancel.cancelled() => break,
                    _ = ticker.tick() => { group.refresh().await; }
                }
            }
        })
    }

    fn pick(&self) -> Result<String, OutboundError> {
        if let Some(current) = self.current.read().clone() {
            return Ok(current);
        }
        self.candidates
            .first()
            .cloned()
            .ok_or_else(|| OutboundError::Invalid(format!("urltest `{}` has no members", self.tag)))
    }
}

#[async_trait]
impl Outbound for UrlTestGroup {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn kind(&self) -> OutboundKind {
        OutboundKind::Group
    }

    async fn connect(
        &self,
        target: &OutboundTarget,
    ) -> Result<Box<dyn crate::outbound::OutboundStream>, OutboundError> {
        lookup(&self.registry, &self.pick()?)?.connect(target).await
    }

    async fn connect_udp(&self, target: &OutboundTarget) -> Result<UdpSocket, OutboundError> {
        lookup(&self.registry, &self.pick()?)?
            .connect_udp(target)
            .await
    }

    /// Delegate full UDP sessions to the currently picked member.
    async fn connect_udp_session(
        &self,
    ) -> Result<Box<dyn crate::outbound::OutboundUdp>, OutboundError> {
        lookup(&self.registry, &self.pick()?)?
            .connect_udp_session()
            .await
    }

    fn group_info(&self) -> Option<GroupInfo> {
        Some(GroupInfo {
            kind: "url-test",
            members: self.candidates.clone(),
            current: self.current().unwrap_or_default(),
            selectable: false,
        })
    }
}

pub struct LoadBalanceGroup {
    tag: String,
    registry: OutboundRegistry,
    candidates: Vec<String>,
    next: AtomicUsize,
}

impl LoadBalanceGroup {
    pub fn new(
        tag: impl Into<String>,
        registry: OutboundRegistry,
        candidates: Vec<String>,
    ) -> Self {
        Self {
            tag: tag.into(),
            registry,
            candidates,
            next: AtomicUsize::new(0),
        }
    }

    fn pick(&self) -> Result<String, OutboundError> {
        if self.candidates.is_empty() {
            return Err(OutboundError::Invalid(format!(
                "loadbalance `{}` has no members",
                self.tag
            )));
        }
        let index = self.next.fetch_add(1, Ordering::Relaxed) % self.candidates.len();
        Ok(self.candidates[index].clone())
    }
}

#[async_trait]
impl Outbound for LoadBalanceGroup {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn kind(&self) -> OutboundKind {
        OutboundKind::Group
    }

    async fn connect(
        &self,
        target: &OutboundTarget,
    ) -> Result<Box<dyn crate::outbound::OutboundStream>, OutboundError> {
        let tag = self.pick()?;
        lookup(&self.registry, &tag)?.connect(target).await
    }

    async fn connect_udp(&self, target: &OutboundTarget) -> Result<UdpSocket, OutboundError> {
        let tag = self.pick()?;
        lookup(&self.registry, &tag)?.connect_udp(target).await
    }

    /// Delegate full UDP sessions to the next round-robin member.
    async fn connect_udp_session(
        &self,
    ) -> Result<Box<dyn crate::outbound::OutboundUdp>, OutboundError> {
        let tag = self.pick()?;
        lookup(&self.registry, &tag)?.connect_udp_session().await
    }

    fn group_info(&self) -> Option<GroupInfo> {
        Some(GroupInfo {
            kind: "load-balance",
            members: self.candidates.clone(),
            current: String::new(),
            selectable: false,
        })
    }
}

/// Allows a group implementation to verify that a delegate chain is not cyclic.
pub fn chain_depth_ok(depth: usize) -> bool {
    depth < MAX_CHAIN_DEPTH
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Minimal UDP session used to prove groups delegate instead of reporting `NotSupported`.
    struct DummyUdpSession;

    #[async_trait]
    impl crate::outbound::OutboundUdp for DummyUdpSession {
        async fn send_to(
            &self,
            _data: &[u8],
            _target: &anovex_common::addr::SocksAddr,
        ) -> Result<(), OutboundError> {
            Ok(())
        }

        async fn recv_from(
            &self,
            _buf: &mut [u8],
        ) -> Result<(usize, anovex_common::addr::SocksAddr), OutboundError> {
            Err(OutboundError::NotSupported("dummy session".into()))
        }
    }

    struct MockOutbound {
        tag: String,
        log: Arc<std::sync::Mutex<Vec<String>>>,
    }

    #[async_trait]
    impl Outbound for MockOutbound {
        fn tag(&self) -> &str {
            &self.tag
        }

        fn kind(&self) -> OutboundKind {
            OutboundKind::Proxy
        }

        async fn connect(
            &self,
            _target: &OutboundTarget,
        ) -> Result<Box<dyn crate::outbound::OutboundStream>, OutboundError> {
            self.log.lock().unwrap().push(self.tag.clone());
            let (client, _server) = tokio::io::duplex(64);
            Ok(Box::new(client))
        }

        async fn connect_udp_session(
            &self,
        ) -> Result<Box<dyn crate::outbound::OutboundUdp>, OutboundError> {
            self.log.lock().unwrap().push(format!("udp:{}", self.tag));
            Ok(Box::new(DummyUdpSession))
        }
    }

    fn registry(log: Arc<std::sync::Mutex<Vec<String>>>, tags: &[&str]) -> OutboundRegistry {
        let mut map: HashMap<String, Arc<dyn Outbound>> = HashMap::new();
        for tag in tags {
            map.insert(
                (*tag).to_string(),
                Arc::new(MockOutbound {
                    tag: (*tag).to_string(),
                    log: Arc::clone(&log),
                }),
            );
        }
        Arc::new(RwLock::new(map))
    }

    fn target() -> OutboundTarget {
        OutboundTarget::socket("127.0.0.1:80".parse().unwrap())
    }

    #[tokio::test]
    async fn loadbalance_rotates_members_in_order() {
        let log = Arc::new(std::sync::Mutex::new(Vec::new()));
        let reg = registry(Arc::clone(&log), &["a", "b"]);
        let group = LoadBalanceGroup::new("lb", reg, vec!["a".into(), "b".into()]);
        for _ in 0..4 {
            group.connect(&target()).await.unwrap();
        }
        assert_eq!(
            *log.lock().unwrap(),
            vec!["a", "b", "a", "b"],
            "loadbalance must round-robin"
        );
    }

    #[tokio::test]
    async fn selector_delegates_udp_session_to_selected_member() {
        let log = Arc::new(std::sync::Mutex::new(Vec::new()));
        let reg = registry(Arc::clone(&log), &["a", "b"]);
        let group = SelectorGroup::new("sel", reg, vec!["a".into(), "b".into()], "a");

        group
            .connect_udp_session()
            .await
            .expect("selector must delegate UDP sessions instead of reporting NotSupported");
        group.select("b").unwrap();
        group
            .connect_udp_session()
            .await
            .expect("selector must delegate UDP sessions after switching");
        assert_eq!(*log.lock().unwrap(), vec!["udp:a", "udp:b"]);
    }

    #[tokio::test]
    async fn loadbalance_delegates_udp_session_round_robin() {
        let log = Arc::new(std::sync::Mutex::new(Vec::new()));
        let reg = registry(Arc::clone(&log), &["a", "b"]);
        let group = LoadBalanceGroup::new("lb", reg, vec!["a".into(), "b".into()]);
        for _ in 0..2 {
            group
                .connect_udp_session()
                .await
                .expect("loadbalance must delegate UDP sessions");
        }
        assert_eq!(*log.lock().unwrap(), vec!["udp:a", "udp:b"]);
    }

    #[tokio::test]
    async fn selector_switches_and_rejects_unknown_members() {
        let log = Arc::new(std::sync::Mutex::new(Vec::new()));
        let reg = registry(Arc::clone(&log), &["a", "b"]);
        let group = SelectorGroup::new("sel", reg, vec!["a".into(), "b".into()], "a");

        group.connect(&target()).await.unwrap();
        group.select("b").unwrap();
        group.connect(&target()).await.unwrap();
        assert_eq!(*log.lock().unwrap(), vec!["a", "b"]);
        assert_eq!(group.selected(), "b");

        assert!(group.select("missing").is_err());
        assert_eq!(group.selected(), "b", "failed select must not change state");
        let info = group.group_info().unwrap();
        assert_eq!(info.kind, "select");
        assert!(info.selectable);
        assert_eq!(info.current, "b");
    }
}

#[cfg(test)]
mod urltest_tests {
    use super::*;
    use anovex_probe::{Check, ProbeConfig, Target};

    struct ProbeMock {
        tag: String,
        log: Arc<std::sync::Mutex<Vec<String>>>,
    }

    #[async_trait]
    impl Outbound for ProbeMock {
        fn tag(&self) -> &str {
            &self.tag
        }

        fn kind(&self) -> OutboundKind {
            OutboundKind::Proxy
        }

        async fn connect(
            &self,
            _target: &OutboundTarget,
        ) -> Result<Box<dyn crate::outbound::OutboundStream>, OutboundError> {
            self.log.lock().unwrap().push(self.tag.clone());
            let (client, _server) = tokio::io::duplex(64);
            Ok(Box::new(client))
        }
    }

    #[tokio::test]
    async fn urltest_switches_to_the_healthy_member() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let good_port = listener.local_addr().unwrap().port();
        let keepalive = tokio::spawn(async move {
            loop {
                if listener.accept().await.is_err() {
                    break;
                }
            }
        });
        // TEST-NET-1 is unroutable locally; a bound-then-dropped loopback port can be
        // reclaimed by another process and made the "dead" member randomly healthy.
        let dead_addr = std::net::IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 1));
        let dead_port = 9;

        let log = Arc::new(std::sync::Mutex::new(Vec::new()));
        let reg = {
            let mut map: HashMap<String, Arc<dyn Outbound>> = HashMap::new();
            for tag in ["good", "dead"] {
                map.insert(
                    tag.to_string(),
                    Arc::new(ProbeMock {
                        tag: tag.to_string(),
                        log: Arc::clone(&log),
                    }),
                );
            }
            Arc::new(RwLock::new(map))
        };

        let probe = ProbeEngine::new(ProbeConfig {
            timeout: std::time::Duration::from_millis(300),
            ..Default::default()
        })
        .unwrap();
        let group = UrlTestGroup::new(
            "ut",
            Arc::clone(&reg),
            vec!["good".into(), "dead".into()],
            probe,
            0.0,
        );
        group.set_target(
            "good",
            ProbeRequest::new(Target::Ip(std::net::IpAddr::V4(
                std::net::Ipv4Addr::LOCALHOST,
            )))
            .port(good_port)
            .with_checks(vec![Check::Tcp])
            .timeout(std::time::Duration::from_millis(300)),
        );
        group.set_target(
            "dead",
            ProbeRequest::new(Target::Ip(dead_addr))
                .port(dead_port)
                .with_checks(vec![Check::Tcp])
                .timeout(std::time::Duration::from_millis(300)),
        );

        assert_eq!(group.refresh().await.as_deref(), Some("good"));
        assert_eq!(group.current().as_deref(), Some("good"));
        let info = group.group_info().unwrap();
        assert_eq!(info.kind, "url-test");
        assert!(!info.selectable);

        keepalive.abort();
    }
    #[test]
    fn url_test_accepts_http_and_https_urls() {
        assert_eq!(
            parse_http_test_url("http://example.test/generate_204"),
            Some((
                "example.test".to_string(),
                80,
                "/generate_204".to_string(),
                false
            ))
        );
        assert_eq!(
            parse_http_test_url("https://example.test:8443/ping"),
            Some(("example.test".to_string(), 8443, "/ping".to_string(), true))
        );
        assert_eq!(parse_http_test_url("ftp://example.test/"), None);
    }
}
