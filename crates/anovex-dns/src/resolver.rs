//! Proxy-server domain resolver: adapts a private [`DnsEngine`] to
//! `anovex_common::dial::DomainResolver` so outbound node domains resolve through the
//! `dns.proxy_server_nameserver` upstreams (subscription-delivered DoH/DoT first, built-in
//! domestic DoH fallback second). The wrapped engine is built with direct-only transports
//! and no rules, so resolution never loops through a proxy and is never reachable from the
//! main DNS pipeline — it answers node-domain lookups only.

use std::collections::HashSet;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

use async_trait::async_trait;

use crate::engine::DnsEngine;
use crate::router::{DnsQueryMeta, Strategy};

/// Wraps a dedicated DNS engine as a node-domain resolver.
///
/// When `allowed_hosts` is non-empty, resolution is strictly scoped to the node-server
/// domains declared by the current configuration. This keeps the proxy-server nameserver
/// isolated: it resolves only THIS profile's node domains and never answers arbitrary
/// names (e.g. a different provider's nodes or browser traffic), preventing cross-profile
/// leakage and any chance of a resolution loop through a proxy.
pub struct DnsEngineResolver {
    engine: Arc<DnsEngine>,
    allowed_hosts: Option<HashSet<String>>,
}

impl DnsEngineResolver {
    /// Unscoped resolver (all domains). Prefer [`Self::new_scoped`] for node-domain use.
    pub fn new(engine: Arc<DnsEngine>) -> Arc<Self> {
        Arc::new(Self {
            engine,
            allowed_hosts: None,
        })
    }

    /// Builds a resolver scoped to an explicit set of node-server domains. Names not in
    /// `allowed_hosts` are rejected before touching the upstream DNS engine. An empty set
    /// means "no domains allowed" (fail closed), which is the safe default.
    pub fn new_scoped(engine: Arc<DnsEngine>, allowed_hosts: HashSet<String>) -> Arc<Self> {
        Arc::new(Self {
            engine,
            allowed_hosts: Some(allowed_hosts),
        })
    }

    /// Returns true when `host` is permitted by this resolver's scope.
    pub fn allows(&self, host: &str) -> bool {
        match &self.allowed_hosts {
            None => true,
            Some(set) => set.contains(&host.trim_end_matches('.').to_ascii_lowercase()),
        }
    }

    /// The wrapped engine; exposed for audit/observability wiring.
    pub fn engine(&self) -> &Arc<DnsEngine> {
        &self.engine
    }
}

impl std::fmt::Debug for DnsEngineResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DnsEngineResolver")
            .field("preferred_server", &self.engine.preferred_server())
            .finish()
    }
}

#[async_trait]
impl anovex_common::dial::DomainResolver for DnsEngineResolver {
    async fn resolve(&self, host: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
        // Isolation: the proxy-server nameserver answers ONLY this profile's node domains.
        if !self.allows(host) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "proxy-server nameserver refuses `{host}`: not a node domain of this configuration"
                ),
            ));
        }
        let meta = DnsQueryMeta {
            domain: Some(host),
            inbound: Some("proxy-server-nameserver"),
            ..Default::default()
        };
        let ips = self
            .engine
            .resolve(host, Strategy::PreferIpv4, &meta)
            .await
            .map_err(|e| {
                io::Error::new(
                    io::ErrorKind::AddrNotAvailable,
                    format!("proxy-server nameserver cannot resolve `{host}`: {e}"),
                )
            })?;
        let addrs: Vec<SocketAddr> = ips
            .into_iter()
            .map(|ip| SocketAddr::new(ip, port))
            .collect();
        if addrs.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                format!("proxy-server nameserver returned no address for `{host}`"),
            ));
        }
        Ok(addrs)
    }
}
