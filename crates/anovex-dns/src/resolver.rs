//! Proxy-server domain resolver: adapts a private [`DnsEngine`] to
//! `anovex_common::dial::DomainResolver` so outbound node domains resolve through the
//! `dns.proxy_server_nameserver` upstreams (subscription-delivered DoH/DoT first, built-in
//! domestic DoH fallback second). The wrapped engine is built with direct-only transports
//! and no rules, so resolution never loops through a proxy and is never reachable from the
//! main DNS pipeline — it answers node-domain lookups only.

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

use async_trait::async_trait;

use crate::engine::DnsEngine;
use crate::router::{DnsQueryMeta, Strategy};

/// Wraps a dedicated DNS engine as a node-domain resolver.
pub struct DnsEngineResolver {
    engine: Arc<DnsEngine>,
}

impl DnsEngineResolver {
    pub fn new(engine: Arc<DnsEngine>) -> Arc<Self> {
        Arc::new(Self { engine })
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
