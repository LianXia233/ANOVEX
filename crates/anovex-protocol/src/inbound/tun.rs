//! TUN inbound: opens a Linux TUN device and drives the userspace tun2socks bridge.
//!
//! Creating a real TUN device requires `CAP_NET_ADMIN`. When unavailable, `start()` returns an
//! explicit `InboundError::Unsupported` rather than silently binding nothing. The data plane in
//! `anovex_protocol::tun` is independently testable with an in-memory device, so the lack of a
//! privileged device in a sandbox does not leave the bridge unverified.

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use tokio_util::sync::CancellationToken;

use super::{Inbound, InboundContext, InboundError};
use crate::tun::{TunBridge, TunBridgeConfig};
use anovex_platform::tun::{LinuxTunDevice, TunConfig};

pub struct TunInbound {
    tag: String,
    name: String,
    mtu: usize,
}

impl TunInbound {
    pub fn new(tag: impl Into<String>, name: String, mtu: usize) -> Self {
        Self {
            tag: tag.into(),
            name,
            mtu,
        }
    }
}

#[async_trait]
impl Inbound for TunInbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn kind(&self) -> &'static str {
        "tun"
    }

    async fn start(
        self: Arc<Self>,
        ctx: Arc<InboundContext>,
        shutdown: CancellationToken,
    ) -> Result<(), InboundError> {
        let device = LinuxTunDevice::open(&TunConfig {
            name: self.name.clone(),
            mtu: self.mtu,
        })
        .map_err(|e| InboundError::Unsupported(format!("tun device `{}`: {}", self.name, e)))?;

        let outbound = ctx.router.default_outbound().ok_or_else(|| {
            InboundError::Invalid("tun inbound requires a default outbound".into())
        })?;

        let bridge = TunBridge::new(
            TunBridgeConfig {
                gateway: anovex_platform::tun::tun_gateway(),
                poll_interval: Duration::from_millis(1),
                window: 65535,
            },
            outbound,
            device,
        );
        tracing::info!(tag = %self.tag, name = %self.name, mtu = self.mtu, "tun inbound started");
        // Every other inbound spawns its accept/bridge loop and returns immediately so the
        // runtime can finish starting the API listeners. Awaiting `bridge.run` inline here
        // blocks `Runtime::start()` forever, preventing the Clash API / WebUI (port 9090)
        // from ever binding. Spawn it and return like the other inbounds do.
        let me_tag = self.tag.clone();
        tokio::spawn(async move {
            bridge.run(shutdown).await;
            tracing::info!(tag = %me_tag, "tun inbound stopped");
        });
        Ok(())
    }
}
