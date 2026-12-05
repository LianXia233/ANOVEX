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
use anovex_platform::tun::{LinuxTunDevice, TunConfig, TunPolicyRoute};

pub struct TunInbound {
    tag: String,
    name: String,
    mtu: usize,
    policy_route: Option<TunPolicyRoute>,
}

impl TunInbound {
    pub fn new(
        tag: impl Into<String>,
        name: String,
        mtu: usize,
        policy_route: Option<TunPolicyRoute>,
    ) -> Self {
        Self {
            tag: tag.into(),
            name,
            mtu,
            policy_route,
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
            policy_route: self.policy_route,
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
                mtu: self.mtu,
            },
            outbound,
            device,
        );
        tracing::info!(tag = %self.tag, name = %self.name, mtu = self.mtu, "tun inbound started");
        tokio::spawn(async move {
            bridge.run(shutdown).await;
        });
        Ok(())
    }
}
