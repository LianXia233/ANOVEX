//! Inbounds, outbounds and the data plane.
//!
//! SOCKS5 (including UDP associate), HTTP proxy (CONNECT and absolute-form), mixed sniffing,
//! direct and block outbounds are implemented natively on Tokio. Protocols that are only typed
//! at the configuration layer currently return an explicit error instead of pretending to work.

pub mod anytls;
pub mod grpc;
pub mod http2;
pub mod hysteria2;
pub mod inbound;
pub mod naive;
pub mod outbound;
pub mod outbound_clients;
pub mod quic;
pub mod shadow;
pub mod shadow2022;
pub mod shadowtls;
pub mod sip003;
pub mod ssh;
pub mod tls_server;
pub mod tor;
pub mod transport;
pub mod trojan;
pub mod tuic;
pub mod vless;
pub mod vmess;

pub use inbound::direct::DirectInbound;
pub use inbound::http::HttpInbound;
pub use inbound::mixed::MixedInbound;
pub use inbound::socks::SocksInbound;
pub use inbound::{Inbound, InboundContext, InboundError};
pub use outbound::{BlockOutbound, DirectOutbound};
pub use outbound_clients::{HttpOutbound, Socks5Outbound};

pub mod reality;
pub mod tun;
pub mod utls;
pub mod warp;
pub mod wireguard;
