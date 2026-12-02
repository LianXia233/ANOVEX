//! Routing engine: rule evaluation, outbound registry and proxy groups.
//!
//! The router is deliberately independent of the protocol implementations: protocol crates
//! register `Outbound` objects here, and the router only decides which one to use.

pub mod dns_detour;
pub mod group;
pub mod outbound;
pub mod router;

pub use dns_detour::{OutboundConnector, OutboundDatagramConnector};
pub use group::{LoadBalanceGroup, SelectorGroup, UrlTestGroup};
pub use outbound::{GroupInfo, Outbound, OutboundError, OutboundKind, OutboundTarget};
pub use router::{RouteContext, RouteDecision, RouteError, Router, RouterBuilder};
