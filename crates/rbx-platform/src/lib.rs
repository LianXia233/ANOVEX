//! Platform adapters. Linux first; every adapter is isolated so the core engine never hard-codes
//! a single OS behaviour.

pub mod dns_takeover;

pub use dns_takeover::{
    DnsTakeover, FirewallBackend, PlatformError, TakeoverConfig, TakeoverReport, TakeoverStatus,
};
