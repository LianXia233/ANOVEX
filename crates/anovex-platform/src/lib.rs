//! Platform adapters. Linux first; every adapter is isolated so the core engine never hard-codes
//! a single OS behaviour.

pub mod dns_takeover;
#[cfg(target_os = "linux")]
pub mod netlink;
pub mod process;
pub mod transparent;
pub mod tun;

pub use dns_takeover::{
    DnsTakeover, FirewallBackend, PlatformError, TakeoverConfig, TakeoverReport, TakeoverStatus,
};
pub use process::{inode_for_stream_fd, socket_inode, ProcessInfo, ProcessLookup};
