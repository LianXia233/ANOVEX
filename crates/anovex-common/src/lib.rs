//! Shared primitives used across the anovex workspace.

pub mod addr;
pub mod bufpool;
pub mod connection;
pub mod consts;
pub mod dial;
pub mod net;
pub mod stats;
pub mod stats_registry;
pub mod zerocopy;

pub use addr::SocksAddr;
