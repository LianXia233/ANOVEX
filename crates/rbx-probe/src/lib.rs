//! Native asynchronous network testing engine.
//!
//! Every probe is a real network operation performed by Tokio: DNS resolution through
//! the native DNS engine, TCP connect, TLS handshake, HTTP request/response and ICMP
//! echo. Stage timings are measured separately so an HTTP round trip is never reported
//! as a "ping".

pub mod engine;
pub mod http;
pub mod icmp;
pub mod runner;
pub mod task;
pub mod tls;

pub use engine::{ProbeConfig, ProbeCounters, ProbeEngine, ProbeQueue, ProbeStats};
pub use task::{Check, ProbeError, ProbeReport, ProbeRequest, Sample, StageTimings, Target};
