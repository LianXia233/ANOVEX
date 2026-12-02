//! TOML configuration for anovex.
//!
//! Design rules enforced by this crate:
//! * every field has a typed representation and an explicit default;
//! * unknown fields are rejected instead of being silently ignored;
//! * semantically invalid references (outbound/DNS-server tags) fail validation;
//! * unsupported protocol types fail with an explicit, actionable error.

pub mod config;
pub mod convert;
pub mod dns;
pub mod duration;
pub mod inbound;
pub mod load;
pub mod mihomo;
pub mod outbound;
pub mod route;
pub mod rule;
pub mod tls;
pub mod transport;
pub mod validate;

pub use config::{Config, ExperimentalOptions, LogOptions, RecoveryOptions, TestingOptions};
pub use dns::DnsOptions;
pub use duration::DurationValue;
pub use inbound::{Inbound, InboundKind};
pub use outbound::{Outbound, OutboundKind};

use std::path::PathBuf;

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("failed to read config file {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("failed to parse TOML in {path}: {message}")]
    Parse { path: PathBuf, message: String },
    #[error("invalid configuration at {context}: {message}")]
    Invalid { context: String, message: String },
    #[error("unsupported configuration at {context}: {detail}")]
    Unsupported { context: String, detail: String },
    #[error("duplicate {kind} tag `{tag}`")]
    DuplicateTag { kind: &'static str, tag: String },
    #[error("unknown {kind} reference `{tag}` ({context})")]
    UnknownReference {
        kind: &'static str,
        tag: String,
        context: String,
    },
}

impl ConfigError {
    pub fn invalid(context: impl Into<String>, message: impl Into<String>) -> Self {
        ConfigError::Invalid {
            context: context.into(),
            message: message.into(),
        }
    }

    pub fn unsupported(context: impl Into<String>, detail: impl Into<String>) -> Self {
        ConfigError::Unsupported {
            context: context.into(),
            detail: detail.into(),
        }
    }
}
