//! V2Ray-style transport options (TCP / WebSocket / HTTP upgrade / gRPC / HTTP2 / QUIC).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::duration::DurationValue;

pub const TRANSPORT_TCP: &str = "tcp";
pub const TRANSPORT_WS: &str = "ws";
pub const TRANSPORT_HTTP: &str = "http";
pub const TRANSPORT_HTTPUPGRADE: &str = "httpupgrade";
pub const TRANSPORT_GRPC: &str = "grpc";
pub const TRANSPORT_HTTP2: &str = "http2";
pub const TRANSPORT_QUIC: &str = "quic";

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TransportOptions {
    #[serde(rename = "type", default = "default_transport_type")]
    pub transport_type: String,
    #[serde(default)]
    pub host: Option<String>,
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub headers: Option<BTreeMap<String, String>>,
    #[serde(default)]
    pub max_early_data: Option<u32>,
    #[serde(default)]
    pub early_data_header_name: Option<String>,
    #[serde(default)]
    pub service_name: Option<String>,
    #[serde(default)]
    pub idle_timeout: Option<DurationValue>,
    #[serde(default)]
    pub method: Option<String>,
}

fn default_transport_type() -> String {
    TRANSPORT_TCP.to_string()
}

impl Default for TransportOptions {
    fn default() -> Self {
        Self {
            transport_type: default_transport_type(),
            host: None,
            path: None,
            headers: None,
            max_early_data: None,
            early_data_header_name: None,
            service_name: None,
            idle_timeout: None,
            method: None,
        }
    }
}

impl TransportOptions {
    pub fn is_tcp(&self) -> bool {
        self.transport_type == TRANSPORT_TCP || self.transport_type.is_empty()
    }
}
