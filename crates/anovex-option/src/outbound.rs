//! Outbound option schema and typed parsing.

use serde::{Deserialize, Serialize};
use toml::Table;

use crate::duration::DurationValue;
use crate::tls::OutboundTlsOptions;
use crate::transport::TransportOptions;
use crate::ConfigError;

#[derive(Debug, Clone)]
pub struct Outbound {
    pub tag: String,
    pub kind: OutboundKind,
    pub raw: Table,
}

impl Outbound {
    pub fn outbound_type(&self) -> &'static str {
        match &self.kind {
            OutboundKind::Direct(_) => "direct",
            OutboundKind::Block => "block",
            OutboundKind::Socks(_) => "socks",
            OutboundKind::Http(_) => "http",
            OutboundKind::Shadowsocks(_) => "shadowsocks",
            OutboundKind::Vmess(_) => "vmess",
            OutboundKind::Naive(_) => "naive",
            OutboundKind::AnyTls(_) => "anytls",
            OutboundKind::Hysteria2(_) => "hysteria2",
            OutboundKind::Tuic(_) => "tuic",
            OutboundKind::ShadowTls(_) => "shadowtls",
            OutboundKind::Vless(_) => "vless",
            OutboundKind::Trojan(_) => "trojan",
            OutboundKind::Ssh(_) => "ssh",
            OutboundKind::Tor(_) => "tor",
            OutboundKind::WireGuard(_) => "wireguard",
            OutboundKind::Warp(_) => "warp",
            OutboundKind::Reality(_) => "reality",
            OutboundKind::Selector(_) => "selector",
            OutboundKind::UrlTest(_) => "urltest",
            OutboundKind::Fallback(_) => "fallback",
            OutboundKind::LoadBalance(_) => "loadbalance",
        }
    }

    pub fn group_members(&self) -> Option<&[String]> {
        match &self.kind {
            OutboundKind::Selector(o) => Some(&o.outbounds),
            OutboundKind::UrlTest(o) => Some(&o.outbounds),
            OutboundKind::Fallback(o) => Some(&o.outbounds),
            OutboundKind::LoadBalance(o) => Some(&o.outbounds),
            _ => None,
        }
    }
}

#[derive(Debug, Clone)]
pub enum OutboundKind {
    Direct(DirectOutboundOptions),
    Block,
    Socks(SocksOutboundOptions),
    Http(HttpOutboundOptions),
    Shadowsocks(ShadowsocksOutboundOptions),
    Vmess(VmessOutboundOptions),
    Naive(NaiveOutboundOptions),
    AnyTls(AnyTlsOutboundOptions),
    Hysteria2(Hysteria2OutboundOptions),
    Tuic(TuicOutboundOptions),
    ShadowTls(ShadowTlsOutboundOptions),
    Vless(VlessOutboundOptions),
    Trojan(TrojanOutboundOptions),
    Ssh(SshOutboundOptions),
    Tor(TorOutboundOptions),
    WireGuard(WireGuardOutboundOptions),
    Warp(WarpOutboundOptions),
    Reality(RealityOutboundOptions),
    Selector(GroupOutboundOptions),
    UrlTest(UrlTestOutboundOptions),
    Fallback(GroupOutboundOptions),
    LoadBalance(LoadBalanceOptions),
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DirectOutboundOptions {
    #[serde(default)]
    pub override_address: Option<String>,
    #[serde(default)]
    pub override_port: Option<u16>,
    #[serde(default)]
    pub detour: Option<String>,
    #[serde(default)]
    pub bind_interface: Option<String>,
    #[serde(default)]
    pub connect_timeout: Option<DurationValue>,
    #[serde(default)]
    pub domain_strategy: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SocksOutboundOptions {
    pub server: String,
    #[serde(default)]
    pub server_port: Option<u16>,
    #[serde(default)]
    pub version: Option<String>,
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    pub password: Option<String>,
    #[serde(default)]
    pub network: Option<String>,
    #[serde(default)]
    pub udp_over_tcp: Option<bool>,
    #[serde(default)]
    pub detour: Option<String>,
    #[serde(default)]
    pub connect_timeout: Option<DurationValue>,
    #[serde(default)]
    pub domain_strategy: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HttpOutboundOptions {
    pub server: String,
    #[serde(default)]
    pub server_port: Option<u16>,
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    pub password: Option<String>,
    #[serde(default)]
    pub tls: Option<OutboundTlsOptions>,
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub headers: Option<Table>,
    #[serde(default)]
    pub detour: Option<String>,
    #[serde(default)]
    pub connect_timeout: Option<DurationValue>,
    #[serde(default)]
    pub domain_strategy: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ShadowsocksOutboundOptions {
    pub server: String,
    #[serde(default)]
    pub server_port: Option<u16>,
    pub method: String,
    #[serde(default)]
    pub password: String,
    #[serde(default)]
    pub plugin: Option<String>,
    #[serde(default)]
    pub plugin_opts: Option<String>,
    #[serde(default)]
    pub network: Option<String>,
    #[serde(default)]
    pub udp_over_tcp: Option<bool>,
    #[serde(default)]
    pub detour: Option<String>,
    #[serde(default)]
    pub connect_timeout: Option<DurationValue>,
    #[serde(default)]
    pub domain_strategy: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct VmessOutboundOptions {
    pub server: String,
    #[serde(default)]
    pub server_port: Option<u16>,
    pub uuid: String,
    #[serde(default)]
    pub security: Option<String>,
    #[serde(default)]
    pub alter_id: Option<u32>,
    #[serde(default)]
    pub global_padding: Option<bool>,
    #[serde(default)]
    pub authenticated_length: Option<bool>,
    #[serde(default)]
    pub network: Option<String>,
    #[serde(default)]
    pub tls: Option<OutboundTlsOptions>,
    #[serde(default)]
    pub transport: Option<TransportOptions>,
    #[serde(default)]
    pub packet_encoding: Option<String>,
    #[serde(default)]
    pub detour: Option<String>,
    #[serde(default)]
    pub connect_timeout: Option<DurationValue>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NaiveOutboundOptions {
    pub server: String,
    #[serde(default)]
    pub server_port: Option<u16>,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub password: String,
    #[serde(default)]
    pub tls: Option<OutboundTlsOptions>,
    #[serde(default)]
    pub detour: Option<String>,
    #[serde(default)]
    pub connect_timeout: Option<DurationValue>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AnyTlsOutboundOptions {
    pub server: String,
    #[serde(default)]
    pub server_port: Option<u16>,
    #[serde(default)]
    pub password: String,
    #[serde(default)]
    pub tls: Option<OutboundTlsOptions>,
    #[serde(default)]
    pub detour: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Hysteria2OutboundOptions {
    pub server: String,
    #[serde(default)]
    pub server_port: Option<u16>,
    /// Port hopping ranges (e.g. `["20000-30000", "40000"]`).
    #[serde(default)]
    pub server_ports: Vec<String>,
    /// Interval between port hops when `server_ports` is non-empty (default 30s).
    #[serde(default)]
    pub hop_interval: Option<DurationValue>,
    /// Authentication password (sent in the `Hysteria-Auth` header).
    #[serde(default)]
    pub password: String,
    /// Client receive rate ceiling in Mbps; 0 / None means unknown (auto).
    #[serde(default)]
    pub up_mbps: Option<u32>,
    /// Client send rate ceiling in Mbps; 0 / None means unknown (auto).
    #[serde(default)]
    pub down_mbps: Option<u32>,
    /// Optional obfuscation password (salamander). `None` disables obfuscation.
    #[serde(default)]
    pub obfs: Option<String>,
    #[serde(default)]
    pub tls: Option<OutboundTlsOptions>,
    #[serde(default)]
    pub detour: Option<String>,
}

/// TUIC v5 (QUIC-based) outbound options. Wire protocol follows the TUIC v5 spec:
/// authentication via TLS keying-material exporter over a unidirectional stream,
/// TCP relay over bidirectional streams and UDP relay via QUIC datagrams.
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TuicOutboundOptions {
    pub server: String,
    #[serde(default)]
    pub server_port: Option<u16>,
    pub uuid: String,
    #[serde(default)]
    pub password: String,
    /// Congestion control: `cubic` / `new_reno` / `bbr`.
    #[serde(default)]
    pub congestion_control: Option<String>,
    /// UDP relay mode: `native` (QUIC datagram) or `quic` (unidirectional stream).
    #[serde(default)]
    pub udp_relay_mode: Option<String>,
    /// UDP-over-Tunnel stream mode (UoT); conflicts with `udp_relay_mode`.
    #[serde(default)]
    pub udp_over_stream: Option<bool>,
    #[serde(default)]
    pub zero_rtt_handshake: Option<bool>,
    /// Heartbeat interval; defaults to 10s when unset.
    #[serde(default)]
    pub heartbeat: Option<DurationValue>,
    #[serde(default)]
    pub tls: Option<OutboundTlsOptions>,
    #[serde(default)]
    pub detour: Option<String>,
}

/// ShadowTLS outbound options. ShadowTLS v3 hides a proxy flow inside a TLS handshake to a
/// decoy server; the flow must be authenticated with the shared password.
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ShadowTlsOutboundOptions {
    pub server: String,
    #[serde(default)]
    pub server_port: Option<u16>,
    /// Protocol version. Only v3 is implemented; v1/v2 are explicitly rejected.
    #[serde(default = "default_shadowtls_version")]
    pub version: u8,
    pub password: String,
    /// SNI used in the forged ClientHello; defaults to the TLS server_name when unset.
    #[serde(default)]
    pub server_name: Option<String>,
    /// Require TLS 1.3 from the decoy server (ShadowTLS strict mode).
    #[serde(default)]
    pub strict_mode: bool,
    #[serde(default)]
    pub tls: Option<OutboundTlsOptions>,
    #[serde(default)]
    pub detour: Option<String>,
}

fn default_shadowtls_version() -> u8 {
    3
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct VlessOutboundOptions {
    pub server: String,
    #[serde(default)]
    pub server_port: Option<u16>,
    pub uuid: String,
    #[serde(default)]
    pub flow: Option<String>,
    #[serde(default)]
    pub network: Option<String>,
    #[serde(default)]
    pub tls: Option<OutboundTlsOptions>,
    #[serde(default)]
    pub transport: Option<TransportOptions>,
    #[serde(default)]
    pub packet_encoding: Option<String>,
    #[serde(default)]
    pub detour: Option<String>,
    #[serde(default)]
    pub connect_timeout: Option<DurationValue>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TrojanOutboundOptions {
    pub server: String,
    #[serde(default)]
    pub server_port: Option<u16>,
    pub password: String,
    #[serde(default)]
    pub network: Option<String>,
    #[serde(default)]
    pub tls: Option<OutboundTlsOptions>,
    #[serde(default)]
    pub transport: Option<TransportOptions>,
    #[serde(default)]
    pub multiplex: Option<Table>,
    #[serde(default)]
    pub detour: Option<String>,
    #[serde(default)]
    pub connect_timeout: Option<DurationValue>,
}

/// SSH outbound options (sing-box `option.SSHOutboundOptions`). TCP is carried over SSH
/// `direct-tcpip` channels with a multiplexed connection; UDP is not supported by the reference.
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SshOutboundOptions {
    pub server: String,
    #[serde(default)]
    pub server_port: Option<u16>,
    /// Login user. Defaults to `root` when empty (matching sing-box).
    #[serde(default)]
    pub user: Option<String>,
    #[serde(default)]
    pub password: Option<String>,
    /// Inline private key lines (PEM/OpenSSH). Alternative to `private_key_path`.
    #[serde(default)]
    pub private_key: Vec<String>,
    #[serde(default)]
    pub private_key_path: Option<String>,
    #[serde(default)]
    pub private_key_passphrase: Option<String>,
    /// Pinned host public keys (`authorized_keys` format). Empty accepts any host key.
    #[serde(default)]
    pub host_key: Vec<String>,
    /// Custom SSH client version string; a randomized OpenSSH-like default is used when empty.
    #[serde(default)]
    pub client_version: Option<String>,
    #[serde(default)]
    pub detour: Option<String>,
    #[serde(default)]
    pub connect_timeout: Option<DurationValue>,
}

/// Tor outbound options. Mirrors sing-box `option/tor.go`.
///
/// `server`/`server_port` point at a Tor SocksPort (default `127.0.0.1:9050`). The remaining
/// fields are accepted for configuration parity with sing-box; spawning/supervising the Tor
/// daemon is delegated to an external supervisor and is not part of the proxy data plane.
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TorOutboundOptions {
    /// Tor SocksPort host. Defaults to `127.0.0.1`.
    #[serde(default)]
    pub server: Option<String>,
    /// Tor SocksPort. Defaults to `9050`.
    #[serde(default)]
    pub server_port: Option<u16>,
    #[serde(default)]
    pub executable_path: Option<String>,
    #[serde(default)]
    pub extra_args: Vec<String>,
    #[serde(default)]
    pub data_directory: Option<String>,
    /// `torrc` key/value options (parity with sing-box).
    #[serde(default)]
    pub torrc: std::collections::HashMap<String, String>,
    #[serde(default)]
    pub detour: Option<String>,
    #[serde(default)]
    pub connect_timeout: Option<DurationValue>,
}

/// WireGuard outbound options (sing-box `outbound/wireguard` parity).
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WireGuardOutboundOptions {
    /// Base64 32-byte X25519 private key of this peer.
    pub private_key: String,
    /// Base64 32-byte X25519 public key of the remote peer.
    pub peer_public_key: String,
    /// `host:port` of the WireGuard endpoint.
    pub peer_endpoint: String,
    #[serde(default)]
    pub peer_preshared_key: Option<String>,
    #[serde(default)]
    pub local_address: Vec<String>,
    #[serde(default)]
    pub mtu: Option<u32>,
    #[serde(default)]
    pub server_port: Option<u16>,
    #[serde(default)]
    pub detour: Option<String>,
    #[serde(default)]
    pub connect_timeout: Option<DurationValue>,
}

/// Cloudflare WARP outbound options. The WireGuard data plane is shared with
/// the generic `wireguard` outbound; WARP supplies the registered peer keys,
/// a chosen edge endpoint and the tunnel address.
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WarpOutboundOptions {
    /// Base64 32-byte X25519 private key from the WARP account.
    pub private_key: String,
    /// Base64 32-byte WARP peer public key from the registration response.
    pub peer_public_key: String,
    /// `host:port` of the selected WARP edge endpoint.
    pub peer_endpoint: String,
    #[serde(default)]
    pub local_address: Vec<String>,
    #[serde(default)]
    pub mtu: Option<u32>,
    #[serde(default)]
    pub detour: Option<String>,
    #[serde(default)]
    pub connect_timeout: Option<DurationValue>,
}

/// REALITY outbound options (Xray/sing-box REALITY client parity).
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RealityOutboundOptions {
    /// Base64 X25519 private key (client identity).
    pub private_key: String,
    /// Base64 X25519 public key of the REALITY server.
    pub public_key: String,
    #[serde(default)]
    pub short_id: Option<String>,
    pub server_name: String,
    pub server: String,
    pub server_port: u16,
    #[serde(default)]
    pub fingerprint: Option<String>,
    #[serde(default)]
    pub alpn: Vec<String>,
    #[serde(default)]
    pub detour: Option<String>,
    #[serde(default)]
    pub connect_timeout: Option<DurationValue>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct GroupOutboundOptions {
    #[serde(default)]
    pub outbounds: Vec<String>,
    #[serde(default)]
    pub default: Option<String>,
    #[serde(default)]
    pub interrupt_exist_connections: bool,
    #[serde(default)]
    pub detour: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct UrlTestOutboundOptions {
    #[serde(default)]
    pub outbounds: Vec<String>,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub interval: Option<DurationValue>,
    #[serde(default)]
    pub tolerance: Option<u16>,
    #[serde(default)]
    pub idle_timeout: Option<DurationValue>,
    #[serde(default)]
    pub interrupt_exist_connections: bool,
    #[serde(default)]
    pub detour: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct LoadBalanceOptions {
    #[serde(default)]
    pub outbounds: Vec<String>,
    #[serde(default)]
    pub strategy: Option<String>,
    #[serde(default)]
    pub interrupt_exist_connections: bool,
    #[serde(default)]
    pub detour: Option<String>,
}

impl Outbound {
    pub fn parse(table: Table) -> Result<Self, ConfigError> {
        let tag = table
            .get("tag")
            .and_then(|v| v.as_str())
            .ok_or_else(|| ConfigError::invalid("outbounds", "every outbound requires a `tag`"))?
            .to_string();
        let kind = table
            .get("type")
            .and_then(|v| v.as_str())
            .ok_or_else(|| ConfigError::invalid(format!("outbounds[{tag}]"), "missing `type`"))?
            .to_string();

        let mut opts = table.clone();
        opts.remove("tag");
        opts.remove("type");

        let context = format!("outbounds[{tag}]");
        let kind = match kind.as_str() {
            "direct" => OutboundKind::Direct(typed(&context, opts)?),
            "block" => OutboundKind::Block,
            "socks" => OutboundKind::Socks(typed(&context, opts)?),
            "http" => OutboundKind::Http(typed(&context, opts)?),
            "shadowsocks" => OutboundKind::Shadowsocks(typed(&context, opts)?),
            "vmess" => OutboundKind::Vmess(typed(&context, opts)?),
            "naive" => OutboundKind::Naive(typed(&context, opts)?),
            "anytls" => OutboundKind::AnyTls(typed(&context, opts)?),
            "hysteria2" => OutboundKind::Hysteria2(typed(&context, opts)?),
            "tuic" => OutboundKind::Tuic(typed(&context, opts)?),
            "shadowtls" => OutboundKind::ShadowTls(typed(&context, opts)?),
            "vless" => OutboundKind::Vless(typed(&context, opts)?),
            "trojan" => OutboundKind::Trojan(typed(&context, opts)?),
            "ssh" => OutboundKind::Ssh(typed(&context, opts)?),
            "tor" => OutboundKind::Tor(typed(&context, opts)?),
            "wireguard" => OutboundKind::WireGuard(typed(&context, opts)?),
            "warp" => OutboundKind::Warp(typed(&context, opts)?),
            "reality" => OutboundKind::Reality(typed(&context, opts)?),
            "selector" => OutboundKind::Selector(typed(&context, opts)?),
            "urltest" => OutboundKind::UrlTest(typed(&context, opts)?),
            "fallback" => OutboundKind::Fallback(typed(&context, opts)?),
            "loadbalance" => OutboundKind::LoadBalance(typed(&context, opts)?),
            other => {
                return Err(ConfigError::unsupported(
                    context,
                    format!(
                        "outbound type `{other}` is not implemented in this build (implemented: \
                         direct, block, socks, http, shadowsocks, vmess, vless, trojan, ssh, tor, \
                         anytls, naive, hysteria2, tuic, shadowtls, wireguard, warp, reality, \
                         selector, urltest, fallback, loadbalance)"
                    ),
                ))
            }
        };
        Ok(Outbound {
            tag,
            kind,
            raw: table,
        })
    }

    pub fn to_table(&self) -> Table {
        self.raw.clone()
    }
}

fn typed<T: serde::de::DeserializeOwned>(context: &str, table: Table) -> Result<T, ConfigError> {
    let value = toml::Value::Table(table);
    T::deserialize(value).map_err(|e| ConfigError::invalid(context, e.to_string()))
}
