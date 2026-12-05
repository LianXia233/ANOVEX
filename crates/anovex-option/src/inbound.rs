//! Inbound option schema and typed parsing (type-specific tables are validated strictly).

use serde::{Deserialize, Serialize};
use toml::Table;

use crate::duration::DurationValue;
use crate::tls::InboundTlsOptions;
use crate::ConfigError;

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone)]
pub struct Inbound {
    pub tag: String,
    pub kind: InboundKind,
    pub raw: Table,
}

#[derive(Debug, Clone)]
pub enum InboundKind {
    Socks(SocksInboundOptions),
    Http(HttpInboundOptions),
    Mixed(MixedInboundOptions),
    Direct(DirectInboundOptions),
    Shadowsocks(ShadowsocksInboundOptions),
    Trojan(TrojanInboundOptions),
    Vless(VlessInboundOptions),
    Vmess(VmessInboundOptions),
    Naive(NaiveInboundOptions),
    AnyTls(AnyTlsInboundOptions),
    ShadowTls(ShadowTlsInboundOptions),
    Hysteria2(Hysteria2InboundOptions),
    Tuic(TuicInboundOptions),
    Tun(TunInboundOptions),
    Redirect(TransparentInboundOptions),
    Tproxy(TransparentInboundOptions),
}

/// Options shared by the `redirect` and `tproxy` transparent inbounds. Netfilter rule
/// installation is intentionally external; these options only control the listener.
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TransparentInboundOptions {
    #[serde(default)]
    pub listen: Option<String>,
    #[serde(default)]
    pub listen_port: Option<u16>,
    #[serde(default)]
    pub udp_timeout: Option<DurationValue>,
    /// Sniff TLS SNI / HTTP Host from the first bytes (enabled by default for real-IP DNS).
    #[serde(default = "default_true")]
    pub sniff: bool,
    /// Dial the sniffed domain instead of the recovered real IP.
    #[serde(default)]
    pub sniff_override_destination: bool,
}

/// One ShadowTLS v3 user. v3 authenticates per user through the ClientHello session_id HMAC,
/// so every accepted password needs its own entry.
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ShadowTlsUser {
    #[serde(default)]
    pub name: Option<String>,
    pub password: String,
}

/// Decoy server replayed to ShadowTLS clients (and to anyone who fails authentication).
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ShadowTlsHandshakeOptions {
    pub server: String,
    #[serde(default)]
    pub server_port: Option<u16>,
    /// Dial the decoy through an outbound tag instead of directly. Not wired yet; rejected.
    #[serde(default)]
    pub detour: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ShadowTlsInboundOptions {
    #[serde(default)]
    pub listen: Option<String>,
    #[serde(default)]
    pub listen_port: Option<u16>,
    /// Protocol version. Only 3 is implemented; v1/v2 are explicitly rejected.
    #[serde(default)]
    pub version: Option<u8>,
    /// v1/v2 password. Ignored by v3 (which uses `users`); rejected when non-empty.
    #[serde(default)]
    pub password: Option<String>,
    #[serde(default)]
    pub users: Vec<ShadowTlsUser>,
    #[serde(default)]
    pub handshake: Option<ShadowTlsHandshakeOptions>,
    /// Per-SNI decoy overrides, keyed by the ClientHello server_name.
    #[serde(default)]
    pub handshake_for_server_name:
        Option<std::collections::BTreeMap<String, ShadowTlsHandshakeOptions>>,
    #[serde(default)]
    pub strict_mode: bool,
    /// `off` | `authed` | `all`
    #[serde(default)]
    pub wildcard_sni: Option<String>,
    /// Tag of the inbound that consumes the decrypted stream (Shadowsocks/Trojan/...).
    #[serde(default)]
    pub detour: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct VlessUser {
    pub uuid: String,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub flow: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct VlessInboundOptions {
    #[serde(default)]
    pub listen: Option<String>,
    #[serde(default)]
    pub listen_port: Option<u16>,
    #[serde(default)]
    pub users: Vec<VlessUser>,
    #[serde(default)]
    pub tls: Option<crate::tls::InboundTlsOptions>,
    #[serde(default)]
    pub transport: Option<crate::transport::TransportOptions>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NaiveUser {
    pub username: String,
    pub password: String,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NaiveInboundOptions {
    #[serde(default)]
    pub listen: Option<String>,
    #[serde(default)]
    pub listen_port: Option<u16>,
    #[serde(default)]
    pub users: Vec<NaiveUser>,
    #[serde(default)]
    pub tls: Option<crate::tls::InboundTlsOptions>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AnyTlsInboundOptions {
    #[serde(default)]
    pub listen: Option<String>,
    #[serde(default)]
    pub listen_port: Option<u16>,
    #[serde(default)]
    pub password: String,
    #[serde(default)]
    pub tls: Option<crate::tls::InboundTlsOptions>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Hysteria2User {
    #[serde(default)]
    pub name: Option<String>,
    pub password: String,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Hysteria2InboundOptions {
    #[serde(default)]
    pub listen: Option<String>,
    #[serde(default)]
    pub listen_port: Option<u16>,
    #[serde(default)]
    pub users: Vec<Hysteria2User>,
    #[serde(default)]
    pub up_mbps: Option<u32>,
    #[serde(default)]
    pub down_mbps: Option<u32>,
    #[serde(default)]
    pub ignore_client_bandwidth: bool,
    #[serde(default)]
    pub obfs: Option<String>,
    #[serde(default)]
    pub tls: Option<crate::tls::InboundTlsOptions>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TuicUser {
    #[serde(default)]
    pub name: Option<String>,
    pub uuid: String,
    #[serde(default)]
    pub password: String,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TuicInboundOptions {
    #[serde(default)]
    pub listen: Option<String>,
    #[serde(default)]
    pub listen_port: Option<u16>,
    #[serde(default)]
    pub users: Vec<TuicUser>,
    #[serde(default)]
    pub congestion_control: Option<String>,
    #[serde(default)]
    pub auth_timeout: Option<DurationValue>,
    #[serde(default)]
    pub zero_rtt_handshake: Option<bool>,
    #[serde(default)]
    pub heartbeat: Option<DurationValue>,
    #[serde(default)]
    pub tls: Option<crate::tls::InboundTlsOptions>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct VmessUser {
    pub uuid: String,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub alter_id: Option<u32>,
    #[serde(default)]
    pub security: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct VmessInboundOptions {
    #[serde(default)]
    pub listen: Option<String>,
    #[serde(default)]
    pub listen_port: Option<u16>,
    #[serde(default)]
    pub users: Vec<VmessUser>,
    #[serde(default)]
    pub tls: Option<crate::tls::InboundTlsOptions>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TrojanInboundOptions {
    #[serde(default)]
    pub listen: Option<String>,
    #[serde(default)]
    pub listen_port: Option<u16>,
    pub password: String,
    #[serde(default)]
    pub tls: Option<crate::tls::InboundTlsOptions>,
    #[serde(default)]
    pub transport: Option<crate::transport::TransportOptions>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ShadowsocksInboundOptions {
    #[serde(default)]
    pub listen: Option<String>,
    #[serde(default)]
    pub listen_port: Option<u16>,
    pub method: String,
    pub password: String,
    #[serde(default)]
    pub udp_timeout: Option<DurationValue>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SocksInboundOptions {
    #[serde(default)]
    pub listen: Option<String>,
    #[serde(default)]
    pub listen_port: Option<u16>,
    #[serde(default)]
    pub tcp_fast_open: bool,
    #[serde(default)]
    pub tcp_multi_path: bool,
    #[serde(default)]
    pub udp_timeout: Option<DurationValue>,
    #[serde(default)]
    pub users: Vec<AuthUser>,
    #[serde(default)]
    pub detour: Option<String>,
    #[serde(default = "default_true")]
    pub sniff: bool,
    #[serde(default)]
    pub sniff_override_destination: bool,
    #[serde(default)]
    pub domain_strategy: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HttpInboundOptions {
    #[serde(default)]
    pub listen: Option<String>,
    #[serde(default)]
    pub listen_port: Option<u16>,
    #[serde(default)]
    pub tcp_fast_open: bool,
    #[serde(default)]
    pub tcp_multi_path: bool,
    #[serde(default)]
    pub users: Vec<AuthUser>,
    #[serde(default)]
    pub tls: Option<InboundTlsOptions>,
    #[serde(default)]
    pub detour: Option<String>,
    #[serde(default = "default_true")]
    pub sniff: bool,
    #[serde(default)]
    pub sniff_override_destination: bool,
    #[serde(default)]
    pub domain_strategy: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct MixedInboundOptions {
    #[serde(default)]
    pub listen: Option<String>,
    #[serde(default)]
    pub listen_port: Option<u16>,
    #[serde(default)]
    pub tcp_fast_open: bool,
    #[serde(default)]
    pub tcp_multi_path: bool,
    #[serde(default)]
    pub udp_timeout: Option<DurationValue>,
    #[serde(default)]
    pub users: Vec<AuthUser>,
    #[serde(default)]
    pub tls: Option<InboundTlsOptions>,
    #[serde(default)]
    pub detour: Option<String>,
    #[serde(default = "default_true")]
    pub sniff: bool,
    #[serde(default)]
    pub sniff_override_destination: bool,
    #[serde(default)]
    pub domain_strategy: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DirectInboundOptions {
    #[serde(default)]
    pub listen: Option<String>,
    #[serde(default)]
    pub listen_port: Option<u16>,
    #[serde(default)]
    pub network: Option<String>,
    #[serde(default)]
    pub override_address: Option<String>,
    #[serde(default)]
    pub override_port: Option<u16>,
    #[serde(default)]
    pub tcp_fast_open: bool,
    #[serde(default)]
    pub udp_timeout: Option<DurationValue>,
    #[serde(default = "default_true")]
    pub sniff: bool,
    #[serde(default)]
    pub sniff_override_destination: bool,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TunInboundOptions {
    #[serde(default)]
    pub interface_name: Option<String>,
    #[serde(default)]
    pub mtu: Option<u32>,
    #[serde(default)]
    pub address: Option<Vec<String>>,
    #[serde(default)]
    pub inet4_address: Option<String>,
    #[serde(default)]
    pub inet6_address: Option<String>,
    /// Program the policy route and `fwmark` rule for the device from inside the process.
    /// Defaults to enabled; set `false` when an external script owns the routing.
    #[serde(default)]
    pub auto_route: Option<bool>,
    /// Route table receiving `default dev <tun>`. Defaults to `105`.
    #[serde(default)]
    pub route_table: Option<u32>,
    /// `fwmark` selecting [`TunInboundOptions::route_table`]. Defaults to `0x163` (`355`).
    #[serde(default)]
    pub route_mark: Option<u32>,
    /// Priority of the `fwmark` rule. Defaults to `105`.
    #[serde(default)]
    pub route_rule_priority: Option<u32>,
    #[serde(default)]
    pub strict_route: bool,
    #[serde(default)]
    pub stack: Option<String>,
    #[serde(default)]
    pub auto_redirect: bool,
    #[serde(default)]
    pub endpoint_independent_nat: bool,
    #[serde(default)]
    pub udp_timeout: Option<DurationValue>,
    // TUN's userspace stack does not peek application bytes yet; sniff stays opt-in-rejected.
    #[serde(default)]
    pub sniff: bool,
    #[serde(default)]
    pub sniff_override_destination: bool,
    #[serde(default)]
    pub domain_strategy: Option<String>,
    #[serde(default)]
    pub include_interface: Option<Vec<String>>,
    #[serde(default)]
    pub exclude_interface: Option<Vec<String>>,
    #[serde(default)]
    pub include_uid: Option<Vec<u32>>,
    #[serde(default)]
    pub exclude_uid: Option<Vec<u32>>,
    #[serde(default)]
    pub route_address: Option<Vec<String>>,
    #[serde(default)]
    pub exclude_route_address: Option<Vec<String>>,
    #[serde(default)]
    pub platform: Option<Table>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AuthUser {
    pub username: String,
    #[serde(default)]
    pub password: String,
}

impl Inbound {
    pub fn parse(table: Table) -> Result<Self, ConfigError> {
        let tag = table
            .get("tag")
            .and_then(|v| v.as_str())
            .unwrap_or_default()
            .to_string();
        let kind = table
            .get("type")
            .and_then(|v| v.as_str())
            .ok_or_else(|| ConfigError::invalid(format!("inbounds[{tag}]"), "missing `type`"))?
            .to_string();

        let mut opts = table.clone();
        opts.remove("tag");
        opts.remove("type");

        let kind = match kind.as_str() {
            "socks" => InboundKind::Socks(typed(&kind, opts)?),
            "http" => InboundKind::Http(typed(&kind, opts)?),
            "mixed" => InboundKind::Mixed(typed(&kind, opts)?),
            "direct" => InboundKind::Direct(typed(&kind, opts)?),
            "shadowsocks" => InboundKind::Shadowsocks(typed(&kind, opts)?),
            "trojan" => InboundKind::Trojan(typed(&kind, opts)?),
            "vless" => InboundKind::Vless(typed(&kind, opts)?),
            "vmess" => InboundKind::Vmess(typed(&kind, opts)?),
            "naive" => InboundKind::Naive(typed(&kind, opts)?),
            "anytls" => InboundKind::AnyTls(typed(&kind, opts)?),
            "shadowtls" => InboundKind::ShadowTls(typed(&kind, opts)?),
            "hysteria2" => InboundKind::Hysteria2(typed(&kind, opts)?),
            "tuic" => InboundKind::Tuic(typed(&kind, opts)?),
            "tun" => InboundKind::Tun(typed(&kind, opts)?),
            "redirect" => InboundKind::Redirect(typed(&kind, opts)?),
            "tproxy" => InboundKind::Tproxy(typed(&kind, opts)?),
            other => {
                return Err(ConfigError::unsupported(
                    format!("inbounds[{tag}]"),
                    format!(
                        "inbound type `{other}` is not implemented in this build \
                         (implemented: socks, http, mixed, direct, shadowsocks, trojan, vless, vmess, naive, anytls, shadowtls, hysteria2, tuic, tun, redirect, tproxy)"
                    ),
                ))
            }
        };
        Ok(Inbound {
            tag,
            kind,
            raw: table,
        })
    }

    pub fn listen_addr(&self) -> Option<(&str, u16)> {
        match &self.kind {
            InboundKind::Socks(o) => Some((
                o.listen.as_deref().unwrap_or(""),
                o.listen_port.unwrap_or(0),
            )),
            InboundKind::Http(o) => Some((
                o.listen.as_deref().unwrap_or(""),
                o.listen_port.unwrap_or(0),
            )),
            InboundKind::Mixed(o) => Some((
                o.listen.as_deref().unwrap_or(""),
                o.listen_port.unwrap_or(0),
            )),
            InboundKind::Direct(o) => Some((
                o.listen.as_deref().unwrap_or(""),
                o.listen_port.unwrap_or(0),
            )),
            InboundKind::Vless(o) => Some((
                o.listen.as_deref().unwrap_or(""),
                o.listen_port.unwrap_or(0),
            )),
            InboundKind::ShadowTls(o) => Some((
                o.listen.as_deref().unwrap_or(""),
                o.listen_port.unwrap_or(0),
            )),
            InboundKind::Vmess(o) => Some((
                o.listen.as_deref().unwrap_or(""),
                o.listen_port.unwrap_or(0),
            )),
            InboundKind::Naive(o) => Some((
                o.listen.as_deref().unwrap_or(""),
                o.listen_port.unwrap_or(0),
            )),
            InboundKind::AnyTls(o) => Some((
                o.listen.as_deref().unwrap_or(""),
                o.listen_port.unwrap_or(0),
            )),
            InboundKind::Hysteria2(o) => Some((
                o.listen.as_deref().unwrap_or(""),
                o.listen_port.unwrap_or(0),
            )),
            InboundKind::Tuic(o) => Some((
                o.listen.as_deref().unwrap_or(""),
                o.listen_port.unwrap_or(0),
            )),
            InboundKind::Trojan(o) => Some((
                o.listen.as_deref().unwrap_or(""),
                o.listen_port.unwrap_or(0),
            )),
            InboundKind::Shadowsocks(o) => Some((
                o.listen.as_deref().unwrap_or(""),
                o.listen_port.unwrap_or(0),
            )),
            InboundKind::Redirect(o) => Some((
                o.listen.as_deref().unwrap_or(""),
                o.listen_port.unwrap_or(0),
            )),
            InboundKind::Tproxy(o) => Some((
                o.listen.as_deref().unwrap_or(""),
                o.listen_port.unwrap_or(0),
            )),
            InboundKind::Tun(_) => None,
        }
    }

    pub fn to_table(&self) -> Table {
        self.raw.clone()
    }
}

fn typed<T: serde::de::DeserializeOwned>(kind: &str, table: Table) -> Result<T, ConfigError> {
    let value = toml::Value::Table(table);
    T::deserialize(value)
        .map_err(|e| ConfigError::invalid(format!("inbound `{kind}`"), e.to_string()))
}
