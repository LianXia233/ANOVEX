//! String constants shared by configuration, routing and protocol registries.
//!
//! The values intentionally mirror the reference implementation (sing-box) so that
//! configuration files and logs stay compatible.

pub const TYPE_TUN: &str = "tun";
pub const TYPE_REDIRECT: &str = "redirect";
pub const TYPE_TPROXY: &str = "tproxy";
pub const TYPE_DIRECT: &str = "direct";
pub const TYPE_BLOCK: &str = "block";
pub const TYPE_SOCKS: &str = "socks";
pub const TYPE_HTTP: &str = "http";
pub const TYPE_MIXED: &str = "mixed";
pub const TYPE_SHADOWSOCKS: &str = "shadowsocks";
pub const TYPE_VMESS: &str = "vmess";
pub const TYPE_VLESS: &str = "vless";
pub const TYPE_TROJAN: &str = "trojan";
pub const TYPE_ANYTLS: &str = "anytls";
pub const TYPE_SHADOWTLS: &str = "shadowtls";
pub const TYPE_NAIVE: &str = "naive";
pub const TYPE_HYSTERIA: &str = "hysteria";
pub const TYPE_HYSTERIA2: &str = "hysteria2";
pub const TYPE_TUIC: &str = "tuic";
pub const TYPE_SSH: &str = "ssh";
pub const TYPE_TOR: &str = "tor";
pub const TYPE_WIREGUARD: &str = "wireguard";
pub const TYPE_SNELL: &str = "snell";
pub const TYPE_BRIDGE: &str = "bridge";
pub const TYPE_DNS: &str = "dns";

pub const TYPE_SELECTOR: &str = "selector";
pub const TYPE_URLTEST: &str = "urltest";
pub const TYPE_FALLBACK: &str = "fallback";
pub const TYPE_LOADBALANCE: &str = "loadbalance";

pub const NETWORK_TCP: &str = "tcp";
pub const NETWORK_UDP: &str = "udp";
pub const NETWORK_ICMP: &str = "icmp";

pub const ACTION_ROUTE: &str = "route";
pub const ACTION_REJECT: &str = "reject";
pub const ACTION_HIJACK_DNS: &str = "hijack-dns";
pub const ACTION_SNIFF: &str = "sniff";
pub const ACTION_RESOLVE: &str = "resolve";
pub const ACTION_EVALUATE: &str = "evaluate";
pub const ACTION_BYPASS: &str = "bypass";
pub const ACTION_ROUTE_OPTIONS: &str = "route-options";

pub const DNS_TYPE_UDP: &str = "udp";
pub const DNS_TYPE_TCP: &str = "tcp";
pub const DNS_TYPE_TLS: &str = "tls";
pub const DNS_TYPE_HTTPS: &str = "https";
pub const DNS_TYPE_QUIC: &str = "quic";
pub const DNS_TYPE_H3: &str = "h3";
pub const DNS_TYPE_HOSTS: &str = "hosts";
pub const DNS_TYPE_LOCAL: &str = "local";
pub const DNS_TYPE_FAKEIP: &str = "fakeip";
pub const DNS_TYPE_DHCP: &str = "dhcp";
pub const DNS_TYPE_MDNS: &str = "mdns";

pub const STRATEGY_PREFER_IPV4: &str = "prefer_ipv4";
pub const STRATEGY_PREFER_IPV6: &str = "prefer_ipv6";
pub const STRATEGY_IPV4_ONLY: &str = "ipv4_only";
pub const STRATEGY_IPV6_ONLY: &str = "ipv6_only";

/// Known inbound types (used for validation and diagnostics).
pub const INBOUND_TYPES: &[&str] = &[
    TYPE_TUN,
    TYPE_REDIRECT,
    TYPE_TPROXY,
    TYPE_DIRECT,
    TYPE_SOCKS,
    TYPE_HTTP,
    TYPE_MIXED,
    TYPE_SHADOWSOCKS,
    TYPE_VMESS,
    TYPE_VLESS,
    TYPE_TROJAN,
    TYPE_ANYTLS,
    TYPE_SHADOWTLS,
    TYPE_NAIVE,
    TYPE_HYSTERIA,
    TYPE_HYSTERIA2,
    TYPE_TUIC,
    TYPE_SSH,
    TYPE_SNELL,
];

/// Known outbound types.
pub const OUTBOUND_TYPES: &[&str] = &[
    TYPE_DIRECT,
    TYPE_BLOCK,
    TYPE_SOCKS,
    TYPE_HTTP,
    TYPE_SHADOWSOCKS,
    TYPE_VMESS,
    TYPE_VLESS,
    TYPE_TROJAN,
    TYPE_ANYTLS,
    TYPE_SHADOWTLS,
    TYPE_NAIVE,
    TYPE_HYSTERIA,
    TYPE_HYSTERIA2,
    TYPE_TUIC,
    TYPE_SSH,
    TYPE_TOR,
    TYPE_SNELL,
    TYPE_BRIDGE,
    TYPE_SELECTOR,
    TYPE_URLTEST,
    TYPE_FALLBACK,
    TYPE_LOADBALANCE,
];
