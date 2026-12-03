//! Linux transparent-proxy platform helpers.
//!
//! Two independent concerns live here:
//!
//! 1. **Original destination recovery** — `SO_ORIGINAL_DST` (REDIRECT / nat REDIRECT) and
//!    `IP_TRANSPARENT` + `IP_RECVORIGDSTADDR` (TPROXY). Both are pure socket operations and are
//!    unit-testable on the original-destination decoding helpers.
//! 2. **Netfilter rule planning** — generation of the `iptables`/`nft` commands that steer
//!    traffic into a REDIRECT or TPROXY listener. Planning is side-effect free; applying the
//!    rules is deliberately left to the operator (or a privileged supervisor) because changing
//!    host firewall state is outside the core data plane's responsibility.

use std::net::SocketAddr;

use crate::dns_takeover::FirewallBackend;

/// A firewall command produced by a transparent-proxy plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleCommand {
    pub program: &'static str,
    pub args: Vec<String>,
}

/// Which kernel mechanism feeds a transparent inbound.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransparentMode {
    /// iptables/nftables REDIRECT (NAT-based, TCP + UDP, recovers dst via SO_ORIGINAL_DST).
    Redirect,
    /// iptables TPROXY (mark-based, TCP + UDP, recovers dst via IP_RECVORIGDSTADDR).
    Tproxy,
}

/// Parameters for netfilter rule generation.
#[derive(Debug, Clone)]
pub struct TransparentRuleConfig {
    pub mode: TransparentMode,
    /// Local port the transparent inbound listens on.
    pub listen_port: u16,
    /// FW mark used by TPROXY rules (ignored by REDIRECT).
    pub mark: u32,
    /// Interfaces whose traffic is intercepted; empty means every interface.
    pub include_interface: Vec<String>,
    /// TCP interception enabled.
    pub tcp: bool,
    /// UDP interception enabled.
    pub udp: bool,
}

impl TransparentRuleConfig {
    pub fn new(mode: TransparentMode, listen_port: u16) -> Self {
        Self {
            mode,
            listen_port,
            mark: 0x2a,
            include_interface: Vec::new(),
            tcp: true,
            udp: true,
        }
    }
}

fn match_args(cfg: &TransparentRuleConfig) -> Vec<String> {
    let mut args = Vec::new();
    for iface in &cfg.include_interface {
        args.push("-i".into());
        args.push(iface.clone());
    }
    args
}

/// Produces the rule commands for a transparent inbound. This function never touches the host.
pub fn plan_rules(cfg: &TransparentRuleConfig, backend: FirewallBackend) -> Vec<RuleCommand> {
    let mut out = Vec::new();
    match (cfg.mode, backend) {
        (TransparentMode::Redirect, FirewallBackend::Iptables) => {
            if cfg.tcp {
                let mut args = vec!["-t".into(), "nat".into(), "-A".into(), "OUTPUT".into()];
                args.extend(match_args(cfg));
                args.extend([
                    "-p".into(),
                    "tcp".into(),
                    "!".into(),
                    "--dport".into(),
                    cfg.listen_port.to_string(),
                    "-j".into(),
                    "REDIRECT".into(),
                    "--to-ports".into(),
                    cfg.listen_port.to_string(),
                ]);
                out.push(RuleCommand {
                    program: "iptables",
                    args,
                });
            }
            if cfg.udp {
                let mut args = vec!["-t".into(), "nat".into(), "-A".into(), "OUTPUT".into()];
                args.extend(match_args(cfg));
                args.extend([
                    "-p".into(),
                    "udp".into(),
                    "!".into(),
                    "--dport".into(),
                    cfg.listen_port.to_string(),
                    "-j".into(),
                    "REDIRECT".into(),
                    "--to-ports".into(),
                    cfg.listen_port.to_string(),
                ]);
                out.push(RuleCommand {
                    program: "iptables",
                    args,
                });
            }
        }
        (TransparentMode::Redirect, FirewallBackend::Nftables) => {
            let mut script = String::from(
                "table inet anovex { chain redirect { type nat hook output priority -100; }\n",
            );
            if cfg.tcp {
                script.push_str(&format!(
                    "  ip protocol tcp tcp dport != {} redirect to :{}\n",
                    cfg.listen_port, cfg.listen_port
                ));
            }
            if cfg.udp {
                script.push_str(&format!(
                    "  ip protocol udp udp dport != {} redirect to :{}\n",
                    cfg.listen_port, cfg.listen_port
                ));
            }
            script.push_str("}\n");
            out.push(RuleCommand {
                program: "nft",
                args: vec!["-f".into(), "-".into(), script],
            });
        }
        (TransparentMode::Tproxy, FirewallBackend::Iptables) => {
            if cfg.tcp {
                let mut args = vec![
                    "-t".into(),
                    "mangle".into(),
                    "-A".into(),
                    "PREROUTING".into(),
                ];
                args.extend(match_args(cfg));
                args.extend([
                    "-p".into(),
                    "tcp".into(),
                    "-j".into(),
                    "TPROXY".into(),
                    "--on-port".into(),
                    cfg.listen_port.to_string(),
                    "--tproxy-mark".into(),
                    cfg.mark.to_string(),
                ]);
                out.push(RuleCommand {
                    program: "iptables",
                    args,
                });
            }
            if cfg.udp {
                let mut args = vec![
                    "-t".into(),
                    "mangle".into(),
                    "-A".into(),
                    "PREROUTING".into(),
                ];
                args.extend(match_args(cfg));
                args.extend([
                    "-p".into(),
                    "udp".into(),
                    "-j".into(),
                    "TPROXY".into(),
                    "--on-port".into(),
                    cfg.listen_port.to_string(),
                    "--tproxy-mark".into(),
                    cfg.mark.to_string(),
                ]);
                out.push(RuleCommand {
                    program: "iptables",
                    args,
                });
            }
            // Route marked packets to the local stack; required for TPROXY to accept them.
            out.push(RuleCommand {
                program: "ip",
                args: vec![
                    "rule".into(),
                    "add".into(),
                    "fwmark".into(),
                    cfg.mark.to_string(),
                    "lookup".into(),
                    cfg.mark.to_string(),
                ],
            });
            out.push(RuleCommand {
                program: "ip",
                args: vec![
                    "route".into(),
                    "add".into(),
                    "local".into(),
                    "default".into(),
                    "dev".into(),
                    "lo".into(),
                    "table".into(),
                    cfg.mark.to_string(),
                ],
            });
        }
        (TransparentMode::Tproxy, FirewallBackend::Nftables) => {
            let mut script = String::from("table inet anovex { chain tproxy { type filter hook prerouting priority mangle; }\n");
            if cfg.tcp {
                script.push_str(&format!(
                    "  tcp dport != {} tproxy ip to :{} mark set {}\n",
                    cfg.listen_port, cfg.listen_port, cfg.mark
                ));
            }
            if cfg.udp {
                script.push_str(&format!(
                    "  udp dport != {} tproxy ip to :{} mark set {}\n",
                    cfg.listen_port, cfg.listen_port, cfg.mark
                ));
            }
            script.push_str("}\n");
            out.push(RuleCommand {
                program: "nft",
                args: vec!["-f".into(), "-".into(), script],
            });
        }
    }
    out
}

/// Decodes an IPv4 `SO_ORIGINAL_DST` sockaddr returned by the kernel into a `SocketAddr`.
/// Kept pure so the byte ordering can be tested without a live NAT rule.
pub fn decode_original_dst_v4(raw: &[u8]) -> Option<SocketAddr> {
    if raw.len() < 8 {
        return None;
    }
    // sockaddr_in: family(2) port(2, network order) addr(4, network order)
    // AF_INET is 2 on both POSIX and Winsock; use the literal so this pure decoder
    // also compiles on Windows targets, where libc does not define AF_INET.
    const AF_INET: u16 = 2;
    let family = u16::from_ne_bytes([raw[0], raw[1]]);
    if family != AF_INET {
        return None;
    }
    let port = u16::from_be_bytes([raw[2], raw[3]]);
    let ip = std::net::Ipv4Addr::new(raw[4], raw[5], raw[6], raw[7]);
    Some(SocketAddr::from((ip, port)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decode_original_dst_v4_parses_network_order() {
        // family=AF_INET(2), port=8080 (0x1f90), addr=127.0.0.1
        let bytes = [2u8, 0, 0x1f, 0x90, 127, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0];
        let addr = decode_original_dst_v4(&bytes).unwrap();
        assert_eq!(addr, SocketAddr::from(([127, 0, 0, 1], 8080)));
    }

    #[test]
    fn decode_original_dst_v4_rejects_bad_family_and_short_input() {
        assert!(decode_original_dst_v4(&[0, 0, 0, 0, 0, 0, 0, 0]).is_none());
        assert!(decode_original_dst_v4(&[3, 0, 0x1f, 0x90, 127, 0, 0, 1]).is_none());
        assert!(decode_original_dst_v4(&[2, 0]).is_none());
    }

    #[test]
    fn redirect_plan_includes_tcp_and_udp() {
        let cfg = TransparentRuleConfig::new(TransparentMode::Redirect, 2080);
        let ipt = plan_rules(&cfg, FirewallBackend::Iptables);
        assert_eq!(ipt.len(), 2);
        assert!(ipt[0].args.iter().any(|a| a == "REDIRECT"));
        assert!(ipt[0].args.iter().any(|a| a == "tcp"));
        assert!(ipt[1].args.iter().any(|a| a == "udp"));

        let nft = plan_rules(&cfg, FirewallBackend::Nftables);
        assert_eq!(nft.len(), 1);
        let script = &nft[0].args[2];
        assert!(script.contains("tcp dport != 2080 redirect to :2080"));
        assert!(script.contains("udp dport != 2080 redirect to :2080"));
    }

    #[test]
    fn tproxy_plan_includes_mark_and_policy_routing() {
        let cfg = TransparentRuleConfig::new(TransparentMode::Tproxy, 2081);
        let ipt = plan_rules(&cfg, FirewallBackend::Iptables);
        assert_eq!(ipt.len(), 4, "tcp + udp TPROXY + ip rule + ip route");
        assert!(ipt[0].args.iter().any(|a| a == "TPROXY"));
        assert!(ipt[2].args.iter().any(|a| a == "fwmark"));
        assert!(ipt[3].args.iter().any(|a| a == "local"));
    }

    #[test]
    fn plan_honours_network_selection() {
        let mut cfg = TransparentRuleConfig::new(TransparentMode::Redirect, 2080);
        cfg.udp = false;
        assert_eq!(plan_rules(&cfg, FirewallBackend::Iptables).len(), 1);
    }
}
