use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::str::FromStr;

use serde::{Deserialize, Serialize};

/// Target address in the shape used by SOCKS / proxy protocols: a host (domain or IP) plus port.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(untagged)]
pub enum SocksAddr {
    Domain(String, u16),
    Ip(IpAddr, u16),
}

impl SocksAddr {
    pub fn new_ip(ip: IpAddr, port: u16) -> Self {
        SocksAddr::Ip(ip, port)
    }

    pub fn new_domain(domain: impl Into<String>, port: u16) -> Self {
        SocksAddr::Domain(domain.into(), port)
    }

    pub fn unspecified_v4(port: u16) -> Self {
        SocksAddr::Ip(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port)
    }

    pub fn port(&self) -> u16 {
        match self {
            SocksAddr::Domain(_, p) | SocksAddr::Ip(_, p) => *p,
        }
    }

    pub fn set_port(&mut self, port: u16) {
        match self {
            SocksAddr::Domain(_, p) | SocksAddr::Ip(_, p) => *p = port,
        }
    }

    /// Host part without port, formatted. Allocates only for IP variants.
    pub fn host_string(&self) -> String {
        match self {
            SocksAddr::Domain(d, _) => d.clone(),
            SocksAddr::Ip(ip, _) => ip.to_string(),
        }
    }

    pub fn is_domain(&self) -> bool {
        matches!(self, SocksAddr::Domain(_, _))
    }

    pub fn is_ip(&self) -> bool {
        matches!(self, SocksAddr::Ip(_, _))
    }

    pub fn ip(&self) -> Option<IpAddr> {
        match self {
            SocksAddr::Ip(ip, _) => Some(*ip),
            _ => None,
        }
    }

    pub fn domain(&self) -> Option<&str> {
        match self {
            SocksAddr::Domain(d, _) => Some(d.as_str()),
            _ => None,
        }
    }

    /// Returns a socket address when the target is already an IP.
    pub fn as_socket_addr(&self) -> Option<SocketAddr> {
        match self {
            SocksAddr::Ip(ip, port) => Some(SocketAddr::new(*ip, *port)),
            _ => None,
        }
    }

    pub fn to_socket_addr(&self) -> Option<SocketAddr> {
        self.as_socket_addr()
    }
}

impl fmt::Display for SocksAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SocksAddr::Domain(host, port) => write!(f, "{host}:{port}"),
            SocksAddr::Ip(IpAddr::V4(ip), port) => write!(f, "{ip}:{port}"),
            SocksAddr::Ip(IpAddr::V6(ip), port) => write!(f, "[{ip}]:{port}"),
        }
    }
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum AddrParseError {
    #[error("missing port separator")]
    MissingPort,
    #[error("invalid port: {0}")]
    InvalidPort(String),
    #[error("invalid IP address: {0}")]
    InvalidIp(String),
    #[error("empty host")]
    EmptyHost,
}

impl FromStr for SocksAddr {
    type Err = AddrParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let s = s.trim();
        if s.is_empty() {
            return Err(AddrParseError::EmptyHost);
        }
        if let Some(rest) = s.strip_prefix('[') {
            // [ipv6]:port
            let (host, tail) = rest
                .split_once(']')
                .ok_or(AddrParseError::InvalidIp(s.to_string()))?;
            let host: Ipv6Addr = host
                .parse()
                .map_err(|_| AddrParseError::InvalidIp(host.to_string()))?;
            let port_part = tail.strip_prefix(':').ok_or(AddrParseError::MissingPort)?;
            let port = parse_port(port_part)?;
            return Ok(SocksAddr::Ip(IpAddr::V6(host), port));
        }
        let (host, port_part) = s.rsplit_once(':').ok_or(AddrParseError::MissingPort)?;
        let port = parse_port(port_part)?;
        if host.is_empty() {
            return Err(AddrParseError::EmptyHost);
        }
        // Bare IPv6 without brackets is rejected to avoid ambiguity.
        if host.contains(':') {
            return Err(AddrParseError::InvalidIp(host.to_string()));
        }
        match host.parse::<IpAddr>() {
            Ok(ip) => Ok(SocksAddr::Ip(ip, port)),
            Err(_) => Ok(SocksAddr::Domain(host.to_string(), port)),
        }
    }
}

fn parse_port(s: &str) -> Result<u16, AddrParseError> {
    if s.is_empty() {
        return Err(AddrParseError::MissingPort);
    }
    s.parse::<u16>()
        .map_err(|_| AddrParseError::InvalidPort(s.to_string()))
}

/// Parses a listen address. Empty host means "unspecified" (dual-stack default).
pub fn parse_listen_addr(listen: &str, port: u16) -> Result<SocksAddr, AddrParseError> {
    let listen = listen.trim();
    if listen.is_empty() {
        return Ok(SocksAddr::unspecified_v4(port));
    }
    match listen.parse::<IpAddr>() {
        Ok(ip) => Ok(SocksAddr::Ip(ip, port)),
        Err(_) => {
            if listen.contains(':') {
                Err(AddrParseError::InvalidIp(listen.to_string()))
            } else {
                Ok(SocksAddr::Domain(listen.to_string(), port))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_ipv4() {
        let a: SocksAddr = "127.0.0.1:1080".parse().unwrap();
        assert_eq!(
            a,
            SocksAddr::Ip(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 1080)
        );
        assert_eq!(a.to_string(), "127.0.0.1:1080");
    }

    #[test]
    fn parse_domain() {
        let a: SocksAddr = "example.com:443".parse().unwrap();
        assert_eq!(a, SocksAddr::Domain("example.com".into(), 443));
        assert_eq!(a.port(), 443);
        assert!(a.is_domain());
    }

    #[test]
    fn parse_ipv6_bracket() {
        let a: SocksAddr = "[2001:db8::1]:53".parse().unwrap();
        assert_eq!(a, SocksAddr::Ip("2001:db8::1".parse().unwrap(), 53));
        assert_eq!(a.to_string(), "[2001:db8::1]:53");
    }

    #[test]
    fn reject_bare_ipv6() {
        assert!("2001:db8::1:53".parse::<SocksAddr>().is_err());
    }

    #[test]
    fn reject_bad_port() {
        assert!("example.com:99999".parse::<SocksAddr>().is_err());
        assert!("example.com".parse::<SocksAddr>().is_err());
    }

    #[test]
    fn listen_addr_empty_host() {
        let a = parse_listen_addr("", 5353).unwrap();
        assert_eq!(a.port(), 5353);
        assert!(a.ip().unwrap().is_unspecified());
    }
}
