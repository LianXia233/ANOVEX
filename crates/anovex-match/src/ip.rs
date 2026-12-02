//! IP CIDR matcher with sorted, merged intervals and O(log n) lookups.

use std::net::IpAddr;

use ipnet::IpNet;

#[derive(Debug, Default, Clone)]
pub struct IpMatcher {
    v4: Vec<(u32, u32)>,
    v6: Vec<(u128, u128)>,
}

impl IpMatcher {
    pub fn build(cidrs: &[String]) -> Result<Self, String> {
        let mut v4 = Vec::new();
        let mut v6 = Vec::new();
        for cidr in cidrs {
            let net: IpNet = cidr
                .parse()
                .map_err(|e| format!("invalid CIDR `{cidr}`: {e}"))?;
            match net {
                IpNet::V4(net) => {
                    let start = u32::from(net.network());
                    let end = u32::from(net.broadcast());
                    v4.push((start, end));
                }
                IpNet::V6(net) => {
                    let start = u128::from(net.network());
                    let end = last_v6(net);
                    v6.push((start, end));
                }
            }
        }
        Ok(Self {
            v4: merge(v4),
            v6: merge(v6),
        })
    }

    pub fn is_empty(&self) -> bool {
        self.v4.is_empty() && self.v6.is_empty()
    }

    pub fn len(&self) -> usize {
        self.v4.len() + self.v6.len()
    }

    pub fn matches(&self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(v4) => contains(&self.v4, u32::from(v4)),
            IpAddr::V6(v6) => contains(&self.v6, u128::from(v6)),
        }
    }
}

fn last_v6(net: ipnet::Ipv6Net) -> u128 {
    let host_bits = 128 - net.prefix_len() as u32;
    let start = u128::from(net.network());
    if host_bits == 128 {
        u128::MAX
    } else {
        start | ((1u128 << host_bits) - 1)
    }
}

fn merge<T: Ord + Copy>(mut ranges: Vec<(T, T)>) -> Vec<(T, T)> {
    if ranges.is_empty() {
        return ranges;
    }
    ranges.sort_unstable();
    let mut out: Vec<(T, T)> = Vec::with_capacity(ranges.len());
    for (start, end) in ranges {
        match out.last_mut() {
            Some(last) if start <= last.1 => {
                // Overlapping or adjacent: expand. `Ord` only, so compare via <= and keep max.
                if end > last.1 {
                    last.1 = end;
                }
            }
            _ => out.push((start, end)),
        }
    }
    out
}

fn contains<T: Ord + Copy>(ranges: &[(T, T)], value: T) -> bool {
    if ranges.is_empty() {
        return false;
    }
    // Find the last range whose start <= value.
    let idx = ranges.partition_point(|(start, _)| *start <= value);
    if idx == 0 {
        return false;
    }
    let (_, end) = ranges[idx - 1];
    value <= end
}

/// RFC 1918 / link-local / loopback / CGNAT style private ranges.
pub fn is_private_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_documentation()
                || v4.octets()[0] == 100 && (64..128).contains(&v4.octets()[1])
        }
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_unspecified()
                || (v6.segments()[0] & 0xFE00) == 0xFC00 // unique local
                || (v6.segments()[0] & 0xFFC0) == 0xFE80 // link local
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn v4_interval_lookup() {
        let m = IpMatcher::build(&["10.0.0.0/8".into(), "192.168.1.0/24".into()]).unwrap();
        assert!(m.matches("10.1.2.3".parse().unwrap()));
        assert!(m.matches("192.168.1.255".parse().unwrap()));
        assert!(!m.matches("192.168.2.1".parse().unwrap()));
        assert!(!m.matches("11.0.0.1".parse().unwrap()));
    }

    #[test]
    fn merged_overlapping() {
        let m = IpMatcher::build(&["10.0.0.0/9".into(), "10.128.0.0/9".into()]).unwrap();
        assert_eq!(m.v4.len(), 2, "adjacent ranges stay separate intervals");
        assert!(m.matches("10.10.0.1".parse().unwrap()));
        assert!(m.matches("10.255.0.1".parse().unwrap()));
    }

    #[test]
    fn v6_lookup() {
        let m = IpMatcher::build(&["2001:db8::/32".into()]).unwrap();
        assert!(m.matches("2001:db8:1::1".parse().unwrap()));
        assert!(!m.matches("2001:db9::1".parse().unwrap()));
    }

    #[test]
    fn private_detection() {
        assert!(is_private_ip("127.0.0.1".parse().unwrap()));
        assert!(is_private_ip("192.168.1.1".parse().unwrap()));
        assert!(is_private_ip("100.64.1.1".parse().unwrap()));
        assert!(!is_private_ip("8.8.8.8".parse().unwrap()));
    }
}
