//! Static host mappings (`hosts` DNS transport and `/etc/hosts` parsing).

use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;
use std::path::Path;

#[derive(Debug, Clone, Default)]
pub struct Hosts {
    map: HashMap<String, Vec<IpAddr>>,
}

impl Hosts {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&mut self, domain: &str, ips: Vec<IpAddr>) {
        let key = domain.trim().trim_end_matches('.').to_ascii_lowercase();
        if !key.is_empty() {
            self.map.insert(key, ips);
        }
    }

    pub fn lookup(&self, domain: &str) -> Option<&[IpAddr]> {
        self.map.get(domain).map(|v| v.as_slice())
    }

    pub fn merge(&mut self, other: Hosts) {
        self.map.extend(other.map);
    }

    pub fn len(&self) -> usize {
        self.map.len()
    }

    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }

    /// Builds a host table from `dns.servers[].predefined`.
    pub fn from_predefined(predefined: &BTreeMap<String, Vec<String>>) -> Result<Self, String> {
        let mut hosts = Hosts::new();
        for (domain, values) in predefined {
            let mut ips = Vec::with_capacity(values.len());
            for value in values {
                let ip: IpAddr = value
                    .parse()
                    .map_err(|_| format!("hosts entry `{domain}` has invalid IP `{value}`"))?;
                ips.push(ip);
            }
            hosts.insert(domain, ips);
        }
        Ok(hosts)
    }

    /// Parses a hosts-file style file (`ip hostname [hostname...]`).
    pub fn from_file(path: &Path) -> std::io::Result<Self> {
        let text = std::fs::read_to_string(path)?;
        Ok(Self::parse(&text))
    }

    pub fn parse(text: &str) -> Self {
        let mut hosts = Hosts::new();
        for line in text.lines() {
            let line = line.split('#').next().unwrap_or("").trim();
            if line.is_empty() {
                continue;
            }
            let mut parts = line.split_whitespace();
            let Some(ip) = parts.next() else { continue };
            let Ok(ip) = ip.parse::<IpAddr>() else {
                continue;
            };
            for name in parts {
                hosts
                    .map
                    .entry(name.trim_end_matches('.').to_ascii_lowercase())
                    .or_default()
                    .push(ip);
            }
        }
        hosts
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_hosts_file() {
        let text = "\
# comment
127.0.0.1 localhost local
::1 ip6-localhost
10.0.0.1 internal.example.com
";
        let hosts = Hosts::parse(text);
        assert_eq!(
            hosts.lookup("localhost").unwrap(),
            &[IpAddr::from([127, 0, 0, 1])]
        );
        assert_eq!(hosts.len(), 4);
        assert!(hosts.lookup("missing").is_none());
    }

    #[test]
    fn predefined_table() {
        let mut map = BTreeMap::new();
        map.insert("example.com".to_string(), vec!["1.2.3.4".to_string()]);
        let hosts = Hosts::from_predefined(&map).unwrap();
        assert_eq!(
            hosts.lookup("example.com").unwrap()[0].to_string(),
            "1.2.3.4"
        );
    }
}
