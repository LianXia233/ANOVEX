//! Port and port-range matcher.

use std::collections::HashSet;

#[derive(Debug, Default, Clone)]
pub struct PortSet {
    ports: HashSet<u16>,
    ranges: Vec<(u16, u16)>,
}

impl PortSet {
    pub fn build(ports: &[u16], ranges: &[String]) -> Result<Self, String> {
        let mut set = HashSet::with_capacity(ports.len());
        for port in ports {
            if *port == 0 {
                return Err("port must not be 0".into());
            }
            set.insert(*port);
        }
        let mut parsed = Vec::with_capacity(ranges.len());
        for range in ranges {
            parsed.push(parse_range(range)?);
        }
        parsed.sort_unstable();
        // Merge overlapping ranges.
        let mut merged: Vec<(u16, u16)> = Vec::with_capacity(parsed.len());
        for (start, end) in parsed {
            match merged.last_mut() {
                Some(last) if start <= last.1.saturating_add(1) => last.1 = last.1.max(end),
                _ => merged.push((start, end)),
            }
        }
        Ok(Self {
            ports: set,
            ranges: merged,
        })
    }

    pub fn is_empty(&self) -> bool {
        self.ports.is_empty() && self.ranges.is_empty()
    }

    pub fn matches(&self, port: u16) -> bool {
        if self.ports.contains(&port) {
            return true;
        }
        self.ranges
            .iter()
            .any(|(start, end)| port >= *start && port <= *end)
    }
}

pub fn parse_range(input: &str) -> Result<(u16, u16), String> {
    let s = input.trim();
    let (a, b) = if let Some((a, b)) = s.split_once('-') {
        (a, b)
    } else if let Some((a, b)) = s.split_once(':') {
        (a, b)
    } else {
        (s, s)
    };
    let start: u16 = a
        .trim()
        .parse()
        .map_err(|_| format!("invalid port range `{input}`"))?;
    let end: u16 = b
        .trim()
        .parse()
        .map_err(|_| format!("invalid port range `{input}`"))?;
    if start == 0 || end == 0 || start > end {
        return Err(format!("invalid port range `{input}`"));
    }
    Ok((start, end))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ports_and_ranges() {
        let set = PortSet::build(&[443, 80], &["8000-9000".into(), "22".into()]).unwrap();
        assert!(set.matches(443));
        assert!(set.matches(8443));
        assert!(set.matches(22));
        assert!(!set.matches(9091));
        assert!(!set.matches(21));
    }

    #[test]
    fn reject_bad_ranges() {
        assert!(parse_range("9000-8000").is_err());
        assert!(parse_range("0-10").is_err());
    }
}
