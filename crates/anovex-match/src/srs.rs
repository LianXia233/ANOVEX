//! Decoder for sing-box binary rule sets (SRS).
//!
//! Wire format (from sing-box `common/srs`):
//!   magic `SRS` (3 bytes) | version (u8) | zlib stream of:
//!     uvarint rule_count | rule_count * rule
//!   rule: u8 type (0 default, 1 logical) | items... | 0xFF | invert(u8)
//!   item: u8 tag | payload. Tags and payload encodings mirror sing-box `varbin`:
//!     uvarint, u16/u64 big-endian, string = uvarint count + (uvarint len + bytes)*.
//!
//! Only the default-rule item types that map onto anovex matchers are decoded; unknown items are
//! rejected with a clear error so a rule set is never silently under-applied. The decoded items
//! are converted into the same `SourceRule` representation used by the JSON source format and fed
//! through the existing compiler, guaranteeing identical matching semantics.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use flate2::read::ZlibDecoder;
use std::io::Read;

use crate::domain::DomainMatcher;
use crate::ip::IpMatcher;
use crate::port::PortSet;
use crate::rule::{CompiledRule, FieldMatcher, Matcher, RuleAction};
use crate::ruleset::{CompiledRuleSet, RuleSetError};

const MAGIC: &[u8; 3] = b"SRS";

// rule item tags (sing-box common/srs/binary.go)
const ITEM_QUERY_TYPE: u8 = 0;
const ITEM_NETWORK: u8 = 1;
const ITEM_DOMAIN: u8 = 2;
const ITEM_DOMAIN_KEYWORD: u8 = 3;
const ITEM_DOMAIN_REGEX: u8 = 4;
const ITEM_SOURCE_IPCIDR: u8 = 5;
const ITEM_IPCIDR: u8 = 6;
const ITEM_SOURCE_PORT: u8 = 7;
const ITEM_SOURCE_PORT_RANGE: u8 = 8;
const ITEM_PORT: u8 = 9;
const ITEM_PORT_RANGE: u8 = 10;
const ITEM_PROCESS_NAME: u8 = 11;
const ITEM_PROCESS_PATH: u8 = 12;
const ITEM_PACKAGE_NAME: u8 = 13;
const ITEM_WIFI_SSID: u8 = 14;
const ITEM_WIFI_BSSID: u8 = 15;
const ITEM_ADGUARD_DOMAIN: u8 = 16;
const ITEM_PROCESS_PATH_REGEX: u8 = 17;
const ITEM_NETWORK_TYPE: u8 = 18;
const ITEM_NETWORK_IS_EXPENSIVE: u8 = 19;
const ITEM_NETWORK_IS_CONSTRAINED: u8 = 20;
const ITEM_NETWORK_INTERFACE_ADDRESS: u8 = 21;
const ITEM_DEFAULT_INTERFACE_ADDRESS: u8 = 22;
const ITEM_PACKAGE_NAME_REGEX: u8 = 23;
const ITEM_FINAL: u8 = 0xFF;

#[derive(Debug, Default, Clone)]
struct SrsRule {
    query_type: Vec<u16>,
    network: Vec<String>,
    domain: Vec<String>,
    domain_suffix: Vec<String>,
    domain_keyword: Vec<String>,
    domain_regex: Vec<String>,
    ip_cidr: Vec<String>,
    source_ip_cidr: Vec<String>,
    port: Vec<u16>,
    port_range: Vec<String>,
    source_port: Vec<u16>,
    source_port_range: Vec<String>,
    process_name: Vec<String>,
    process_path: Vec<String>,
    process_path_regex: Vec<String>,
    invert: bool,
}

/// Parses a complete SRS file into a compiled rule set.
pub fn parse_srs(tag: &str, bytes: &[u8]) -> Result<CompiledRuleSet, RuleSetError> {
    if bytes.len() < 4 || &bytes[..3] != MAGIC {
        return Err(invalid(tag, "not a sing-box SRS rule set (bad magic)"));
    }
    let version = bytes[3];
    if version > 5 {
        return Err(invalid(tag, format!("unsupported SRS version {version}")));
    }
    // Rule sets may come from an arbitrary remote URL. Cap the decompressed size so a small
    // zlib bomb cannot exhaust memory (the process runs with panic=abort, so OOM is fatal).
    const MAX_SRS_DECOMPRESSED: u64 = 64 * 1024 * 1024;
    let mut decoder = ZlibDecoder::new(&bytes[4..]).take(MAX_SRS_DECOMPRESSED + 1);
    let mut plain = Vec::new();
    decoder
        .read_to_end(&mut plain)
        .map_err(|e| invalid(tag, format!("SRS zlib decompress: {e}")))?;
    if plain.len() as u64 > MAX_SRS_DECOMPRESSED {
        return Err(invalid(
            tag,
            format!("SRS decompressed size exceeds {MAX_SRS_DECOMPRESSED} bytes"),
        ));
    }
    let mut reader = Reader::new(&plain, tag);
    let count = reader.uvarint()?;
    if count > 1_000_000 {
        return Err(invalid(tag, "implausible SRS rule count"));
    }
    let mut rules = Vec::with_capacity(count.min(4096) as usize);
    let (aggregate_domains, aggregate_suffix, aggregate_ips) = {
        let mut exact = Vec::new();
        let mut suffix = Vec::new();
        let mut cidrs = Vec::new();
        for _ in 0..count {
            let rule = read_rule(&mut reader)?;
            exact.extend(rule.domain.iter().cloned());
            suffix.extend(rule.domain_suffix.iter().cloned());
            cidrs.extend(rule.ip_cidr.iter().cloned());
            rules.push(rule);
        }
        (exact, suffix, cidrs)
    };
    let no_strings: Vec<String> = Vec::new();
    let domains = DomainMatcher::build(
        &aggregate_domains,
        &aggregate_suffix,
        &no_strings,
        &no_strings,
    )
    .map_err(|e| invalid(tag, format!("SRS domain matcher: {e}")))?;
    let ips = IpMatcher::build(&aggregate_ips)
        .map_err(|e| invalid(tag, format!("SRS ip matcher: {e}")))?;
    let compiled: Vec<CompiledRule> = rules
        .into_iter()
        .enumerate()
        .map(|(idx, r)| compile_srs_rule(r, idx))
        .collect::<Result<_, _>>()?;
    Ok(CompiledRuleSet {
        tag: tag.to_string(),
        domains,
        ips,
        rules: compiled,
    })
}

fn compile_srs_rule(rule: SrsRule, idx: usize) -> Result<CompiledRule, RuleSetError> {
    let domains = DomainMatcher::build(
        &rule.domain,
        &rule.domain_suffix,
        &rule.domain_keyword,
        &rule.domain_regex,
    )
    .map_err(|e| RuleSetError::Invalid {
        tag: "srs".into(),
        message: format!("SRS rule domain: {e}"),
    })?;
    let ip_cidr = IpMatcher::build(&rule.ip_cidr).map_err(|e| RuleSetError::Invalid {
        tag: "srs".into(),
        message: format!("SRS rule ip_cidr: {e}"),
    })?;
    let source_ip_cidr =
        IpMatcher::build(&rule.source_ip_cidr).map_err(|e| RuleSetError::Invalid {
            tag: "srs".into(),
            message: format!("SRS rule source_ip_cidr: {e}"),
        })?;
    let ports =
        PortSet::build(&rule.port, &rule.port_range).map_err(|e| RuleSetError::Invalid {
            tag: "srs".into(),
            message: format!("SRS rule port: {e}"),
        })?;
    let source_ports = PortSet::build(&rule.source_port, &rule.source_port_range).map_err(|e| {
        RuleSetError::Invalid {
            tag: "srs".into(),
            message: format!("SRS rule source_port: {e}"),
        }
    })?;
    let has_condition = !domains.is_empty()
        || !ip_cidr.is_empty()
        || !source_ip_cidr.is_empty()
        || !ports.is_empty()
        || !source_ports.is_empty()
        || !rule.network.is_empty()
        || !rule.query_type.is_empty()
        || !rule.process_name.is_empty()
        || !rule.process_path.is_empty()
        || !rule.process_path_regex.is_empty();
    let regexes = rule
        .process_path_regex
        .iter()
        .map(|p| regex::Regex::new(p))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| RuleSetError::Invalid {
            tag: "srs".into(),
            message: format!("SRS rule process_path_regex: {e}"),
        })?;
    Ok(CompiledRule {
        matcher: Matcher::Fields(Box::new(FieldMatcher {
            domains,
            ip_cidr,
            source_ip_cidr,
            ports,
            source_ports,
            inbounds: None,
            networks: if rule.network.is_empty() {
                None
            } else {
                Some(rule.network)
            },
            protocols: None,
            process_names: if rule.process_name.is_empty() {
                None
            } else {
                Some(rule.process_name.into_iter().collect())
            },
            process_paths: if rule.process_path.is_empty() {
                None
            } else {
                Some(rule.process_path.into_iter().collect())
            },
            process_path_regex: regexes,
            query_types: if rule.query_type.is_empty() {
                None
            } else {
                Some(rule.query_type)
            },
            has_condition,
            ..Default::default()
        })),
        invert: rule.invert,
        action: RuleAction::NoAction,
        index: idx,
    })
}

fn invalid(tag: &str, msg: impl Into<String>) -> RuleSetError {
    RuleSetError::Invalid {
        tag: tag.to_string(),
        message: msg.into(),
    }
}

fn read_rule(r: &mut Reader<'_>) -> Result<SrsRule, RuleSetError> {
    let rule_type = r.u8()?;
    match rule_type {
        0 => read_default_rule(r),
        1 => Err(r.err("logical SRS rules are not supported")),
        other => Err(r.err(format!("unknown SRS rule type {other}"))),
    }
}

fn read_default_rule(r: &mut Reader<'_>) -> Result<SrsRule, RuleSetError> {
    let mut rule = SrsRule::default();
    loop {
        let tag = r.u8()?;
        if tag == ITEM_FINAL {
            rule.invert = r.u8()? != 0;
            break;
        }
        match tag {
            ITEM_QUERY_TYPE => rule.query_type = r.slice_u16()?,
            ITEM_NETWORK => rule.network = r.string_vec()?,
            ITEM_DOMAIN => {
                let (exact, suffix) = read_domain_matcher(r)?;
                rule.domain = exact;
                rule.domain_suffix = suffix;
            }
            ITEM_DOMAIN_KEYWORD => rule.domain_keyword = r.string_vec()?,
            ITEM_DOMAIN_REGEX => rule.domain_regex = r.string_vec()?,
            ITEM_SOURCE_IPCIDR => rule.source_ip_cidr = read_ipset(r)?,
            ITEM_IPCIDR => rule.ip_cidr = read_ipset(r)?,
            ITEM_SOURCE_PORT => rule.source_port = r.slice_u16()?,
            ITEM_SOURCE_PORT_RANGE => rule.source_port_range = r.string_vec()?,
            ITEM_PORT => rule.port = r.slice_u16()?,
            ITEM_PORT_RANGE => rule.port_range = r.string_vec()?,
            ITEM_PROCESS_NAME => rule.process_name = r.string_vec()?,
            ITEM_PROCESS_PATH => rule.process_path = r.string_vec()?,
            ITEM_PROCESS_PATH_REGEX => rule.process_path_regex = r.string_vec()?,
            ITEM_PACKAGE_NAME
            | ITEM_PACKAGE_NAME_REGEX
            | ITEM_WIFI_SSID
            | ITEM_WIFI_BSSID
            | ITEM_ADGUARD_DOMAIN
            | ITEM_NETWORK_TYPE
            | ITEM_NETWORK_INTERFACE_ADDRESS
            | ITEM_DEFAULT_INTERFACE_ADDRESS => {
                return Err(r.err(format!(
                    "unsupported SRS rule item 0x{tag:02X} (platform/Android specific)"
                )));
            }
            ITEM_NETWORK_IS_EXPENSIVE | ITEM_NETWORK_IS_CONSTRAINED => {
                // Boolean item with no payload; not applicable to this build, but safe to skip.
            }
            _ => return Err(r.err(format!("unknown SRS rule item 0x{tag:02X}"))),
        }
    }
    Ok(rule)
}

// ---- Reader ----------------------------------------------------------------

struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
    tag: String,
}

impl<'a> Reader<'a> {
    fn new(data: &'a [u8], tag: &str) -> Self {
        Self {
            data,
            pos: 0,
            tag: tag.to_string(),
        }
    }
    fn err(&self, msg: impl Into<String>) -> RuleSetError {
        invalid(&self.tag, format!("{} at byte {}", msg.into(), self.pos))
    }
    fn take(&mut self, n: usize) -> Result<&'a [u8], RuleSetError> {
        let end = self
            .pos
            .checked_add(n)
            .ok_or_else(|| self.err("length overflow"))?;
        if end > self.data.len() {
            return Err(self.err("unexpected end of SRS data"));
        }
        let out = &self.data[self.pos..end];
        self.pos = end;
        Ok(out)
    }
    fn u8(&mut self) -> Result<u8, RuleSetError> {
        Ok(self.take(1)?[0])
    }
    fn uvarint(&mut self) -> Result<u64, RuleSetError> {
        let mut value = 0u64;
        for shift in (0..64).step_by(7) {
            let b = self.u8()?;
            if shift == 63 && b > 1 {
                return Err(self.err("uvarint overflow"));
            }
            value |= ((b & 0x7F) as u64) << shift;
            if b & 0x80 == 0 {
                return Ok(value);
            }
        }
        Err(self.err("uvarint too long"))
    }
    fn u16_be(&mut self) -> Result<u16, RuleSetError> {
        let b = self.take(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }
    fn u64_be(&mut self) -> Result<u64, RuleSetError> {
        let b = self.take(8)?;
        Ok(u64::from_be_bytes(b.try_into().unwrap()))
    }
    fn slice_u16(&mut self) -> Result<Vec<u16>, RuleSetError> {
        let count = self.uvarint()?;
        if count > 1_000_000 {
            return Err(self.err("implausible u16 slice length"));
        }
        (0..count).map(|_| self.u16_be()).collect()
    }
    fn slice_u64(&mut self) -> Result<Vec<u64>, RuleSetError> {
        let count = self.uvarint()?;
        if count > 1_000_000 {
            return Err(self.err("implausible u64 slice length"));
        }
        (0..count).map(|_| self.u64_be()).collect()
    }
    fn bytes(&mut self) -> Result<Vec<u8>, RuleSetError> {
        let len = self.uvarint()?;
        if len > 64 * 1024 * 1024 {
            return Err(self.err("implausible byte slice length"));
        }
        Ok(self.take(len as usize)?.to_vec())
    }
    fn string_vec(&mut self) -> Result<Vec<String>, RuleSetError> {
        let count = self.uvarint()?;
        if count > 1_000_000 {
            return Err(self.err("implausible string count"));
        }
        let mut out = Vec::with_capacity(count.min(4096) as usize);
        for _ in 0..count {
            let bytes = self.bytes()?;
            out.push(
                String::from_utf8(bytes).map_err(|e| self.err(format!("invalid UTF-8: {e}")))?,
            );
        }
        Ok(out)
    }
}

// ---- domain succinct set ----------------------------------------------------

fn read_domain_matcher(r: &mut Reader<'_>) -> Result<(Vec<String>, Vec<String>), RuleSetError> {
    let _reserved = r.u8()?;
    let leaves = r.slice_u64()?;
    let label_bitmap = r.slice_u64()?;
    let labels = r.bytes()?;
    let keys = succinct_keys(&leaves, &label_bitmap, &labels, r)?;

    // sing-box Dump(): keys are stored reversed and prefixed with a control label.
    // '\r' (prefixLabel) and '\n' (rootLabel) both become domain suffixes; plain keys are exact.
    let mut domains: Vec<String> = Vec::new();
    let mut suffixes: Vec<String> = Vec::new();
    for key in keys {
        let reversed = reverse_domain(&key);
        match reversed.as_bytes().first().copied() {
            Some(b'\r') | Some(b'\n') => suffixes.push(reversed[1..].to_string()),
            _ if !reversed.is_empty() => domains.push(reversed),
            _ => {}
        }
    }
    // sing-box collapses `.example.com` prefix + exact `example.com` into suffix `example.com`.
    let exact_set: std::collections::HashSet<String> = domains.iter().cloned().collect();
    domains.retain(|d| !suffixes.iter().any(|s| s == d));
    for suffix in &mut suffixes {
        if let Some(stripped) = suffix.strip_prefix('.') {
            if exact_set.contains(stripped) {
                *suffix = stripped.to_string();
            }
        }
    }
    domains.sort();
    suffixes.sort();
    domains.dedup();
    suffixes.dedup();
    Ok((domains, suffixes))
}

fn reverse_domain(s: &str) -> String {
    let mut parts: Vec<&str> = s.split('.').collect();
    parts.reverse();
    parts.join(".")
}

fn get_bit(bm: &[u64], i: usize) -> bool {
    bm.get(i >> 6)
        .map(|w| (w >> (i & 63)) & 1 == 1)
        .unwrap_or(false)
}

/// O(1) rank/select index over a succinct bitmap.
///
/// The naive `count_zeros`/`select_ith_one` scanned the whole bitmap on every DFS step, which
/// made trie reconstruction quadratic in the number of nodes (a large SRS file stalled startup
/// for minutes). `prefix_ones[w]` stores the number of set bits in words `0..w`, and `ones`
/// lists every set-bit position once; both build in O(bits) with hardware popcount/tzcnt.
struct RankSelect {
    prefix_ones: Vec<usize>,
    ones: Vec<usize>,
}

impl RankSelect {
    fn new(bm: &[u64]) -> Self {
        let mut prefix_ones = Vec::with_capacity(bm.len() + 1);
        let mut ones = Vec::new();
        let mut total = 0usize;
        for (word_index, &word) in bm.iter().enumerate() {
            prefix_ones.push(total);
            let mut w = word;
            while w != 0 {
                let bit = w.trailing_zeros() as usize;
                ones.push(word_index * 64 + bit);
                w &= w - 1;
            }
            total += word.count_ones() as usize;
        }
        prefix_ones.push(total);
        Self { prefix_ones, ones }
    }

    /// Number of set bits in positions `[0, i)`.
    fn count_ones(&self, bm: &[u64], i: usize) -> usize {
        let word_index = i >> 6;
        let rem = i & 63;
        let mut total = self
            .prefix_ones
            .get(word_index)
            .copied()
            .unwrap_or_else(|| self.prefix_ones.last().copied().unwrap_or(0));
        if rem > 0 {
            if let Some(&word) = bm.get(word_index) {
                total += (word & ((1u64 << rem) - 1)).count_ones() as usize;
            }
        }
        total
    }

    fn count_zeros(&self, bm: &[u64], i: usize) -> usize {
        i.saturating_sub(self.count_ones(bm, i))
    }

    fn select_ith_one(&self, i: usize) -> usize {
        self.ones.get(i).copied().unwrap_or(usize::MAX)
    }
}

/// Reconstructs all keys stored in a succinct trie by walking the succinct bitmaps.
fn succinct_keys(
    leaves: &[u64],
    label_bitmap: &[u64],
    labels: &[u8],
    r: &Reader<'_>,
) -> Result<Vec<String>, RuleSetError> {
    let mut result = Vec::new();
    if get_bit(leaves, 0) {
        result.push(String::new());
    }
    let rank_select = RankSelect::new(label_bitmap);
    let mut current: Vec<u8> = Vec::new();
    // stack of (node_id, bm_index); mirrors sing-box succinctSet.keys() DFS.
    let mut stack: Vec<(usize, usize)> = vec![(0, 0)];
    // Every node is visited at most once and every bitmap bit at most once; allow headroom for
    // large rule sets while still rejecting a pathological/looping trie.
    let guard_limit = (labels.len() + label_bitmap.len() * 64)
        .saturating_mul(4)
        .max(1_000_000);
    let mut guard = 0usize;
    while !stack.is_empty() {
        guard += 1;
        if guard > guard_limit {
            return Err(r.err("succinct trie walk exceeded limit"));
        }
        let (node_id, bm_idx) = stack[stack.len() - 1];
        if get_bit(label_bitmap, bm_idx) {
            // end of this node: backtrack to parent and advance its cursor
            stack.pop();
            if let Some(top) = stack.last_mut() {
                top.1 += 1;
                current.pop();
            }
            continue;
        }
        let label_idx = bm_idx - node_id;
        let label = *labels
            .get(label_idx)
            .ok_or_else(|| r.err("succinct label index out of bounds"))?;
        current.push(label);
        let next_node_id = rank_select.count_zeros(label_bitmap, bm_idx + 1);
        if next_node_id == 0 {
            return Err(r.err("succinct trie invalid node id"));
        }
        let next_bm_idx = rank_select
            .select_ith_one(next_node_id - 1)
            .saturating_add(1);
        if get_bit(leaves, next_node_id) {
            result.push(String::from_utf8_lossy(&current).into_owned());
        }
        stack.push((next_node_id, next_bm_idx));
    }
    Ok(result)
}

// ---- ip set -----------------------------------------------------------------

fn read_ipset(r: &mut Reader<'_>) -> Result<Vec<String>, RuleSetError> {
    let version = r.u8()?;
    if version != 1 {
        return Err(r.err(format!("unsupported SRS IP set version {version}")));
    }
    let count = r.u64_be()?;
    if count > 1_000_000 {
        return Err(r.err("implausible IP range count"));
    }
    // `MAX_SRS_DECOMPRESSED` only bounds the *input*. A `(from, to)` pair costs ~10 bytes but
    // expands into as many as 62 CIDR strings (measured for `0.0.0.1-255.255.255.254`), so a
    // rule set a few kB large can produce hundreds of millions of `String`s and OOM the router
    // (which runs `panic = "abort"`). Bound the *output* independently of the input.
    const MAX_SRS_CIDRS: u64 = 250_000;
    let mut cidrs = Vec::new();
    for _ in 0..count {
        let from = read_ip(r)?;
        let to = read_ip(r)?;
        let parts = range_to_cidrs(from, to);
        if cidrs.len() as u64 + parts.len() as u64 > MAX_SRS_CIDRS {
            return Err(r.err(format!(
                "SRS IP set expands beyond {MAX_SRS_CIDRS} CIDR entries ({from}-{to})"
            )));
        }
        cidrs.extend(parts);
    }
    Ok(cidrs)
}

fn read_ip(r: &mut Reader<'_>) -> Result<IpAddr, RuleSetError> {
    let len = r.uvarint()?;
    let bytes = r.take(len as usize)?;
    match len {
        4 => Ok(IpAddr::V4(Ipv4Addr::new(
            bytes[0], bytes[1], bytes[2], bytes[3],
        ))),
        16 => {
            let mut arr = [0u8; 16];
            arr.copy_from_slice(bytes);
            Ok(IpAddr::V6(Ipv6Addr::from(arr)))
        }
        _ => Err(r.err(format!("invalid IP length {len}"))),
    }
}

/// Converts an inclusive IP range into the minimal set of CIDRs covering it.
fn range_to_cidrs(start: IpAddr, end: IpAddr) -> Vec<String> {
    match (start, end) {
        (IpAddr::V4(s), IpAddr::V4(e)) => {
            let from = u64::from(u32::from(s));
            let to = u64::from(u32::from(e));
            range_cidrs_v4(from, to)
                .into_iter()
                .map(|(base, bits)| format!("{}/{}", Ipv4Addr::from(base as u32), bits))
                .collect()
        }
        (IpAddr::V6(s), IpAddr::V6(e)) => {
            let from = u128::from(s);
            let to = u128::from(e);
            range_cidrs_v6(from, to)
                .into_iter()
                .map(|(base, bits)| format!("{}/{}", Ipv6Addr::from(base), bits))
                .collect()
        }
        _ => Vec::new(),
    }
}

/// Splits an IPv4 range into the largest aligned CIDR blocks covering it.
///
/// Works in `u64` so a `0.0.0.0–255.255.255.255` range cannot overflow/wrap into an infinite
/// loop (the previous implementation incremented `u32` and always emitted `/32` blocks).
fn range_cidrs_v4(start: u64, end: u64) -> Vec<(u64, u8)> {
    let mut result = Vec::new();
    let mut cur = start;
    while cur <= end {
        // Largest aligned power-of-two block (bits is the prefix length; /0 is largest).
        let mut bits = 0u8;
        loop {
            let size = 1u64 << (32 - bits);
            if cur.is_multiple_of(size) && cur + size - 1 <= end {
                break;
            }
            bits += 1;
        }
        let size = 1u64 << (32 - bits);
        result.push((cur, bits));
        cur += size;
    }
    result
}

/// IPv6 counterpart of [`range_cidrs_v4`]. A `/0` produces a single `(0, 0)` block.
fn range_cidrs_v6(start: u128, end: u128) -> Vec<(u128, u8)> {
    let mut result = Vec::new();
    let mut cur = start;
    while cur <= end {
        if cur == 0 && end == u128::MAX {
            result.push((0, 0));
            break;
        }
        // /0 handled above; start at /1 (the largest representable shifted size).
        let mut bits = 1u8;
        loop {
            let size = 1u128 << (128 - bits);
            if cur.is_multiple_of(size) && cur + size - 1 <= end {
                break;
            }
            bits += 1;
        }
        let size = 1u128 << (128 - bits);
        result.push((cur, bits));
        cur += size;
    }
    result
}

#[cfg(test)]
mod range_tests {
    use super::*;

    #[test]
    fn v4_aligned_range_becomes_one_cidr() {
        assert_eq!(
            range_cidrs_v4(0x0100_0000, 0x0100_00ff),
            vec![(0x0100_0000, 24)]
        );
    }

    #[test]
    fn v4_full_range_terminates_with_slash_zero() {
        assert_eq!(
            range_cidrs_v4(0, u64::from(u32::MAX)),
            vec![(0, 0)],
            "full IPv4 range must not wrap into an infinite loop"
        );
    }

    #[test]
    fn v4_unaligned_range_is_covered_exactly() {
        // 1.0.0.1 - 1.0.0.6 => /32, /31, /32, /32
        let blocks = range_cidrs_v4(0x0100_0001, 0x0100_0006);
        let mut covered = 0u64;
        for (_base, bits) in &blocks {
            covered += 1u64 << (32 - *bits as u64);
        }
        assert_eq!(covered, 6);
        assert_eq!(blocks.first(), Some(&(0x0100_0001, 32)));
        assert_eq!(blocks.last(), Some(&(0x0100_0006, 32)));
    }

    #[test]
    fn rank_select_matches_naive_scan() {
        // 3 words of pseudo-random bits with a forced short last word.
        let bm = vec![
            0b1011_0100_0000_0000_0000_0000_0000_0101u64,
            0u64,
            0b1111_0000_1111_0000_0000_0000_0000_0000u64,
        ];
        let rs = RankSelect::new(&bm);
        for i in 0..=bm.len() * 64 {
            let naive_zeros = (0..i).filter(|&idx| !get_bit(&bm, idx)).count();
            assert_eq!(rs.count_zeros(&bm, i), naive_zeros, "i={i}");
        }
        let naive_ones: Vec<usize> = (0..bm.len() * 64)
            .filter(|&idx| get_bit(&bm, idx))
            .collect();
        for (i, pos) in naive_ones.iter().enumerate() {
            assert_eq!(rs.select_ith_one(i), *pos, "i={i}");
        }
        assert_eq!(rs.select_ith_one(naive_ones.len()), usize::MAX);
    }

    #[test]
    fn v6_ranges_are_minimal_and_terminate() {
        assert_eq!(range_cidrs_v6(0, u128::MAX), vec![(0, 0)]);
        let blocks = range_cidrs_v6(
            0x2001_0db8_0000_0000_0000_0000_0000_0000,
            0x2001_0db8_0000_0000_0000_0000_0000_00ff,
        );
        assert_eq!(
            blocks,
            vec![(0x2001_0db8_0000_0000_0000_0000_0000_0000, 120)]
        );
    }
}
