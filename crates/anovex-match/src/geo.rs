//! Legacy GeoIP / GeoSite databases (`geoip.dat` / `geosite.dat`).
//!
//! These files are protobuf-encoded lists of country/category entries. They are decoded here
//! with a small, dependency-free protobuf wire reader (only varints and length-delimited
//! fields are needed), then compiled into the existing [`IpMatcher`] / [`DomainMatcher`]
//! so geo references in rules share the same matching semantics as plain CIDR/domain rules.
//!
//! Wire schema (v2fly / xray):
//! ```text
//! message CIDR        { bytes ip = 1; uint32 prefix = 2; }
//! message GeoIP       { string country_code = 1; repeated CIDR cidr = 2; }
//! message GeoIPList   { repeated GeoIP entry = 1; }
//! message DomainObject {
//!   enum Type { Plain = 0; Regex = 1; Domain = 2; Full = 3; }
//!   Type type = 1; string value = 2; repeated Attribute attribute = 3;
//! }
//! message GeoSite     { string country_code = 1; repeated DomainObject domain = 2; }
//! message GeoSiteList { repeated GeoSite entry = 1; }
//! ```

use std::collections::HashMap;
use std::net::IpAddr;

use crate::domain::DomainMatcher;
use crate::ip::IpMatcher;

#[derive(Debug, thiserror::Error)]
pub enum GeoError {
    #[error("geo database `{tag}`: truncated or malformed protobuf: {message}")]
    Malformed { tag: String, message: String },
    #[error("geo database `{tag}`: invalid IP/CIDR: {message}")]
    InvalidEntry { tag: String, message: String },
}

/// A lightweight protobuf wire reader. It yields `(field_number, wire_type, value)` where
/// value is either a varint or a length-delimited byte slice, and skips unknown fields.
struct Wire<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Wire<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn varint(&mut self) -> Result<u64, String> {
        let mut value = 0u64;
        for shift in (0..70).step_by(7) {
            let byte = *self
                .buf
                .get(self.pos)
                .ok_or_else(|| "unexpected end of varint".to_string())?;
            self.pos += 1;
            if shift == 63 && byte > 1 {
                return Err("varint overflow".into());
            }
            value |= u64::from(byte & 0x7f) << shift;
            if byte & 0x80 == 0 {
                return Ok(value);
            }
        }
        Err("varint too long".into())
    }

    fn bytes(&mut self) -> Result<&'a [u8], String> {
        let len = self.varint()? as usize;
        let end = self
            .pos
            .checked_add(len)
            .ok_or_else(|| "length overflow".to_string())?;
        let slice = self
            .buf
            .get(self.pos..end)
            .ok_or_else(|| format!("field length {len} exceeds remaining bytes"))?;
        self.pos = end;
        Ok(slice)
    }

    /// Iterates fields, calling `visit` for each. `visit` receives field number, wire type,
    /// a varint value (for wire types 0/5) and a byte slice (for wire type 2).
    fn fields<F>(&mut self, mut visit: F) -> Result<(), String>
    where
        F: FnMut(u32, u8, u64, &'a [u8]) -> Result<(), String>,
    {
        while self.pos < self.buf.len() {
            let key = self.varint()?;
            let field = (key >> 3) as u32;
            let wire = (key & 0x07) as u8;
            if field == 0 {
                return Err("invalid field number 0".into());
            }
            match wire {
                0 => {
                    let value = self.varint()?;
                    visit(field, wire, value, &[])?;
                }
                2 => {
                    let value = self.bytes()?;
                    visit(field, wire, 0, value)?;
                }
                1 => {
                    let end = self.pos.checked_add(8).ok_or("length overflow")?;
                    self.buf
                        .get(self.pos..end)
                        .ok_or("truncated fixed64 field")?;
                    self.pos = end;
                }
                5 => {
                    let end = self.pos.checked_add(4).ok_or("length overflow")?;
                    self.buf
                        .get(self.pos..end)
                        .ok_or("truncated fixed32 field")?;
                    self.pos = end;
                }
                other => return Err(format!("unsupported wire type {other}")),
            }
        }
        Ok(())
    }
}

/// Converts a protobuf `bytes ip` + `uint32 prefix` pair into a CIDR string understood by
/// [`IpMatcher`]. IPv4 is 4 bytes, IPv6 is 16 bytes.
fn cidr_string(ip: &[u8], prefix: u32) -> Result<String, String> {
    let addr = match ip.len() {
        4 => {
            let octets: [u8; 4] = ip.try_into().map_err(|_| "bad IPv4 length".to_string())?;
            IpAddr::from(octets)
        }
        16 => {
            let octets: [u8; 16] = ip.try_into().map_err(|_| "bad IPv6 length".to_string())?;
            IpAddr::from(octets)
        }
        other => return Err(format!("IP address has {other} bytes, expected 4 or 16")),
    };
    let max = if addr.is_ipv4() { 32 } else { 128 };
    if prefix > max {
        return Err(format!("prefix {prefix} exceeds max {max}"));
    }
    Ok(format!("{addr}/{prefix}"))
}

/// Parses a `geoip.dat` (GeoIPList) into a map of tag -> compiled CIDR matcher.
pub fn parse_geoip(tag: &str, bytes: &[u8]) -> Result<HashMap<String, IpMatcher>, GeoError> {
    let malformed = |message: String| GeoError::Malformed {
        tag: tag.to_string(),
        message,
    };
    let mut out: HashMap<String, Vec<String>> = HashMap::new();
    let mut top = Wire::new(bytes);
    top.fields(|field, _wire, _varint, value| {
        if field != 1 {
            return Ok(()); // skip unknown top-level fields
        }
        let mut entry = Wire::new(value);
        let mut country = String::new();
        let mut cidrs = Vec::new();
        entry.fields(|ef, _ew, _ev, ev| match ef {
            1 => {
                country = String::from_utf8_lossy(ev).into_owned();
                Ok(())
            }
            2 => {
                let mut cidr = Wire::new(ev);
                let mut ip_bytes: &[u8] = &[];
                let mut prefix = 0u64;
                cidr.fields(|cf, _cw, cv, cvb| match cf {
                    1 => {
                        ip_bytes = cvb;
                        Ok(())
                    }
                    2 => {
                        prefix = cv;
                        Ok(())
                    }
                    _ => Ok(()),
                })?;
                let cidr = cidr_string(ip_bytes, prefix as u32)?;
                cidrs.push(cidr);
                Ok(())
            }
            _ => Ok(()),
        })?;
        if !country.is_empty() {
            out.entry(country.to_ascii_lowercase())
                .or_default()
                .extend(cidrs);
        }
        Ok(())
    })
    .map_err(malformed)?;

    let mut result = HashMap::with_capacity(out.len());
    for (name, cidrs) in out {
        let matcher = IpMatcher::build(&cidrs).map_err(|message| GeoError::InvalidEntry {
            tag: tag.to_string(),
            message: format!("{name}: {message}"),
        })?;
        result.insert(name, matcher);
    }
    Ok(result)
}

/// Raw domain buckets while parsing: (exact, suffix, keyword, regex).
type DomainBuckets = (Vec<String>, Vec<String>, Vec<String>, Vec<String>);

/// Parses a `geosite.dat` (GeoSiteList) into a map of tag -> compiled domain matcher.
/// Domain types map onto the existing matcher buckets:
/// `Full` -> exact, `Domain` -> suffix, `Plain` -> keyword, `Regex` -> regex.
pub fn parse_geosite(tag: &str, bytes: &[u8]) -> Result<HashMap<String, DomainMatcher>, GeoError> {
    let malformed = |message: String| GeoError::Malformed {
        tag: tag.to_string(),
        message,
    };
    let mut out: HashMap<String, DomainBuckets> = HashMap::new();
    let mut top = Wire::new(bytes);
    top.fields(|field, _wire, _varint, value| {
        if field != 1 {
            return Ok(());
        }
        let mut entry = Wire::new(value);
        let mut category = String::new();
        let mut exact = Vec::new();
        let mut suffix = Vec::new();
        let mut keyword = Vec::new();
        let mut regex = Vec::new();
        entry.fields(|ef, _ew, _ev, ev| match ef {
            1 => {
                category = String::from_utf8_lossy(ev).into_owned();
                Ok(())
            }
            2 => {
                let mut domain = Wire::new(ev);
                let mut dtype = 0u64;
                let mut dvalue = String::new();
                domain.fields(|df, _dw, dv, dvb| match df {
                    1 => {
                        dtype = dv;
                        Ok(())
                    }
                    2 => {
                        dvalue = String::from_utf8_lossy(dvb).into_owned();
                        Ok(())
                    }
                    _ => Ok(()), // skip attributes (field 3) and unknown
                })?;
                if dvalue.is_empty() {
                    return Ok(());
                }
                match dtype {
                    0 => keyword.push(dvalue), // Plain
                    1 => regex.push(dvalue),   // Regex
                    2 => suffix.push(dvalue),  // Domain (root + subdomains)
                    3 => exact.push(dvalue),   // Full
                    _ => {}
                }
                Ok(())
            }
            _ => Ok(()),
        })?;
        if !category.is_empty() {
            let bucket = out.entry(category.to_ascii_lowercase()).or_default();
            bucket.0.extend(exact);
            bucket.1.extend(suffix);
            bucket.2.extend(keyword);
            bucket.3.extend(regex);
        }
        Ok(())
    })
    .map_err(malformed)?;

    let mut result = HashMap::with_capacity(out.len());
    for (name, (exact, suffix, keyword, regex)) in out {
        let matcher =
            DomainMatcher::build(&exact, &suffix, &keyword, &regex).map_err(|message| {
                GeoError::InvalidEntry {
                    tag: tag.to_string(),
                    message: format!("{name}: {message}"),
                }
            })?;
        result.insert(name, matcher);
    }
    Ok(result)
}

/// A loaded pair of legacy geo databases, shared across all route matches.
#[derive(Debug, Default)]
pub struct GeoDatabase {
    ip: HashMap<String, IpMatcher>,
    site: HashMap<String, DomainMatcher>,
}

impl GeoDatabase {
    pub fn new() -> Self {
        Self::default()
    }

    /// Builds a database by reading `geoip.dat` / `geosite.dat` files. Either path may be
    /// omitted; a missing database simply contributes no entries.
    pub fn from_paths(
        geoip_path: Option<&str>,
        geosite_path: Option<&str>,
    ) -> Result<Self, GeoError> {
        let mut db = Self::new();
        if let Some(path) = geoip_path {
            let bytes = std::fs::read(path).map_err(|e| GeoError::Malformed {
                tag: path.to_string(),
                message: format!("read geoip.dat: {e}"),
            })?;
            db.ip = parse_geoip(path, &bytes)?;
        }
        if let Some(path) = geosite_path {
            let bytes = std::fs::read(path).map_err(|e| GeoError::Malformed {
                tag: path.to_string(),
                message: format!("read geosite.dat: {e}"),
            })?;
            db.site = parse_geosite(path, &bytes)?;
        }
        Ok(db)
    }

    pub fn is_empty(&self) -> bool {
        self.ip.is_empty() && self.site.is_empty()
    }

    pub fn ip_tags(&self) -> Vec<String> {
        let mut tags: Vec<_> = self.ip.keys().cloned().collect();
        tags.sort();
        tags
    }

    pub fn site_tags(&self) -> Vec<String> {
        let mut tags: Vec<_> = self.site.keys().cloned().collect();
        tags.sort();
        tags
    }

    /// True if any of the given geoip tags match `ip`.
    pub fn geoip_matches(&self, tags: &[String], ip: IpAddr) -> bool {
        tags.iter()
            .any(|tag| self.ip.get(tag).is_some_and(|m| m.matches(ip)))
    }

    /// True if any of the given geosite tags match `domain` (lowercased, no trailing dot).
    pub fn geosite_matches(&self, tags: &[String], domain: &str) -> bool {
        let domain = domain.trim_end_matches('.').to_ascii_lowercase();
        tags.iter()
            .any(|tag| self.site.get(tag).is_some_and(|m| m.matches(&domain)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    // ---- tiny protobuf writers for test fixtures ----

    fn varint(mut v: u64, out: &mut Vec<u8>) {
        while v >= 0x80 {
            out.push((v as u8) | 0x80);
            v >>= 7;
        }
        out.push(v as u8);
    }

    fn field_varint(field: u32, value: u64, out: &mut Vec<u8>) {
        varint((field as u64) << 3, out);
        varint(value, out);
    }

    fn field_bytes(field: u32, value: &[u8], out: &mut Vec<u8>) {
        varint(((field as u64) << 3) | 2, out);
        varint(value.len() as u64, out);
        out.extend_from_slice(value);
    }

    fn cidr_msg(ip: &[u8], prefix: u32) -> Vec<u8> {
        let mut b = Vec::new();
        field_bytes(1, ip, &mut b);
        field_varint(2, prefix as u64, &mut b);
        b
    }

    fn geoip_msg(country: &str, cidrs: &[Vec<u8>]) -> Vec<u8> {
        let mut b = Vec::new();
        field_bytes(1, country.as_bytes(), &mut b);
        for c in cidrs {
            field_bytes(2, c, &mut b);
        }
        b
    }

    fn geosite_msg(category: &str, domains: &[(u64, &str)]) -> Vec<u8> {
        let mut b = Vec::new();
        field_bytes(1, category.as_bytes(), &mut b);
        for (dtype, value) in domains {
            let mut d = Vec::new();
            field_varint(1, *dtype, &mut d);
            field_bytes(2, value.as_bytes(), &mut d);
            field_bytes(2, &d, &mut b);
        }
        b
    }

    #[test]
    fn parses_geoip_v4_and_v6() {
        let mut list = Vec::new();
        field_bytes(
            1,
            &geoip_msg(
                "CN",
                &[cidr_msg(&[1, 2, 3, 0], 24), cidr_msg(&[8, 8, 8, 8], 32)],
            ),
            &mut list,
        );
        let mut v6 = vec![0u8; 16];
        v6[0] = 0x20;
        v6[1] = 0x01;
        field_bytes(1, &geoip_msg("GOOGLE", &[cidr_msg(&v6, 32)]), &mut list);

        let db = parse_geoip("test.geoip.dat", &list).unwrap();
        assert_eq!(db.len(), 2);
        assert!(db["cn"].matches(IpAddr::V4(Ipv4Addr::new(1, 2, 3, 9))));
        assert!(!db["cn"].matches(IpAddr::V4(Ipv4Addr::new(1, 2, 4, 9))));
    }

    #[test]
    fn parses_geosite_types() {
        let mut list = Vec::new();
        field_bytes(
            1,
            &geosite_msg(
                "cn",
                &[
                    (3, "exact.example.com"),    // Full -> exact
                    (2, "suffix.example.com"),   // Domain -> suffix
                    (0, "keyword-fragment"),     // Plain -> keyword
                    (1, "^regex-.*\\.example$"), // Regex
                ],
            ),
            &mut list,
        );
        let db = parse_geosite("test.geosite.dat", &list).unwrap();
        let m = &db["cn"];
        assert!(m.matches("exact.example.com"));
        assert!(m.matches("sub.suffix.example.com"));
        assert!(m.matches("has-keyword-fragment-here"));
        assert!(m.matches("regex-abc.example"));
        assert!(!m.matches("unrelated.org"));
    }

    #[test]
    fn rejects_malformed_protobuf() {
        let bad = [0xff, 0xff, 0xff, 0xff];
        assert!(parse_geoip("bad", &bad).is_err());
    }

    #[test]
    fn geo_database_query() {
        let mut list = Vec::new();
        field_bytes(
            1,
            &geoip_msg("US", &[cidr_msg(&[9, 9, 9, 0], 24)]),
            &mut list,
        );
        let mut db = GeoDatabase::new();
        db.ip = parse_geoip("geoip.dat", &list).unwrap();
        assert!(db.geoip_matches(&["us".to_string()], IpAddr::V4(Ipv4Addr::new(9, 9, 9, 1))));
        assert!(!db.geoip_matches(&["us".to_string()], IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))));
    }
}
