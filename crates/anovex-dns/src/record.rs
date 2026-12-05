//! DNS record types and resource data.

use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};

use serde::{Deserialize, Serialize};

use crate::name::Name;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum RecordType {
    A,
    Ns,
    Cname,
    Soa,
    Ptr,
    Mx,
    Txt,
    Aaaa,
    Srv,
    Opt,
    Ds,
    Rrsig,
    Nsec,
    Dnskey,
    Svcb,
    Https,
    Caa,
    Any,
    Unknown(u16),
}

impl RecordType {
    pub fn code(self) -> u16 {
        match self {
            RecordType::A => 1,
            RecordType::Ns => 2,
            RecordType::Cname => 5,
            RecordType::Soa => 6,
            RecordType::Ptr => 12,
            RecordType::Mx => 15,
            RecordType::Txt => 16,
            RecordType::Aaaa => 28,
            RecordType::Srv => 33,
            RecordType::Opt => 41,
            RecordType::Ds => 43,
            RecordType::Rrsig => 46,
            RecordType::Nsec => 47,
            RecordType::Dnskey => 48,
            RecordType::Svcb => 64,
            RecordType::Https => 65,
            RecordType::Caa => 257,
            RecordType::Any => 255,
            RecordType::Unknown(v) => v,
        }
    }

    pub fn from_code(code: u16) -> Self {
        match code {
            1 => RecordType::A,
            2 => RecordType::Ns,
            5 => RecordType::Cname,
            6 => RecordType::Soa,
            12 => RecordType::Ptr,
            15 => RecordType::Mx,
            16 => RecordType::Txt,
            28 => RecordType::Aaaa,
            33 => RecordType::Srv,
            41 => RecordType::Opt,
            43 => RecordType::Ds,
            46 => RecordType::Rrsig,
            47 => RecordType::Nsec,
            48 => RecordType::Dnskey,
            64 => RecordType::Svcb,
            65 => RecordType::Https,
            257 => RecordType::Caa,
            255 => RecordType::Any,
            other => RecordType::Unknown(other),
        }
    }

    pub fn parse(input: &str) -> Result<Self, String> {
        let upper = input.trim().to_ascii_uppercase();
        Ok(match upper.as_str() {
            "A" => RecordType::A,
            "AAAA" => RecordType::Aaaa,
            "CNAME" => RecordType::Cname,
            "TXT" => RecordType::Txt,
            "MX" => RecordType::Mx,
            "NS" => RecordType::Ns,
            "SOA" => RecordType::Soa,
            "PTR" => RecordType::Ptr,
            "SRV" => RecordType::Srv,
            "HTTPS" => RecordType::Https,
            "SVCB" => RecordType::Svcb,
            "DNSKEY" => RecordType::Dnskey,
            "DS" => RecordType::Ds,
            "RRSIG" => RecordType::Rrsig,
            "NSEC" => RecordType::Nsec,
            "CAA" => RecordType::Caa,
            "ANY" => RecordType::Any,
            other => {
                if let Ok(code) = other.strip_prefix("TYPE").unwrap_or(other).parse::<u16>() {
                    RecordType::from_code(code)
                } else {
                    return Err(format!("unknown record type `{input}`"));
                }
            }
        })
    }
}

impl fmt::Display for RecordType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            RecordType::A => "A".into(),
            RecordType::Ns => "NS".into(),
            RecordType::Cname => "CNAME".into(),
            RecordType::Soa => "SOA".into(),
            RecordType::Ptr => "PTR".into(),
            RecordType::Mx => "MX".into(),
            RecordType::Txt => "TXT".into(),
            RecordType::Aaaa => "AAAA".into(),
            RecordType::Srv => "SRV".into(),
            RecordType::Opt => "OPT".into(),
            RecordType::Ds => "DS".into(),
            RecordType::Rrsig => "RRSIG".into(),
            RecordType::Nsec => "NSEC".into(),
            RecordType::Dnskey => "DNSKEY".into(),
            RecordType::Svcb => "SVCB".into(),
            RecordType::Https => "HTTPS".into(),
            RecordType::Caa => "CAA".into(),
            RecordType::Any => "ANY".into(),
            RecordType::Unknown(code) => format!("TYPE{code}"),
        };
        f.write_str(&s)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum RData {
    A(Ipv4Addr),
    Aaaa(Ipv6Addr),
    Cname(Name),
    Ns(Name),
    Ptr(Name),
    Mx {
        preference: u16,
        exchange: Name,
    },
    Txt(Vec<String>),
    Soa {
        mname: Name,
        rname: Name,
        serial: u32,
        refresh: u32,
        retry: u32,
        expire: u32,
        minimum: u32,
    },
    Srv {
        priority: u16,
        weight: u16,
        port: u16,
        target: Name,
    },
    Opt {
        options: Vec<(u16, Vec<u8>)>,
    },
    Ds {
        key_tag: u16,
        algorithm: u8,
        digest_type: u8,
        digest: Vec<u8>,
    },
    Rrsig {
        type_covered: u16,
        algorithm: u8,
        labels: u8,
        original_ttl: u32,
        expiration: u32,
        inception: u32,
        key_tag: u16,
        signer: Name,
        signature: Vec<u8>,
    },
    Nsec {
        next_domain: Name,
        type_bitmap: Vec<u16>,
    },
    Dnskey {
        flags: u16,
        protocol: u8,
        algorithm: u8,
        public_key: Vec<u8>,
    },
    Svcb {
        priority: u16,
        target: Name,
        params: Vec<(u16, Vec<u8>)>,
    },
    Caa {
        flags: u8,
        tag: String,
        value: String,
    },
    /// DNAME (39): single domain name.
    Dname(Name),
    /// KX (36): preference + exchanger.
    Kx {
        preference: u16,
        exchanger: Name,
    },
    /// RP (17): responsible person mailbox + TXT domain.
    Rp {
        mailbox: Name,
        txt: Name,
    },
    /// AFSDB (18): subtype + hostname.
    Afsdb {
        subtype: u16,
        hostname: Name,
    },
    /// RT (21): preference + intermediate host.
    Rt {
        preference: u16,
        intermediate: Name,
    },
    /// PX (26): preference + RFC822 and X.400 mapping domains.
    Px {
        preference: u16,
        map822: Name,
        mapx400: Name,
    },
    /// NAPTR (35): order/preference/flags/service/regexp + replacement domain.
    Naptr {
        order: u16,
        preference: u16,
        flags: Vec<u8>,
        service: Vec<u8>,
        regexp: Vec<u8>,
        replacement: Name,
    },
    Unknown {
        code: u16,
        data: Vec<u8>,
    },
}

impl RData {
    pub fn record_type(&self) -> RecordType {
        match self {
            RData::A(_) => RecordType::A,
            RData::Aaaa(_) => RecordType::Aaaa,
            RData::Cname(_) => RecordType::Cname,
            RData::Ns(_) => RecordType::Ns,
            RData::Ptr(_) => RecordType::Ptr,
            RData::Mx { .. } => RecordType::Mx,
            RData::Txt(_) => RecordType::Txt,
            RData::Soa { .. } => RecordType::Soa,
            RData::Srv { .. } => RecordType::Srv,
            RData::Opt { .. } => RecordType::Opt,
            RData::Ds { .. } => RecordType::Ds,
            RData::Rrsig { .. } => RecordType::Rrsig,
            RData::Nsec { .. } => RecordType::Nsec,
            RData::Dnskey { .. } => RecordType::Dnskey,
            RData::Svcb { .. } => RecordType::Svcb,
            RData::Caa { .. } => RecordType::Caa,
            RData::Dname(_) => RecordType::from_code(39),
            RData::Kx { .. } => RecordType::from_code(36),
            RData::Rp { .. } => RecordType::from_code(17),
            RData::Afsdb { .. } => RecordType::from_code(18),
            RData::Rt { .. } => RecordType::from_code(21),
            RData::Px { .. } => RecordType::from_code(26),
            RData::Naptr { .. } => RecordType::from_code(35),
            RData::Unknown { code, .. } => RecordType::from_code(*code),
        }
    }

    /// Extracts an IP address if this record carries one.
    pub fn ip(&self) -> Option<std::net::IpAddr> {
        match self {
            RData::A(ip) => Some(std::net::IpAddr::V4(*ip)),
            RData::Aaaa(ip) => Some(std::net::IpAddr::V6(*ip)),
            _ => None,
        }
    }

    pub fn parse(
        rtype: RecordType,
        data: &[u8],
        msg: &[u8],
        start: usize,
    ) -> Result<RData, crate::ParseError> {
        use crate::ParseError;
        let need = |n: usize| -> Result<(), ParseError> {
            if data.len() < n {
                Err(ParseError::TruncatedRdata)
            } else {
                Ok(())
            }
        };
        Ok(match rtype {
            RecordType::A => {
                need(4)?;
                RData::A(Ipv4Addr::new(data[0], data[1], data[2], data[3]))
            }
            RecordType::Aaaa => {
                need(16)?;
                let mut octets = [0u8; 16];
                octets.copy_from_slice(&data[..16]);
                RData::Aaaa(Ipv6Addr::from(octets))
            }
            RecordType::Cname | RecordType::Ns | RecordType::Ptr => {
                let mut pos = start;
                let name = Name::decode(msg, &mut pos).map_err(ParseError::Name)?;
                match rtype {
                    RecordType::Cname => RData::Cname(name),
                    RecordType::Ns => RData::Ns(name),
                    _ => RData::Ptr(name),
                }
            }
            RecordType::Mx => {
                need(2)?;
                let preference = u16::from_be_bytes([data[0], data[1]]);
                let mut pos = start + 2;
                let exchange = Name::decode(msg, &mut pos).map_err(ParseError::Name)?;
                RData::Mx {
                    preference,
                    exchange,
                }
            }
            RecordType::Txt => {
                let mut strings = Vec::new();
                let mut i = 0;
                while i < data.len() {
                    let len = data[i] as usize;
                    i += 1;
                    if i + len > data.len() {
                        return Err(ParseError::TruncatedRdata);
                    }
                    strings.push(String::from_utf8_lossy(&data[i..i + len]).into_owned());
                    i += len;
                }
                RData::Txt(strings)
            }
            RecordType::Soa => {
                let mut pos = start;
                let mname = Name::decode(msg, &mut pos).map_err(ParseError::Name)?;
                let rname = Name::decode(msg, &mut pos).map_err(ParseError::Name)?;
                if pos + 20 > msg.len() {
                    return Err(ParseError::TruncatedRdata);
                }
                let serial = u32::from_be_bytes(msg[pos..pos + 4].try_into().unwrap());
                let refresh = u32::from_be_bytes(msg[pos + 4..pos + 8].try_into().unwrap());
                let retry = u32::from_be_bytes(msg[pos + 8..pos + 12].try_into().unwrap());
                let expire = u32::from_be_bytes(msg[pos + 12..pos + 16].try_into().unwrap());
                let minimum = u32::from_be_bytes(msg[pos + 16..pos + 20].try_into().unwrap());
                RData::Soa {
                    mname,
                    rname,
                    serial,
                    refresh,
                    retry,
                    expire,
                    minimum,
                }
            }
            RecordType::Srv => {
                need(6)?;
                let priority = u16::from_be_bytes([data[0], data[1]]);
                let weight = u16::from_be_bytes([data[2], data[3]]);
                let port = u16::from_be_bytes([data[4], data[5]]);
                let mut pos = start + 6;
                let target = Name::decode(msg, &mut pos).map_err(ParseError::Name)?;
                RData::Srv {
                    priority,
                    weight,
                    port,
                    target,
                }
            }
            RecordType::Opt => {
                let mut options = Vec::new();
                let mut i = 0;
                while i + 4 <= data.len() {
                    let code = u16::from_be_bytes([data[i], data[i + 1]]);
                    let len = u16::from_be_bytes([data[i + 2], data[i + 3]]) as usize;
                    i += 4;
                    if i + len > data.len() {
                        return Err(ParseError::TruncatedRdata);
                    }
                    options.push((code, data[i..i + len].to_vec()));
                    i += len;
                }
                RData::Opt { options }
            }
            RecordType::Ds => {
                need(4)?;
                let key_tag = u16::from_be_bytes([data[0], data[1]]);
                RData::Ds {
                    key_tag,
                    algorithm: data[2],
                    digest_type: data[3],
                    digest: data[4..].to_vec(),
                }
            }
            RecordType::Rrsig => {
                need(18)?;
                let type_covered = u16::from_be_bytes([data[0], data[1]]);
                let algorithm = data[2];
                let labels = data[3];
                let original_ttl = u32::from_be_bytes(data[4..8].try_into().unwrap());
                let expiration = u32::from_be_bytes(data[8..12].try_into().unwrap());
                let inception = u32::from_be_bytes(data[12..16].try_into().unwrap());
                let key_tag = u16::from_be_bytes([data[16], data[17]]);
                let mut pos = start + 18;
                let signer = Name::decode(msg, &mut pos).map_err(ParseError::Name)?;
                let sig_start = pos;
                let sig_end = start + data.len();
                if sig_end < sig_start || sig_end > msg.len() {
                    return Err(ParseError::TruncatedRdata);
                }
                RData::Rrsig {
                    type_covered,
                    algorithm,
                    labels,
                    original_ttl,
                    expiration,
                    inception,
                    key_tag,
                    signer,
                    signature: msg[sig_start..sig_end].to_vec(),
                }
            }
            RecordType::Nsec => {
                let mut pos = start;
                let next_domain = Name::decode(msg, &mut pos).map_err(ParseError::Name)?;
                let mut bitmap = Vec::new();
                let mut i = pos;
                while i < start + data.len() {
                    let len = msg[i] as usize;
                    i += 1;
                    if i + len > start + data.len() {
                        break;
                    }
                    for (byte_idx, byte) in msg[i..i + len].iter().enumerate() {
                        for bit in 0..8 {
                            if byte & (0x80 >> bit) != 0 {
                                bitmap.push((byte_idx * 8 + bit) as u16);
                            }
                        }
                    }
                    i += len;
                }
                RData::Nsec {
                    next_domain,
                    type_bitmap: bitmap,
                }
            }
            RecordType::Dnskey => {
                need(4)?;
                RData::Dnskey {
                    flags: u16::from_be_bytes([data[0], data[1]]),
                    protocol: data[2],
                    algorithm: data[3],
                    public_key: data[4..].to_vec(),
                }
            }
            RecordType::Svcb | RecordType::Https => {
                need(3)?;
                let priority = u16::from_be_bytes([data[0], data[1]]);
                let mut pos = start + 2;
                let target = Name::decode(msg, &mut pos).map_err(ParseError::Name)?;
                let mut params = Vec::new();
                let mut i = pos;
                while i + 4 <= start + data.len() {
                    let key = u16::from_be_bytes([msg[i], msg[i + 1]]);
                    let len = u16::from_be_bytes([msg[i + 2], msg[i + 3]]) as usize;
                    i += 4;
                    if i + len > start + data.len() {
                        break;
                    }
                    params.push((key, msg[i..i + len].to_vec()));
                    i += len;
                }
                RData::Svcb {
                    priority,
                    target,
                    params,
                }
            }
            RecordType::Caa => {
                need(2)?;
                let flags = data[0];
                let tag_len = data[1] as usize;
                need(2 + tag_len)?;
                let tag = String::from_utf8_lossy(&data[2..2 + tag_len]).into_owned();
                let value = String::from_utf8_lossy(&data[2 + tag_len..]).into_owned();
                RData::Caa { flags, tag, value }
            }
            RecordType::Unknown(17) => {
                let mut pos = start;
                let mailbox = Name::decode(msg, &mut pos).map_err(ParseError::Name)?;
                let txt = Name::decode(msg, &mut pos).map_err(ParseError::Name)?;
                RData::Rp { mailbox, txt }
            }
            RecordType::Unknown(18) => {
                need(2)?;
                let subtype = u16::from_be_bytes([data[0], data[1]]);
                let mut pos = start + 2;
                let hostname = Name::decode(msg, &mut pos).map_err(ParseError::Name)?;
                RData::Afsdb { subtype, hostname }
            }
            RecordType::Unknown(21) => {
                need(2)?;
                let preference = u16::from_be_bytes([data[0], data[1]]);
                let mut pos = start + 2;
                let intermediate = Name::decode(msg, &mut pos).map_err(ParseError::Name)?;
                RData::Rt {
                    preference,
                    intermediate,
                }
            }
            RecordType::Unknown(26) => {
                need(2)?;
                let preference = u16::from_be_bytes([data[0], data[1]]);
                let mut pos = start + 2;
                let map822 = Name::decode(msg, &mut pos).map_err(ParseError::Name)?;
                let mapx400 = Name::decode(msg, &mut pos).map_err(ParseError::Name)?;
                RData::Px {
                    preference,
                    map822,
                    mapx400,
                }
            }
            RecordType::Unknown(35) => {
                need(4)?;
                let order = u16::from_be_bytes([data[0], data[1]]);
                let preference = u16::from_be_bytes([data[2], data[3]]);
                let mut pos = start + 4;
                let read_string = |pos: &mut usize| -> Result<Vec<u8>, ParseError> {
                    let len = *msg.get(*pos).ok_or(ParseError::TruncatedRdata)? as usize;
                    *pos += 1;
                    let end = *pos + len;
                    if end > msg.len() || end > start + data.len() {
                        return Err(ParseError::TruncatedRdata);
                    }
                    let out = msg[*pos..end].to_vec();
                    *pos = end;
                    Ok(out)
                };
                let flags = read_string(&mut pos)?;
                let service = read_string(&mut pos)?;
                let regexp = read_string(&mut pos)?;
                let replacement = Name::decode(msg, &mut pos).map_err(ParseError::Name)?;
                RData::Naptr {
                    order,
                    preference,
                    flags,
                    service,
                    regexp,
                    replacement,
                }
            }
            RecordType::Unknown(36) => {
                need(2)?;
                let preference = u16::from_be_bytes([data[0], data[1]]);
                let mut pos = start + 2;
                let exchanger = Name::decode(msg, &mut pos).map_err(ParseError::Name)?;
                RData::Kx {
                    preference,
                    exchanger,
                }
            }
            RecordType::Unknown(39) => {
                let mut pos = start;
                let name = Name::decode(msg, &mut pos).map_err(ParseError::Name)?;
                RData::Dname(name)
            }
            RecordType::Any | RecordType::Unknown(_) => RData::Unknown {
                code: rtype.code(),
                data: data.to_vec(),
            },
        })
    }

    /// Serialises this record's RDATA. Names are encoded relative to `base_offset` inside `out`.
    pub fn encode(
        &self,
        out: &mut Vec<u8>,
        base_offset: usize,
        compression: &mut crate::message::CompressionMap,
    ) {
        match self {
            RData::A(ip) => out.extend_from_slice(&ip.octets()),
            RData::Aaaa(ip) => out.extend_from_slice(&ip.octets()),
            RData::Cname(n) | RData::Ns(n) | RData::Ptr(n) => {
                compression.encode_name(n, out, base_offset)
            }
            RData::Mx {
                preference,
                exchange,
            } => {
                out.extend_from_slice(&preference.to_be_bytes());
                compression.encode_name(exchange, out, base_offset);
            }
            RData::Txt(strings) => {
                for s in strings {
                    let bytes = s.as_bytes();
                    let chunks: Vec<&[u8]> = bytes.chunks(255).collect();
                    if chunks.is_empty() {
                        out.push(0);
                    }
                    for chunk in chunks {
                        out.push(chunk.len() as u8);
                        out.extend_from_slice(chunk);
                    }
                }
            }
            RData::Soa {
                mname,
                rname,
                serial,
                refresh,
                retry,
                expire,
                minimum,
            } => {
                compression.encode_name(mname, out, base_offset);
                compression.encode_name(rname, out, base_offset);
                out.extend_from_slice(&serial.to_be_bytes());
                out.extend_from_slice(&refresh.to_be_bytes());
                out.extend_from_slice(&retry.to_be_bytes());
                out.extend_from_slice(&expire.to_be_bytes());
                out.extend_from_slice(&minimum.to_be_bytes());
            }
            RData::Srv {
                priority,
                weight,
                port,
                target,
            } => {
                out.extend_from_slice(&priority.to_be_bytes());
                out.extend_from_slice(&weight.to_be_bytes());
                out.extend_from_slice(&port.to_be_bytes());
                compression.encode_name(target, out, base_offset);
            }
            RData::Opt { options } => {
                for (code, data) in options {
                    out.extend_from_slice(&code.to_be_bytes());
                    out.extend_from_slice(&(data.len() as u16).to_be_bytes());
                    out.extend_from_slice(data);
                }
            }
            RData::Ds {
                key_tag,
                algorithm,
                digest_type,
                digest,
            } => {
                out.extend_from_slice(&key_tag.to_be_bytes());
                out.push(*algorithm);
                out.push(*digest_type);
                out.extend_from_slice(digest);
            }
            RData::Rrsig {
                type_covered,
                algorithm,
                labels,
                original_ttl,
                expiration,
                inception,
                key_tag,
                signer,
                signature,
            } => {
                out.extend_from_slice(&type_covered.to_be_bytes());
                out.push(*algorithm);
                out.push(*labels);
                out.extend_from_slice(&original_ttl.to_be_bytes());
                out.extend_from_slice(&expiration.to_be_bytes());
                out.extend_from_slice(&inception.to_be_bytes());
                out.extend_from_slice(&key_tag.to_be_bytes());
                compression.encode_name(signer, out, base_offset);
                out.extend_from_slice(signature);
            }
            RData::Nsec {
                next_domain,
                type_bitmap,
            } => {
                compression.encode_name(next_domain, out, base_offset);
                let max = type_bitmap.iter().copied().max().unwrap_or(0);
                let windows = max / 8 + 1;
                for window in 0..windows {
                    let present: Vec<u16> = type_bitmap
                        .iter()
                        .copied()
                        .filter(|t| t / 8 == window)
                        .collect();
                    let max_low = present.iter().map(|t| (t % 8) as usize).max().unwrap_or(0);
                    let len = max_low / 8 + 1;
                    out.push(window as u8);
                    out.push(len as u8);
                    let mut bitmap = vec![0u8; len];
                    for t in present {
                        let low = (t % 8) as usize;
                        bitmap[low / 8] |= 0x80 >> (low % 8);
                    }
                    out.extend_from_slice(&bitmap);
                }
            }
            RData::Dnskey {
                flags,
                protocol,
                algorithm,
                public_key,
            } => {
                out.extend_from_slice(&flags.to_be_bytes());
                out.push(*protocol);
                out.push(*algorithm);
                out.extend_from_slice(public_key);
            }
            RData::Svcb {
                priority,
                target,
                params,
            } => {
                out.extend_from_slice(&priority.to_be_bytes());
                compression.encode_name(target, out, base_offset);
                for (key, value) in params {
                    out.extend_from_slice(&key.to_be_bytes());
                    out.extend_from_slice(&(value.len() as u16).to_be_bytes());
                    out.extend_from_slice(value);
                }
            }
            RData::Caa { flags, tag, value } => {
                out.push(*flags);
                out.push(tag.len() as u8);
                out.extend_from_slice(tag.as_bytes());
                out.extend_from_slice(value.as_bytes());
            }
            RData::Dname(n) => compression.encode_name(n, out, base_offset),
            RData::Kx {
                preference,
                exchanger,
            } => {
                out.extend_from_slice(&preference.to_be_bytes());
                compression.encode_name(exchanger, out, base_offset);
            }
            RData::Rp { mailbox, txt } => {
                compression.encode_name(mailbox, out, base_offset);
                compression.encode_name(txt, out, base_offset);
            }
            RData::Afsdb { subtype, hostname } => {
                out.extend_from_slice(&subtype.to_be_bytes());
                compression.encode_name(hostname, out, base_offset);
            }
            RData::Rt {
                preference,
                intermediate,
            } => {
                out.extend_from_slice(&preference.to_be_bytes());
                compression.encode_name(intermediate, out, base_offset);
            }
            RData::Px {
                preference,
                map822,
                mapx400,
            } => {
                out.extend_from_slice(&preference.to_be_bytes());
                compression.encode_name(map822, out, base_offset);
                compression.encode_name(mapx400, out, base_offset);
            }
            RData::Naptr {
                order,
                preference,
                flags,
                service,
                regexp,
                replacement,
            } => {
                out.extend_from_slice(&order.to_be_bytes());
                out.extend_from_slice(&preference.to_be_bytes());
                for field in [flags, service, regexp] {
                    out.push(field.len().min(255) as u8);
                    out.extend_from_slice(&field[..field.len().min(255)]);
                }
                compression.encode_name(replacement, out, base_offset);
            }
            RData::Unknown { data, .. } => out.extend_from_slice(data),
        }
    }
}

#[cfg(test)]
mod compressed_unknown_tests {
    use super::*;
    use crate::message::CompressionMap;
    use crate::name::Name;

    fn wire_name(name: &str) -> Vec<u8> {
        let mut out = Vec::new();
        Name::parse(name).unwrap().encode(&mut out);
        out
    }

    #[test]
    fn dname_pointer_is_decompressed_and_reencoded_without_stale_offsets() {
        let mut msg = wire_name("example.com");
        let start = msg.len();
        msg.extend_from_slice(&[0xC0, 0x00]);
        let rd = RData::parse(RecordType::from_code(39), &msg[start..], &msg, start).unwrap();
        assert_eq!(rd.record_type().code(), 39);
        assert_eq!(rd, RData::Dname(Name::parse("example.com").unwrap()));

        let mut out = Vec::new();
        let mut map = CompressionMap::new();
        rd.encode(&mut out, 0, &mut map);
        assert_eq!(out, wire_name("example.com"));
    }

    #[test]
    fn kx_and_rp_names_follow_compressed_pointers() {
        let name = wire_name("mail.example.com");
        let mut kx_msg = name.clone();
        let kx_start = kx_msg.len();
        kx_msg.extend_from_slice(&[0x00, 0x0a, 0xC0, 0x00]);
        let kx = RData::parse(
            RecordType::from_code(36),
            &kx_msg[kx_start..],
            &kx_msg,
            kx_start,
        )
        .unwrap();
        match kx {
            RData::Kx {
                preference,
                exchanger,
            } => {
                assert_eq!(preference, 10);
                assert_eq!(exchanger, Name::parse("mail.example.com").unwrap());
            }
            other => panic!("expected KX, got {other:?}"),
        }

        let mut rp_msg = name.clone();
        let rp_start = rp_msg.len();
        // mailbox -> mail.example.com, txt -> mail.example.com (both compressed).
        rp_msg.extend_from_slice(&[0xC0, 0x00, 0xC0, 0x00]);
        let rp = RData::parse(
            RecordType::from_code(17),
            &rp_msg[rp_start..],
            &rp_msg,
            rp_start,
        )
        .unwrap();
        assert_eq!(
            rp,
            RData::Rp {
                mailbox: Name::parse("mail.example.com").unwrap(),
                txt: Name::parse("mail.example.com").unwrap(),
            }
        );
    }

    #[test]
    fn naptr_strings_and_replacement_are_parsed() {
        let name = wire_name("sip.example.com");
        let mut msg = name.clone();
        let start = msg.len();
        msg.extend_from_slice(&[0, 10, 0, 20]);
        msg.push(1);
        msg.push(b'U');
        msg.push(3);
        msg.extend_from_slice(b"SIP");
        msg.push(0);
        msg.extend_from_slice(&[0xC0, 0x00]);
        let rd = RData::parse(RecordType::from_code(35), &msg[start..], &msg, start).unwrap();
        match rd {
            RData::Naptr {
                order,
                preference,
                flags,
                service,
                regexp,
                replacement,
            } => {
                assert_eq!((order, preference), (10, 20));
                assert_eq!(flags, b"U");
                assert_eq!(service, b"SIP");
                assert!(regexp.is_empty());
                assert_eq!(replacement, Name::parse("sip.example.com").unwrap());
            }
            other => panic!("expected NAPTR, got {other:?}"),
        }
    }
}
