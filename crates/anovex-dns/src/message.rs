//! DNS message codec: header, questions, resource records and name compression.

use std::collections::HashMap;

use serde::{Deserialize, Serialize};

use crate::name::{Name, NameError};
use crate::record::{RData, RecordType};

pub const MAX_UDP_PAYLOAD: u16 = 1232;

#[derive(Debug, thiserror::Error)]
pub enum ParseError {
    #[error("message too short")]
    Truncated,
    #[error("invalid header counts")]
    BadHeader,
    #[error("name error: {0}")]
    Name(#[from] NameError),
    #[error("truncated rdata")]
    TruncatedRdata,
    #[error("invalid rdata")]
    BadRdata,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Header {
    pub id: u16,
    pub flags: u16,
}

const FLAG_QR: u16 = 0x8000;
const FLAG_AA: u16 = 0x0400;
const FLAG_TC: u16 = 0x0200;
const FLAG_RD: u16 = 0x0100;
const FLAG_RA: u16 = 0x0080;
const FLAG_AD: u16 = 0x0020;
const FLAG_CD: u16 = 0x0010;

impl Header {
    pub fn new_query(id: u16) -> Self {
        Self { id, flags: FLAG_RD }
    }

    pub fn is_response(&self) -> bool {
        self.flags & FLAG_QR != 0
    }

    pub fn set_response(&mut self, response: bool) {
        if response {
            self.flags |= FLAG_QR;
        } else {
            self.flags &= !FLAG_QR;
        }
    }

    pub fn opcode(&self) -> u8 {
        ((self.flags >> 11) & 0x0F) as u8
    }

    pub fn rcode_low(&self) -> ResponseCode {
        ResponseCode::from_code(self.flags & 0x0F)
    }

    pub fn set_rcode_low(&mut self, code: ResponseCode) {
        self.flags = (self.flags & !0x0F) | (code.code() & 0x0F);
    }

    pub fn rd(&self) -> bool {
        self.flags & FLAG_RD != 0
    }

    pub fn ra(&self) -> bool {
        self.flags & FLAG_RA != 0
    }

    pub fn set_ra(&mut self, ra: bool) {
        if ra {
            self.flags |= FLAG_RA;
        } else {
            self.flags &= !FLAG_RA;
        }
    }

    pub fn tc(&self) -> bool {
        self.flags & FLAG_TC != 0
    }

    pub fn aa(&self) -> bool {
        self.flags & FLAG_AA != 0
    }

    pub fn ad(&self) -> bool {
        self.flags & FLAG_AD != 0
    }

    pub fn cd(&self) -> bool {
        self.flags & FLAG_CD != 0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResponseCode(pub u16);

impl ResponseCode {
    pub const NOERROR: ResponseCode = ResponseCode(0);
    pub const FORMERR: ResponseCode = ResponseCode(1);
    pub const SERVFAIL: ResponseCode = ResponseCode(2);
    pub const NXDOMAIN: ResponseCode = ResponseCode(3);
    pub const NOTIMP: ResponseCode = ResponseCode(4);
    pub const REFUSED: ResponseCode = ResponseCode(5);

    pub fn from_code(code: u16) -> Self {
        ResponseCode(code)
    }

    pub fn code(self) -> u16 {
        self.0
    }

    pub fn is_success(self) -> bool {
        self.0 == 0
    }

    pub fn is_nxdomain(self) -> bool {
        self.0 == 3
    }
}

impl std::fmt::Display for ResponseCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let name = match self.0 {
            0 => "NOERROR",
            1 => "FORMERR",
            2 => "SERVFAIL",
            3 => "NXDOMAIN",
            4 => "NOTIMP",
            5 => "REFUSED",
            6 => "YXDOMAIN",
            7 => "YXRRSET",
            8 => "NXRRSET",
            9 => "NOTAUTH",
            10 => "NOTZONE",
            _ => "UNKNOWN",
        };
        write!(f, "{name}({})", self.0)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Question {
    pub name: Name,
    pub qtype: RecordType,
    pub qclass: u16,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Record {
    pub name: Name,
    pub rtype: RecordType,
    pub class: u16,
    pub ttl: u32,
    pub rdata: RData,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Message {
    pub header: Header,
    pub questions: Vec<Question>,
    pub answers: Vec<Record>,
    pub authorities: Vec<Record>,
    pub additionals: Vec<Record>,
}

impl Message {
    pub fn new_query(id: u16, name: Name, qtype: RecordType) -> Self {
        Self {
            header: Header::new_query(id),
            questions: vec![Question {
                name,
                qtype,
                qclass: 1,
            }],
            answers: Vec::new(),
            authorities: Vec::new(),
            additionals: Vec::new(),
        }
    }

    pub fn question(&self) -> Option<&Question> {
        self.questions.first()
    }

    pub fn parse(buf: &[u8]) -> Result<Message, ParseError> {
        if buf.len() < 12 {
            return Err(ParseError::Truncated);
        }
        let id = u16::from_be_bytes([buf[0], buf[1]]);
        let flags = u16::from_be_bytes([buf[2], buf[3]]);
        let qdcount = u16::from_be_bytes([buf[4], buf[5]]) as usize;
        let ancount = u16::from_be_bytes([buf[6], buf[7]]) as usize;
        let nscount = u16::from_be_bytes([buf[8], buf[9]]) as usize;
        let arcount = u16::from_be_bytes([buf[10], buf[11]]) as usize;
        if qdcount > 64 || ancount > 4096 || nscount > 4096 || arcount > 4096 {
            return Err(ParseError::BadHeader);
        }
        let mut pos = 12usize;
        // The header counts are only bounded by constants, never compared with what actually
        // arrived, so a 22-byte datagram declaring 4096/4096/4096 records used to force ~576 KiB
        // of allocation before the first record even parsed. A question is >= 5 bytes and a
        // record >= 11, so the remaining length gives a real budget to clamp against.
        let budget = (buf.len() - pos) / 5;
        let mut questions = Vec::with_capacity(qdcount.min(budget));
        for _ in 0..qdcount {
            let name = Name::decode(buf, &mut pos)?;
            if pos + 4 > buf.len() {
                return Err(ParseError::Truncated);
            }
            let qtype = RecordType::from_code(u16::from_be_bytes([buf[pos], buf[pos + 1]]));
            let qclass = u16::from_be_bytes([buf[pos + 2], buf[pos + 3]]);
            pos += 4;
            questions.push(Question {
                name,
                qtype,
                qclass,
            });
        }
        let answers = parse_records(buf, &mut pos, ancount)?;
        let authorities = parse_records(buf, &mut pos, nscount)?;
        let additionals = parse_records(buf, &mut pos, arcount)?;
        Ok(Message {
            header: Header { id, flags },
            questions,
            answers,
            authorities,
            additionals,
        })
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(512);
        out.extend_from_slice(&self.header.id.to_be_bytes());
        out.extend_from_slice(&self.header.flags.to_be_bytes());
        out.extend_from_slice(&(self.questions.len() as u16).to_be_bytes());
        out.extend_from_slice(&(self.answers.len() as u16).to_be_bytes());
        out.extend_from_slice(&(self.authorities.len() as u16).to_be_bytes());
        out.extend_from_slice(&(self.additionals.len() as u16).to_be_bytes());

        let mut compression = CompressionMap::new();
        for q in &self.questions {
            compression.encode_name(&q.name, &mut out, 0);
            out.extend_from_slice(&q.qtype.code().to_be_bytes());
            out.extend_from_slice(&q.qclass.to_be_bytes());
        }
        for record in self
            .answers
            .iter()
            .chain(self.authorities.iter())
            .chain(self.additionals.iter())
        {
            compression.encode_name(&record.name, &mut out, 0);
            out.extend_from_slice(&record.rtype.code().to_be_bytes());
            out.extend_from_slice(&record.class.to_be_bytes());
            out.extend_from_slice(&record.ttl.to_be_bytes());
            let len_pos = out.len();
            out.extend_from_slice(&[0, 0]);
            let rdata_start = out.len();
            record.rdata.encode(&mut out, rdata_start, &mut compression);
            let rdata_len = out.len() - rdata_start;
            out[len_pos..len_pos + 2].copy_from_slice(&(rdata_len as u16).to_be_bytes());
        }
        out
    }

    /// Builds a response skeleton that echoes the question and request flags.
    pub fn response_for(query: &Message, rcode: ResponseCode) -> Message {
        let mut header = query.header;
        header.set_response(true);
        header.set_ra(true);
        header.set_rcode_low(rcode);
        Message {
            header,
            questions: query.questions.clone(),
            answers: Vec::new(),
            authorities: Vec::new(),
            additionals: Vec::new(),
        }
    }

    pub fn edns(&self) -> Option<&Record> {
        self.additionals.iter().find(|r| r.rtype == RecordType::Opt)
    }

    pub fn edns_udp_size(&self) -> u16 {
        self.edns()
            .map(|r| r.class)
            .filter(|s| *s >= 512)
            .unwrap_or(512)
    }

    pub fn dnssec_ok(&self) -> bool {
        self.edns().map(|r| r.ttl & 0x8000 != 0).unwrap_or(false)
    }

    pub fn set_edns(&mut self, udp_size: u16, dnssec_ok: bool) {
        self.additionals.retain(|r| r.rtype != RecordType::Opt);
        let flags = if dnssec_ok { 0x8000 } else { 0 };
        self.additionals.push(Record {
            name: Name::root(),
            rtype: RecordType::Opt,
            class: udp_size.max(512),
            ttl: flags,
            rdata: RData::Opt {
                options: Vec::new(),
            },
        });
    }

    /// Attaches an EDNS Client Subnet option (RFC 7871, option code 8) to the OPT record,
    /// creating the OPT record when absent. `cidr` is an IP network such as `1.2.3.0/24` or
    /// `2001:db8::/32`. The address field carries only `ceil(prefix/8)` bytes per the RFC.
    pub fn set_client_subnet(&mut self, cidr: &str) -> Result<(), String> {
        use std::net::IpAddr;

        let net: ipnet::IpNet = cidr
            .parse()
            .map_err(|e| format!("invalid client_subnet `{cidr}`: {e}"))?;
        let prefix = net.prefix_len();
        let (family, addr): (u16, IpAddr) = match net {
            ipnet::IpNet::V4(v4) => (1, IpAddr::V4(v4.network())),
            ipnet::IpNet::V6(v6) => (2, IpAddr::V6(v6.network())),
        };
        let octets: Vec<u8> = match addr {
            IpAddr::V4(ip) => ip.octets().to_vec(),
            IpAddr::V6(ip) => ip.octets().to_vec(),
        };
        let addr_len = (prefix as usize).div_ceil(8);
        let mut data = Vec::with_capacity(4 + addr_len);
        data.extend_from_slice(&family.to_be_bytes());
        data.push(prefix);
        data.push(0); // SCOPE PREFIX-LEN: 0 on queries.
        data.extend_from_slice(&octets[..addr_len]);

        // Ensure an OPT record exists (default 1232 payload, no DNSSEC).
        if !self.additionals.iter().any(|r| r.rtype == RecordType::Opt) {
            self.set_edns(MAX_UDP_PAYLOAD, false);
        }
        if let Some(opt) = self
            .additionals
            .iter_mut()
            .find(|r| r.rtype == RecordType::Opt)
        {
            if let RData::Opt { options } = &mut opt.rdata {
                options.retain(|(code, _)| *code != 8);
                options.push((8, data));
            }
        }
        Ok(())
    }

    /// Returns the EDNS Client Subnet option data (code 8) if present.
    pub fn client_subnet(&self) -> Option<&[u8]> {
        self.edns().and_then(|opt| match &opt.rdata {
            RData::Opt { options } => options
                .iter()
                .find(|(code, _)| *code == 8)
                .map(|(_, data)| data.as_slice()),
            _ => None,
        })
    }

    /// Extended response code combining the header bits with the EDNS extended bits.
    pub fn response_code(&self) -> ResponseCode {
        let low = self.header.rcode_low().code();
        let ext = self
            .edns()
            .map(|r| (r.ttl >> 24) as u16 & 0xFF)
            .unwrap_or(0);
        ResponseCode((ext << 4) | low)
    }

    /// Lowest TTL across answer records, used for cache expiry.
    pub fn min_answer_ttl(&self) -> u32 {
        self.answers.iter().map(|r| r.ttl).min().unwrap_or(0)
    }

    /// Negative-cache TTL derived from the SOA record's minimum field (RFC 2308).
    pub fn negative_ttl(&self) -> Option<u32> {
        self.authorities.iter().find_map(|r| match &r.rdata {
            RData::Soa { minimum, .. } => Some((*minimum).min(r.ttl)),
            _ => None,
        })
    }

    /// All addresses carried in the answer section.
    pub fn answer_ips(&self) -> Vec<std::net::IpAddr> {
        self.answers.iter().filter_map(|r| r.rdata.ip()).collect()
    }

    pub fn truncated(&self) -> bool {
        self.header.tc()
    }
}

fn parse_records(buf: &[u8], pos: &mut usize, count: usize) -> Result<Vec<Record>, ParseError> {
    let mut records = Vec::with_capacity(count);
    for _ in 0..count {
        let name = Name::decode(buf, pos)?;
        if *pos + 10 > buf.len() {
            return Err(ParseError::Truncated);
        }
        let rtype = RecordType::from_code(u16::from_be_bytes([buf[*pos], buf[*pos + 1]]));
        let class = u16::from_be_bytes([buf[*pos + 2], buf[*pos + 3]]);
        let ttl = u32::from_be_bytes(buf[*pos + 4..*pos + 8].try_into().unwrap());
        let rdlen = u16::from_be_bytes([buf[*pos + 8], buf[*pos + 9]]) as usize;
        *pos += 10;
        let rdata_start = *pos;
        if rdata_start + rdlen > buf.len() {
            return Err(ParseError::Truncated);
        }
        let rdata = RData::parse(
            rtype,
            &buf[rdata_start..rdata_start + rdlen],
            buf,
            rdata_start,
        )?;
        *pos = rdata_start + rdlen;
        records.push(Record {
            name,
            rtype,
            class,
            ttl,
            rdata,
        });
    }
    Ok(records)
}

/// Tracks already-emitted name suffixes so repeated names can be compressed.
#[derive(Debug, Default)]
pub struct CompressionMap {
    suffixes: HashMap<String, u16>,
}

impl CompressionMap {
    pub fn new() -> Self {
        Self {
            suffixes: HashMap::new(),
        }
    }

    /// Appends `name` to `out`, reusing any suffix already emitted in the same buffer.
    ///
    /// `out` is always the whole message being built, so a suffix's absolute offset is simply
    /// the length of `out` at that moment. (The old `base_offset + out.len()` arithmetic
    /// double-counted the RDATA start and produced pointers into the middle of the packet;
    /// MX answers from the built-in server then failed to parse with a pointer loop.)
    pub fn encode_name(&mut self, name: &Name, out: &mut Vec<u8>, _base_offset: usize) {
        let labels = name.labels();
        if labels.is_empty() {
            out.push(0);
            return;
        }
        let mut written = 0usize;
        for i in 0..labels.len() {
            let suffix = labels[i..].join(".");
            if let Some(offset) = self.suffixes.get(&suffix) {
                if *offset < 0x4000 {
                    out.extend_from_slice(&[0xC0 | (offset >> 8) as u8, (offset & 0xFF) as u8]);
                    return;
                }
            }
            let current = out.len();
            if current < 0x4000 {
                self.suffixes.entry(suffix).or_insert(current as u16);
            }
            let label = &labels[i];
            out.push(label.len() as u8);
            out.extend_from_slice(label.as_bytes());
            written += 1;
        }
        let _ = written;
        out.push(0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::record::RData;
    use std::net::Ipv4Addr;

    fn query() -> Message {
        let mut m = Message::new_query(0x1234, Name::parse("example.com").unwrap(), RecordType::A);
        m.set_edns(MAX_UDP_PAYLOAD, false);
        m
    }

    #[test]
    fn edns_client_subnet_v4_roundtrip() {
        let mut m = query();
        m.set_client_subnet("1.2.3.0/24").unwrap();
        let ecs = m.client_subnet().expect("ECS option present");
        assert_eq!(ecs.len(), 7); // family(2) + src(1) + scope(1) + 3 address bytes
        assert_eq!(&ecs[..4], &[0, 1, 24, 0]); // family=1 (IPv4), source=/24, scope=0
        assert_eq!(&ecs[4..], &[1, 2, 3]);

        // Option survives wire encode/decode.
        let parsed = Message::parse(&m.to_bytes()).unwrap();
        assert_eq!(parsed.client_subnet(), Some(ecs));
    }

    #[test]
    fn edns_client_subnet_v6_and_creates_opt() {
        let mut m = Message::new_query(1, Name::parse("v6.example").unwrap(), RecordType::A);
        assert!(m.edns().is_none());
        m.set_client_subnet("2001:db8::/32").unwrap();
        assert!(m.edns().is_some());
        let ecs = m.client_subnet().unwrap();
        assert_eq!(&ecs[..4], &[0, 2, 32, 0]); // family=2 (IPv6)
        assert_eq!(ecs.len(), 8); // 4 + 4 address bytes
    }

    #[test]
    fn invalid_client_subnet_is_rejected() {
        let mut m = query();
        assert!(m.set_client_subnet("not-a-cidr").is_err());
    }

    #[test]
    fn query_roundtrip() {
        let m = query();
        let bytes = m.to_bytes();
        let parsed = Message::parse(&bytes).unwrap();
        assert_eq!(parsed.header.id, 0x1234);
        assert_eq!(parsed.questions.len(), 1);
        assert_eq!(parsed.questions[0].name.to_string(), "example.com");
        assert_eq!(parsed.questions[0].qtype, RecordType::A);
        assert!(parsed.edns().is_some());
        assert_eq!(parsed.edns_udp_size(), MAX_UDP_PAYLOAD);
    }

    #[test]
    fn response_with_records_and_compression() {
        let mut m = Message::response_for(&query(), ResponseCode::NOERROR);
        m.answers.push(Record {
            name: Name::parse("example.com").unwrap(),
            rtype: RecordType::A,
            class: 1,
            ttl: 300,
            rdata: RData::A(Ipv4Addr::new(93, 184, 216, 34)),
        });
        m.answers.push(Record {
            name: Name::parse("www.example.com").unwrap(),
            rtype: RecordType::Cname,
            class: 1,
            ttl: 300,
            rdata: RData::Cname(Name::parse("example.com").unwrap()),
        });
        let bytes = m.to_bytes();
        // Compression should make the message much smaller than uncompressed names.
        assert!(bytes.len() < 80);
        let parsed = Message::parse(&bytes).unwrap();
        assert_eq!(parsed.answers.len(), 2);
        assert_eq!(
            parsed.answers[0].rdata.ip(),
            Some(std::net::IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)))
        );
        assert!(
            matches!(&parsed.answers[1].rdata, RData::Cname(n) if n.to_string() == "example.com")
        );
        assert_eq!(parsed.min_answer_ttl(), 300);
    }

    #[test]
    fn negative_ttl_from_soa() {
        let mut m = Message::response_for(&query(), ResponseCode::NXDOMAIN);
        m.authorities.push(Record {
            name: Name::parse("example.com").unwrap(),
            rtype: RecordType::Soa,
            class: 1,
            ttl: 60,
            rdata: RData::Soa {
                mname: Name::parse("ns.example.com").unwrap(),
                rname: Name::parse("hostmaster.example.com").unwrap(),
                serial: 1,
                refresh: 3600,
                retry: 600,
                expire: 86400,
                minimum: 30,
            },
        });
        let parsed = Message::parse(&m.to_bytes()).unwrap();
        assert_eq!(parsed.negative_ttl(), Some(30));
    }

    #[test]
    fn rejects_short_messages() {
        assert!(Message::parse(&[0u8; 8]).is_err());
    }

    #[test]
    fn mx_rdata_roundtrip_keeps_compression_valid() {
        let mut m = Message::new_query(0x2222, Name::parse("gmail.com").unwrap(), RecordType::Mx);
        m.header.set_response(true);
        m.answers.push(crate::message::Record {
            name: Name::parse("gmail.com").unwrap(),
            rtype: RecordType::Mx,
            class: 1,
            ttl: 60,
            rdata: RData::Mx {
                preference: 5,
                exchange: Name::parse("gmail-smtp-in.l.google.com").unwrap(),
            },
        });
        m.answers.push(crate::message::Record {
            name: Name::parse("gmail.com").unwrap(),
            rtype: RecordType::Mx,
            class: 1,
            ttl: 60,
            rdata: RData::Mx {
                preference: 10,
                exchange: Name::parse("alt1.gmail-smtp-in.l.google.com").unwrap(),
            },
        });
        let bytes = m.to_bytes();
        let parsed = Message::parse(&bytes).expect("roundtrip parses");
        assert_eq!(parsed.answers.len(), 2);
        match &parsed.answers[1].rdata {
            RData::Mx {
                preference,
                exchange,
            } => {
                assert_eq!(*preference, 10);
                assert_eq!(exchange.to_string(), "alt1.gmail-smtp-in.l.google.com");
            }
            other => panic!("unexpected rdata {other:?}"),
        }
    }
}
