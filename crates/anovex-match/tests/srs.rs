//! SRS binary rule-set decoder tests. A minimal writer mirrors sing-box `common/srs` +
//! `common/varbin` + `common/domain` encodings so the decoder is tested against real wire format.

use std::io::Write;

use anovex_match::srs::parse_srs;
use anovex_match::{MatchContext, RuleSetTable};

// item tags
const ITEM_KEYWORD: u8 = 3;
const ITEM_IPCIDR: u8 = 6;
const ITEM_PORT: u8 = 9;
const ITEM_PROCESS_NAME: u8 = 11;
const ITEM_DOMAIN: u8 = 2;
const ITEM_FINAL: u8 = 0xFF;

fn uvarint(v: u64, out: &mut Vec<u8>) {
    let mut x = v;
    while x >= 0x80 {
        out.push((x as u8) | 0x80);
        x >>= 7;
    }
    out.push(x as u8);
}

fn u16_slice(vals: &[u16], out: &mut Vec<u8>) {
    uvarint(vals.len() as u64, out);
    for v in vals {
        out.extend_from_slice(&v.to_be_bytes());
    }
}

fn u64_slice(vals: &[u64], out: &mut Vec<u8>) {
    uvarint(vals.len() as u64, out);
    for v in vals {
        out.extend_from_slice(&v.to_be_bytes());
    }
}

fn bytes_slice(b: &[u8], out: &mut Vec<u8>) {
    uvarint(b.len() as u64, out);
    out.extend_from_slice(b);
}

fn string_vec(vals: &[&str], out: &mut Vec<u8>) {
    uvarint(vals.len() as u64, out);
    for v in vals {
        bytes_slice(v.as_bytes(), out);
    }
}

/// sing-box `readIPSet`: version u8, BE u64 count, each range = uvarint len + addr + same for to.
fn ipset(addrs: &[std::net::IpAddr], out: &mut Vec<u8>) {
    out.push(1);
    out.extend_from_slice(&(addrs.len() as u64).to_be_bytes());
    for ip in addrs {
        match ip {
            std::net::IpAddr::V4(v) => {
                uvarint(4, out);
                out.extend_from_slice(&v.octets());
                uvarint(4, out);
                out.extend_from_slice(&v.octets());
            }
            std::net::IpAddr::V6(v) => {
                uvarint(16, out);
                out.extend_from_slice(&v.octets());
                uvarint(16, out);
                out.extend_from_slice(&v.octets());
            }
        }
    }
}

fn set_bit(bm: &mut Vec<u64>, i: usize) {
    while bm.len() <= i >> 6 {
        bm.push(0);
    }
    bm[i >> 6] |= 1u64 << (i & 63);
}

/// Minimal sing-box succinct set writer: keys must be sorted reversed domains.
fn succinct_set(keys: &[String], out: &mut Vec<u8>) {
    out.push(0); // reserved
    let mut leaves = Vec::new();
    let mut label_bitmap = Vec::new();
    let mut labels = Vec::new();
    let mut lidx = 0usize;
    #[derive(Clone)]
    struct Elt {
        s: usize,
        e: usize,
        col: usize,
    }
    let mut queue = vec![Elt {
        s: 0,
        e: keys.len(),
        col: 0,
    }];
    let mut i = 0;
    while i < queue.len() {
        let elt = queue[i].clone();
        let col = elt.col;
        if col == keys[elt.s].len() {
            queue[i].s = elt.s + 1;
            set_bit(&mut leaves, i);
        }
        let mut j = queue[i].s;
        while j < elt.e {
            let frm = j;
            while j < elt.e && keys[j].as_bytes()[col] == keys[frm].as_bytes()[col] {
                j += 1;
            }
            queue.push(Elt {
                s: frm,
                e: j,
                col: col + 1,
            });
            labels.push(keys[frm].as_bytes()[col]);
            // label positions are 0 bits in labelBitmap (already zero); only end markers are 1.
            lidx += 1;
        }
        set_bit(&mut label_bitmap, lidx);
        lidx += 1;
        i += 1;
    }
    u64_slice(&leaves, out);
    u64_slice(&label_bitmap, out);
    bytes_slice(&labels, out);
}

fn reverse_domain(s: &str) -> String {
    let mut parts: Vec<&str> = s.split('.').collect();
    parts.reverse();
    parts.join(".")
}

/// Builds a one-rule SRS file with the given raw rule-item payload.
fn srs_file(rule_items: &[u8], invert: bool) -> Vec<u8> {
    let mut plain = Vec::new();
    uvarint(1, &mut plain); // one rule
    plain.push(0); // default rule
    plain.extend_from_slice(rule_items);
    plain.push(ITEM_FINAL);
    plain.push(if invert { 1 } else { 0 });

    let mut encoder = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::best());
    encoder.write_all(&plain).unwrap();
    let compressed = encoder.finish().unwrap();

    let mut out = Vec::new();
    out.extend_from_slice(b"SRS");
    out.push(4); // version
    out.extend_from_slice(&compressed);
    out
}

fn ctx<'a>(
    domain: Option<&'a str>,
    ip: Option<std::net::IpAddr>,
    port: Option<u16>,
    process: Option<&'a str>,
) -> MatchContext<'a> {
    static EMPTY: std::sync::LazyLock<RuleSetTable> = std::sync::LazyLock::new(RuleSetTable::new);
    MatchContext {
        domain,
        dest_ip: ip,
        dest_port: port,
        process_name: process,
        rule_sets: Some(&*EMPTY),
        ..Default::default()
    }
}

#[test]
fn parses_keyword_ip_port_and_process_items() {
    let mut items = Vec::new();
    items.push(ITEM_KEYWORD);
    string_vec(&["ads-track"], &mut items);
    items.push(ITEM_PORT);
    u16_slice(&[443, 8443], &mut items);
    items.push(ITEM_PROCESS_NAME);
    string_vec(&["curl"], &mut items);

    let bytes = srs_file(&items, false);
    let set = parse_srs("test", &bytes).expect("SRS parses");
    assert!(set.matches(&ctx(
        Some("ads-track.example.com"),
        None,
        Some(8443),
        Some("curl"),
    )));
    assert!(!set.is_empty());
}

#[test]
fn parses_domain_succinct_set() {
    // exact: example.com ; suffix: ads.net
    let mut keys = vec![
        reverse_domain("example.com"), // "com.example"
        "net.ads.\r".to_string(),      // reversed of "\r.ads.net" (prefixLabel suffix)
    ];
    keys.sort();
    keys.dedup();
    let mut items = Vec::new();
    items.push(ITEM_DOMAIN);
    succinct_set(&keys, &mut items);

    let bytes = srs_file(&items, false);
    let set = parse_srs("domain-test", &bytes).expect("SRS domain parses");
    assert!(set.matches(&ctx(Some("example.com"), None, None, None)));
    assert!(set.matches(&ctx(Some("sub.ads.net"), None, None, None)));
    assert!(!set.matches(&ctx(Some("notexample.com"), None, None, None)));
}

#[test]
fn parses_ipset_into_cidrs() {
    // A two-address range [10.0.0.1, 10.0.0.1] is stored as a single-point range.
    let mut items = Vec::new();
    items.push(ITEM_IPCIDR);
    ipset(&["10.0.0.1".parse().unwrap()], &mut items);
    let bytes = srs_file(&items, false);
    let set = parse_srs("ip-test", &bytes).expect("SRS ipset parses");
    assert!(set.matches(&ctx(None, Some("10.0.0.1".parse().unwrap()), None, None)));
    assert!(!set.matches(&ctx(None, Some("10.0.0.2".parse().unwrap()), None, None)));
}

#[test]
fn rejects_bad_magic_and_truncated_data() {
    assert!(parse_srs("bad", b"NOTSRSxxxx").is_err());
    let mut truncated = srs_file(&[], false);
    truncated.truncate(5);
    assert!(parse_srs("bad", &truncated).is_err());
}

#[test]
fn rejects_unknown_item() {
    let items = vec![0xFE];
    let bytes = srs_file(&items, false);
    assert!(parse_srs("bad", &bytes).is_err());
}
