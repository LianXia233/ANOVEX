//! Inbound protocol sniffing for real-IP DNS deployments.
//!
//! When the DNS server answers with real addresses, a proxy inbound only observes a numeric
//! destination. Sniffing reads the first application bytes (TLS ClientHello SNI or HTTP Host)
//! and recovers the domain so domain rules still match. Peeking is non-destructive: the caller
//! can read the very same bytes after a successful sniff.

use std::net::IpAddr;
use std::time::Duration;

use tokio::net::TcpStream;
use tokio::time::{timeout, Instant};

/// Per-inbound sniffing policy.
#[derive(Debug, Clone, Copy)]
pub struct SniffConfig {
    /// Whether to sniff the first application bytes for a hostname.
    pub enabled: bool,
    /// Dial the sniffed domain through anovex DNS instead of the original real IP.
    pub override_destination: bool,
    /// Maximum time to wait for the first application bytes before giving up.
    pub timeout: Duration,
}

impl Default for SniffConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            override_destination: false,
            timeout: Duration::from_millis(250),
        }
    }
}

/// Application protocol that yielded a sniffed hostname.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SniffProtocol {
    Tls,
    Http,
}

/// A hostname recovered from inbound application bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SniffResult {
    pub domain: String,
    pub protocol: SniffProtocol,
}

/// Recover a domain from a TLS ClientHello's Server Name Indication extension.
///
/// `data` may be a partial record; the function returns `None` until enough bytes are present.
/// Malformed records are rejected rather than guessed.
pub fn sniff_tls_sni(data: &[u8]) -> Option<String> {
    // TLS record header: type(1) version(2) length(2)
    if data.len() < 5 || data[0] != 0x16 {
        return None;
    }
    let record_len = u16::from_be_bytes([data[3], data[4]]) as usize;
    if record_len < 4 || data.len() < 5 + record_len {
        return None;
    }
    let hs = &data[5..5 + record_len];
    // Handshake header: type(1) length(3)
    if hs[0] != 0x01 {
        return None;
    }
    let hs_len = ((hs[1] as usize) << 16) | ((hs[2] as usize) << 8) | hs[3] as usize;
    if hs.len() < 4 + hs_len {
        return None;
    }
    let body = &hs[4..4 + hs_len];
    // ClientHello: version(2) random(32) session_id(1+n) cipher_suites(2+n) compression(1+n)
    if body.len() < 35 {
        return None;
    }
    let mut pos = 34;
    let sid_len = *body.get(pos)? as usize;
    pos += 1 + sid_len;
    let cs_len = u16::from_be_bytes([*body.get(pos)?, *body.get(pos + 1)?]) as usize;
    pos += 2 + cs_len;
    let comp_len = *body.get(pos)? as usize;
    pos += 1 + comp_len;
    if pos + 2 > body.len() {
        return None;
    }
    let ext_len = u16::from_be_bytes([*body.get(pos)?, *body.get(pos + 1)?]) as usize;
    pos += 2;
    if pos + ext_len > body.len() {
        return None;
    }
    let exts_end = pos + ext_len;
    while pos + 4 <= exts_end {
        let typ = u16::from_be_bytes([body[pos], body[pos + 1]]);
        let len = u16::from_be_bytes([body[pos + 2], body[pos + 3]]) as usize;
        pos += 4;
        if pos + len > exts_end {
            return None;
        }
        if typ == 0x0000 {
            // server_name_list: len(2) [name_type(1) len(2) name]
            let ext = &body[pos..pos + len];
            if ext.len() < 5 {
                return None;
            }
            let list_len = u16::from_be_bytes([ext[0], ext[1]]) as usize;
            if list_len == 0 || list_len > ext.len() - 2 {
                return None;
            }
            let mut p = 2;
            let list_end = 2 + list_len;
            while p + 3 <= list_end {
                let name_type = ext[p];
                let name_len = u16::from_be_bytes([ext[p + 1], ext[p + 2]]) as usize;
                p += 3;
                if p + name_len > list_end {
                    return None;
                }
                if name_type == 0 {
                    if let Ok(s) = std::str::from_utf8(&ext[p..p + name_len]) {
                        if let Some(d) = normalize_domain(s) {
                            return Some(d);
                        }
                    }
                }
                p += name_len;
            }
        }
        pos += len;
    }
    None
}

/// Extract the Host from an HTTP/1.x request (absolute-form URI or `Host` header).
pub fn sniff_http_host(data: &[u8]) -> Option<String> {
    // Binary application data (e.g. TLS) is not HTTP.
    let end = data.iter().position(|&b| b == 0).unwrap_or(data.len());
    let text = std::str::from_utf8(&data[..end]).ok()?;
    let mut lines = text.split(['\r', '\n']).filter(|l| !l.trim().is_empty());
    let request_line = lines.next()?;
    let mut parts = request_line.split_whitespace();
    let method = parts.next()?;
    let uri = parts.next()?;
    if method.is_empty() || uri.is_empty() {
        return None;
    }
    if let Some(authority) = uri
        .strip_prefix("http://")
        .or_else(|| uri.strip_prefix("https://"))
    {
        let host_port = authority.split('/').next().unwrap_or(authority);
        if let Some(d) = normalize_domain(host_port) {
            return Some(d);
        }
    }
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            if name.trim().eq_ignore_ascii_case("host") {
                if let Some(d) = normalize_domain(value.trim()) {
                    return Some(d);
                }
            }
        }
    }
    None
}

/// Try TLS SNI first, then HTTP Host.
pub fn sniff(data: &[u8]) -> Option<SniffResult> {
    sniff_tls_sni(data)
        .map(|domain| SniffResult {
            domain,
            protocol: SniffProtocol::Tls,
        })
        .or_else(|| {
            sniff_http_host(data).map(|domain| SniffResult {
                domain,
                protocol: SniffProtocol::Http,
            })
        })
}

/// Peek at the first application bytes of an established TCP stream and sniff a hostname.
///
/// The peek is non-destructive. It keeps peeking (up to `wait`) while the bytes are a partial
/// TLS record, so a ClientHello split across segments is still recovered.
pub async fn sniff_stream(stream: &mut TcpStream, wait: Duration) -> Option<SniffResult> {
    let mut buf = vec![0u8; 16 * 1024];
    let deadline = Instant::now() + wait;
    // Probe briefly for the first bytes. Proxies that wait for a handshake reply before sending
    // application data must not pay the full `wait` on every connection, so an idle probe
    // returns immediately. Transparent inbounds receive the first segment right away and still
    // get the full budget to assemble a fragmented ClientHello.
    let probe = Duration::from_millis(30).min(wait);
    let Ok(Ok(mut n)) = timeout(probe, stream.peek(&mut buf)).await else {
        return None;
    };
    if n == 0 {
        return None;
    }
    loop {
        if let Some(result) = sniff(&buf[..n]) {
            return Some(result);
        }
        let now = Instant::now();
        if n >= buf.len() || now >= deadline {
            return None;
        }
        let Ok(Ok(more)) = timeout(deadline - now, stream.peek(&mut buf)).await else {
            return None;
        };
        if more == n {
            return None;
        }
        n = more;
    }
}

/// Normalize a host token: strip port and trailing dot, lowercase, reject IPs and invalid labels.
fn normalize_domain(input: &str) -> Option<String> {
    let s = input.trim().trim_end_matches('.');
    let host = if s.starts_with('[') {
        // IPv6 literal — not a domain.
        return None;
    } else if let Some((h, port)) = s.rsplit_once(':') {
        if port.chars().all(|c| c.is_ascii_digit()) {
            h
        } else {
            s
        }
    } else {
        s
    };
    if host.is_empty() || host.len() > 253 {
        return None;
    }
    if host.parse::<IpAddr>().is_ok() {
        return None;
    }
    let lower = host.to_ascii_lowercase();
    for label in lower.split('.') {
        if label.is_empty() || label.len() > 63 {
            return None;
        }
        if label.starts_with('-') || label.ends_with('-') {
            return None;
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return None;
        }
    }
    Some(lower)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build a minimal but well-formed TLS ClientHello carrying one SNI host name.
    fn client_hello(domain: &str) -> Vec<u8> {
        let name = domain.as_bytes();
        let mut sni = Vec::new();
        sni.extend_from_slice(&[0x00, 0x00]); // server_name_list length placeholder
        sni.push(0x00); // host_name
        sni.extend_from_slice(&(name.len() as u16).to_be_bytes());
        sni.extend_from_slice(name);
        let list_len = (sni.len() - 2) as u16;
        sni[..2].copy_from_slice(&list_len.to_be_bytes());

        let mut extensions = Vec::new();
        extensions.extend_from_slice(&[0x00, 0x00]); // type = server_name
        extensions.extend_from_slice(&(sni.len() as u16).to_be_bytes());
        extensions.extend_from_slice(&sni);

        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]); // client version
        body.extend_from_slice(&[0u8; 32]); // random
        body.push(0x00); // session_id length
        body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]); // cipher suites
        body.push(0x01); // compression methods length
        body.push(0x00);
        body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
        body.extend_from_slice(&extensions);

        let mut hs = vec![0x01]; // ClientHello
        hs.extend_from_slice(&[
            ((body.len() >> 16) & 0xff) as u8,
            ((body.len() >> 8) & 0xff) as u8,
            (body.len() & 0xff) as u8,
        ]);
        hs.extend_from_slice(&body);

        let mut record = vec![0x16, 0x03, 0x01];
        record.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        record.extend_from_slice(&hs);
        record
    }

    #[test]
    fn tls_sni_is_extracted_and_normalized() {
        let hello = client_hello("WWW.Example.COM.");
        assert_eq!(sniff_tls_sni(&hello).as_deref(), Some("www.example.com"));
        let result = sniff(&hello).unwrap();
        assert_eq!(result.protocol, SniffProtocol::Tls);
        assert_eq!(result.domain, "www.example.com");
    }

    #[test]
    fn tls_partial_record_yields_none() {
        let hello = client_hello("example.com");
        assert_eq!(sniff_tls_sni(&hello[..10]), None);
    }

    #[test]
    fn tls_without_sni_yields_none() {
        let mut hello = client_hello("example.com");
        // A non-handshake record type is rejected.
        hello[0] = 0x17;
        assert_eq!(sniff_tls_sni(&hello), None);
    }

    #[test]
    fn http_absolute_uri_host() {
        let req = b"GET http://Example.COM:8080/path HTTP/1.1\r\nHost: Example.COM:8080\r\n\r\n";
        assert_eq!(sniff_http_host(req).as_deref(), Some("example.com"));
    }

    #[test]
    fn http_host_header() {
        let req = b"GET /path HTTP/1.1\r\nHost: proxy.example.net\r\nUser-Agent: x\r\n\r\n";
        assert_eq!(sniff_http_host(req).as_deref(), Some("proxy.example.net"));
    }

    #[test]
    fn http_connect_authority() {
        let req =
            b"CONNECT tunnel.example.org:443 HTTP/1.1\r\nHost: tunnel.example.org:443\r\n\r\n";
        assert_eq!(sniff_http_host(req).as_deref(), Some("tunnel.example.org"));
    }

    #[test]
    fn http_binary_and_ip_host_rejected() {
        assert_eq!(sniff_http_host(b"\x16\x03\x01\x00\x10binary"), None);
        assert_eq!(
            sniff_http_host(b"GET / HTTP/1.1\r\nHost: 127.0.0.1:80\r\n\r\n"),
            None
        );
    }

    #[test]
    fn sniff_prefers_tls_over_http() {
        let hello = client_hello("tls.example.com");
        let result = sniff(&hello).unwrap();
        assert_eq!(result.protocol, SniffProtocol::Tls);
        assert_eq!(result.domain, "tls.example.com");
    }

    #[test]
    fn normalize_rejects_invalid_labels() {
        assert_eq!(normalize_domain("bad label.com"), None);
        assert_eq!(normalize_domain("-bad.com"), None);
        assert_eq!(normalize_domain("[::1]:443"), None);
        // Non-numeric suffix is treated as part of the host and rejected for the colon.
        assert_eq!(normalize_domain("example.com:notaport"), None);
    }
}
