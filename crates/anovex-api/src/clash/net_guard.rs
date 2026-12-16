//! Guard rails for operator-supplied remote URLs fetched by the API (subscriptions).
//!
//! The WebUI runs in a browser and the API is reachable from the LAN: without an address
//! policy an authenticated page (or a crafted subscription update) could make the core issue
//! GETs to loopback-only services, RFC1918 hosts or the cloud metadata endpoint. All URLs are
//! restricted to http(s), every resolved address is checked against the reserved ranges, and
//! the connection is pinned to the vetted address so a second DNS lookup cannot rebind it.
//!
//! Operators who genuinely host a subscription on their LAN can opt out explicitly with
//! `ANOVEX_ALLOW_PRIVATE_SUBSCRIPTION=1`.

use std::net::{IpAddr, SocketAddr};

use reqwest::Url;

/// Returns true when a URL lookup/connection to `ip` must be refused.
pub fn is_forbidden_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_multicast()
                || o[0] == 0
                || (o[0] == 100 && (64..=127).contains(&o[1]))
                || (o[0] == 192 && o[1] == 0 && o[2] == 0)
                || (o[0] == 198 && (o[1] == 18 || o[1] == 19))
        }
        IpAddr::V6(v6) => {
            let seg = v6.segments();
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (seg[0] & 0xfe00) == 0xfc00
                || (seg[0] & 0xffc0) == 0xfe80
                || v6
                    .to_ipv4_mapped()
                    .is_some_and(|v4| is_forbidden_ip(IpAddr::V4(v4)))
        }
    }
}

fn private_allowed() -> bool {
    std::env::var("ANOVEX_ALLOW_PRIVATE_SUBSCRIPTION")
        .map(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
        .unwrap_or(false)
}

/// Parses and validates the URL scheme and any IP-literal host.
pub fn parse_url(raw: &str) -> Result<Url, String> {
    let parsed = Url::parse(raw.trim()).map_err(|_| "订阅地址不是合法的 URL".to_string())?;
    match parsed.scheme() {
        "http" | "https" => {}
        _ => return Err("订阅地址只支持 http/https".into()),
    }
    match parsed.host() {
        None => return Err("订阅地址缺少主机名".into()),
        Some(url::Host::Ipv4(v4)) => {
            if !private_allowed() && is_forbidden_ip(IpAddr::V4(v4)) {
                return Err("订阅地址指向内网或保留地址，已拒绝".into());
            }
        }
        Some(url::Host::Ipv6(v6)) => {
            if !private_allowed() && is_forbidden_ip(IpAddr::V6(v6)) {
                return Err("订阅地址指向内网或保留地址，已拒绝".into());
            }
        }
        Some(url::Host::Domain(_)) => {}
    }
    Ok(parsed)
}

/// Resolves `host:port` and rejects the URL when any address falls in a forbidden range.
pub async fn resolve_public_addrs(host: &str, port: u16) -> Result<Vec<SocketAddr>, String> {
    let bare = host.trim_matches(['[', ']']);
    if let Ok(ip) = bare.parse::<IpAddr>() {
        if !private_allowed() && is_forbidden_ip(ip) {
            return Err("订阅地址解析到内网或保留地址，已拒绝".into());
        }
        return Ok(vec![SocketAddr::new(ip, port)]);
    }
    let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host, port))
        .await
        .map_err(|_| "订阅地址域名解析失败".to_string())?
        .collect();
    if addrs.is_empty() {
        return Err("订阅地址域名解析不到任何地址".into());
    }
    if !private_allowed() && addrs.iter().any(|a| is_forbidden_ip(a.ip())) {
        return Err("订阅地址解析到内网或保留地址，已拒绝".into());
    }
    Ok(addrs)
}

/// Maps a transport error to a short, sanitised message (never echoing internal response
/// bodies or resolved addresses back to the caller).
pub fn describe_reqwest_error(error: &reqwest::Error) -> String {
    if error.is_timeout() {
        "订阅请求超时".into()
    } else if error.is_connect() {
        "订阅连接失败".into()
    } else {
        "订阅请求失败".into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reserved_ranges_are_blocked_and_public_ips_allowed() {
        for ip in [
            "127.0.0.1",
            "10.0.0.1",
            "172.16.0.1",
            "172.31.255.255",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.0.1",
            "0.0.0.0",
            "::1",
            "::",
            "fe80::1",
            "fc00::1",
            "fd12::1",
            "::ffff:127.0.0.1",
        ] {
            let ip: IpAddr = ip.parse().unwrap();
            assert!(is_forbidden_ip(ip), "{ip} must be forbidden");
        }
        for ip in ["1.1.1.1", "8.8.8.8", "172.32.0.1", "2606:4700:4700::1111"] {
            let ip: IpAddr = ip.parse().unwrap();
            assert!(!is_forbidden_ip(ip), "{ip} must be allowed");
        }
    }

    #[test]
    fn url_scheme_and_literal_hosts_are_validated() {
        assert!(parse_url("ftp://example.com/sub").is_err());
        assert!(parse_url("file:///etc/passwd").is_err());
        assert!(parse_url("not a url").is_err());
        assert!(parse_url("http://127.0.0.1:8080/sub").is_err());
        assert!(parse_url("http://[::1]:8080/sub").is_err());
        assert!(parse_url("http://169.254.169.254/latest/meta-data").is_err());
        assert!(parse_url("https://example.com/sub").is_ok());
        assert!(parse_url("http://8.8.8.8/sub").is_ok());
    }

    #[tokio::test]
    async fn loopback_hostname_resolution_is_rejected() {
        // `localhost` resolves to a loopback address and must be refused.
        let result = resolve_public_addrs("localhost", 80).await;
        if std::env::var("ANOVEX_ALLOW_PRIVATE_SUBSCRIPTION").is_err() {
            assert!(result.is_err());
        }
    }
}
