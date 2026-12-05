//! Async network helpers: resolution, dialing with timeout, socket tuning.

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use tokio::net::{TcpSocket, TcpStream, UdpSocket};
use tokio::time::timeout;

use crate::addr::SocksAddr;

/// Every socket the core opens carries this mark. The DNS-takeover rules bypass marked packets so
/// the core's own plaintext UDP/TCP upstream queries are never redirected back into its listener.
pub const ANOVEX_SOCKET_MARK: u32 = 0x1a2b;

#[cfg(any(target_os = "linux", target_os = "android"))]
fn mark_socket<T: std::os::fd::AsFd>(socket: &T) {
    let sock = socket2::SockRef::from(socket);
    // Best effort: root is required for SO_MARK; a failure must not break normal dialing.
    let _ = sock.set_mark(ANOVEX_SOCKET_MARK);
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
fn mark_socket<T>(_socket: &T) {}

/// Resolves a target to one or more socket addresses, honouring a timeout.
pub async fn resolve_target(
    target: &SocksAddr,
    resolve_timeout: Duration,
) -> io::Result<Vec<SocketAddr>> {
    if let Some(addr) = target.as_socket_addr() {
        return Ok(vec![addr]);
    }
    let host = target.domain().unwrap_or_default();
    let port = target.port();
    let lookup = tokio::net::lookup_host((host, port));
    match timeout(resolve_timeout, lookup).await {
        Ok(Ok(iter)) => {
            let addrs: Vec<SocketAddr> = iter.collect();
            if addrs.is_empty() {
                Err(io::Error::new(
                    io::ErrorKind::AddrNotAvailable,
                    "no address resolved",
                ))
            } else {
                Ok(addrs)
            }
        }
        Ok(Err(e)) => Err(e),
        Err(_) => Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "dns lookup timed out",
        )),
    }
}

/// Orders addresses according to a preference strategy.
pub fn order_addrs(addrs: &mut [SocketAddr], prefer_ipv6: bool) {
    addrs.sort_by_key(|a| {
        let is_v6 = a.is_ipv6();
        // prefer the requested family first, but always keep IPv4 before IPv6 when neutral.
        if prefer_ipv6 {
            !is_v6
        } else {
            is_v6
        }
    });
}

/// Dials TCP with connect timeout and optional TCP keepalive configuration.
pub async fn dial_tcp(
    addr: SocketAddr,
    connect_timeout: Duration,
    keepalive: Option<Duration>,
) -> io::Result<TcpStream> {
    let socket = if addr.is_ipv4() {
        TcpSocket::new_v4()?
    } else {
        TcpSocket::new_v6()?
    };
    mark_socket(&socket);
    let stream = match timeout(connect_timeout, socket.connect(addr)).await {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => return Err(e),
        Err(_) => {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "tcp connect timed out",
            ))
        }
    };
    let _ = stream.set_nodelay(true);
    if let Some(interval) = keepalive {
        configure_keepalive(&stream, interval)?;
    }
    Ok(stream)
}

fn configure_keepalive(stream: &TcpStream, interval: Duration) -> io::Result<()> {
    use socket2::{SockRef, TcpKeepalive};
    let sock = SockRef::from(stream);
    let ka = TcpKeepalive::new()
        .with_time(interval)
        .with_interval(interval);
    sock.set_tcp_keepalive(&ka)
}

/// Binds a UDP socket. Prefers dual-stack when `ipv6` is enabled and no IP is given.
pub async fn bind_udp(listen: &SocksAddr, ipv6: bool) -> io::Result<UdpSocket> {
    let socket = match listen.as_socket_addr() {
        Some(addr) => UdpSocket::bind(addr).await?,
        None => {
            if ipv6 {
                UdpSocket::bind("[::]:0").await?
            } else {
                UdpSocket::bind("0.0.0.0:0").await?
            }
        }
    };
    mark_socket(&socket);
    Ok(socket)
}

/// Converts a resolved IP into a socket address with the target port.
pub fn ip_with_port(ip: IpAddr, port: u16) -> SocketAddr {
    SocketAddr::new(ip, port)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ordering_prefers_family() {
        let mut addrs = vec![
            "[::1]:1".parse::<SocketAddr>().unwrap(),
            "127.0.0.1:1".parse().unwrap(),
        ];
        order_addrs(&mut addrs, false);
        assert!(addrs[0].is_ipv4());
        order_addrs(&mut addrs, true);
        assert!(addrs[0].is_ipv6());
    }
}
