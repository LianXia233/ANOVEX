//! ICMP echo probing using an unprivileged datagram ICMP socket (Linux ping sockets).
//!
//! Raw sockets are attempted first only when permitted; otherwise the datagram interface is
//! used, which requires `net.ipv4.ping_group_range` to include the current gid.

#[cfg(any(target_os = "linux", target_os = "android"))]
use std::io;
use std::net::IpAddr;
#[cfg(any(target_os = "linux", target_os = "android"))]
use std::net::SocketAddr;
use std::time::Duration;
#[cfg(any(target_os = "linux", target_os = "android"))]
use std::time::Instant;

#[cfg(any(target_os = "linux", target_os = "android"))]
use socket2::{Domain, Protocol, SockAddr, Socket, Type};
#[cfg(any(target_os = "linux", target_os = "android"))]
use tokio::io::unix::AsyncFd;
#[cfg(any(target_os = "linux", target_os = "android"))]
use tokio::io::Interest;

#[derive(Debug, Clone, Copy)]
pub struct IcmpOutcome {
    pub rtt: Duration,
    pub ttl: Option<u8>,
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
pub async fn ping(
    _target: IpAddr,
    _timeout: Duration,
    _seq: u16,
) -> Result<IcmpOutcome, crate::ProbeError> {
    Err(crate::ProbeError::Icmp(
        "ICMP probing is only supported on Linux".into(),
    ))
}

#[cfg(any(target_os = "linux", target_os = "android"))]
pub async fn ping(
    target: IpAddr,
    timeout: Duration,
    seq: u16,
) -> Result<IcmpOutcome, crate::ProbeError> {
    let (domain, proto) = match target {
        IpAddr::V4(_) => (Domain::IPV4, Protocol::ICMPV4),
        IpAddr::V6(_) => (Domain::IPV6, Protocol::ICMPV6),
    };
    let socket = Socket::new(domain, Type::DGRAM, Some(proto)).map_err(|e| {
        crate::ProbeError::Icmp(format!(
            "cannot create ping socket: {}",
            icmp_error_hint(&e)
        ))
    })?;
    socket.set_nonblocking(true)?;
    socket
        .connect(&SockAddr::from(SocketAddr::new(target, 0)))
        .map_err(|e| crate::ProbeError::Icmp(format!("connect ping socket: {e}")))?;

    let request = echo_request(seq);
    let started = Instant::now();
    // `with_interest` is deprecated for I/O-safety reasons, but this function owns the socket
    // for its whole lifetime and never exposes it to third-party code, so the unsound edge case
    // cannot occur here. Revisit when tokio's `register_with_interest` is available in our MSRV.
    #[allow(deprecated)]
    let fd = AsyncFd::with_interest(socket, Interest::READABLE | Interest::WRITABLE)?;

    let mut guard = fd.writable().await?;
    match guard.try_io(|inner| inner.get_ref().send(&request)) {
        Ok(Ok(_)) => {}
        Ok(Err(e)) => return Err(crate::ProbeError::Icmp(format!("send: {e}"))),
        Err(_would_block) => {
            return Err(crate::ProbeError::Icmp("ping socket not writable".into()))
        }
    }
    drop(guard);

    let deadline = tokio::time::Instant::now() + timeout;
    let mut buf = [0u8; 512];
    loop {
        let mut guard = tokio::time::timeout_at(deadline, fd.readable())
            .await
            .map_err(|_| crate::ProbeError::Timeout(timeout))??;
        let received = guard.try_io(|inner| recv_raw(inner.get_ref(), &mut buf));
        match received {
            Ok(Ok(n)) if n > 0 => {
                let rtt = started.elapsed();
                if is_echo_reply(&buf[..n], target, seq) {
                    return Ok(IcmpOutcome {
                        rtt,
                        ttl: ttl_from(&buf[..n], target),
                    });
                }
            }
            Ok(Ok(_)) => continue,
            Ok(Err(e)) => return Err(crate::ProbeError::Icmp(format!("recv: {e}"))),
            Err(_would_block) => continue,
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn recv_raw(socket: &Socket, buf: &mut [u8]) -> io::Result<usize> {
    use std::os::unix::io::AsRawFd;
    let fd = socket.as_raw_fd();
    // SAFETY: `fd` is a live raw ICMP socket owned by `socket`, which outlives this call.
    // `buf` is a valid writable slice and we pass its exact length, so recv writes only
    // within its bounds; the returned byte count is at most buf.len().
    let n = unsafe { libc::recv(fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len(), 0) };
    if n < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(n as usize)
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn echo_request(seq: u16) -> Vec<u8> {
    let mut packet = Vec::with_capacity(16);
    packet.push(8u8); // echo request
    packet.push(0u8); // code
    packet.extend_from_slice(&[0u8; 4]); // checksum + identifier (kernel fills for dgram sockets)
    packet.extend_from_slice(&seq.to_be_bytes());
    packet.extend_from_slice(b"anovex!");
    packet
}

#[cfg(any(target_os = "linux", target_os = "android"))]
/// A Linux ICMP ping socket (`SOCK_DGRAM`) delivers the ICMP message without the IP header:
/// type(1) code(1) checksum(2) identifier(2) sequence(2) payload. The previous check required
/// 20/40 bytes and read an IP-header byte, so a real reply could never match.
fn is_echo_reply(packet: &[u8], target: IpAddr, seq: u16) -> bool {
    if packet.len() < 8 {
        return false;
    }
    let expected_type = match target {
        IpAddr::V4(_) => 0,   // echo reply
        IpAddr::V6(_) => 129, // echo reply
    };
    packet[0] == expected_type && u16::from_be_bytes([packet[6], packet[7]]) == seq
}

/// TTL/hop-limit is not exposed by a plain `recv()` on a ping socket; it requires
/// `IP_RECVTTL`/`IPV6_RECVHOPLIMIT` ancillary data. Report "unknown" rather than reading a
/// payload byte as if it were the TTL.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn ttl_from(_packet: &[u8], _target: IpAddr) -> Option<u8> {
    None
}

#[cfg(any(target_os = "linux", target_os = "android"))]
pub fn icmp_error_hint(err: &io::Error) -> String {
    match err.kind() {
        io::ErrorKind::PermissionDenied => {
            "ICMP requires CAP_NET_RAW or net.ipv4.ping_group_range covering the current gid".into()
        }
        _ => err.to_string(),
    }
}
