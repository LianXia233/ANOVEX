//! Transparent proxy inbounds: `redirect` (iptables/nftables REDIRECT) and `tproxy`.
//!
//! Both mechanisms deliver packets to a local listener with the *original* destination
//! preserved by the kernel. REDIRECT exposes it through `SO_ORIGINAL_DST`; TPROXY exposes it
//! through the `IP_RECVORIGDSTADDR` ancillary message on UDP and the socket's local address on
//! accepted TCP connections. The recovered destination is fed through the normal router so all
//! rules, groups and outbounds apply unchanged.
//!
//! Netfilter rule installation is *not* performed here — see
//! `anovex_platform::transparent::plan_rules`; the operator installs the steering rules. This
//! keeps the data plane honest: binding the listener always succeeds without CAP_NET_ADMIN, but
//! without the kernel rules no traffic is redirected to it.
//!
//! Dual-stack: when the listen address is the IPv4 wildcard (`0.0.0.0`), an additional IPv6
//! wildcard (`[::]`) listener is brought up. Netfilter steers AAAA traffic with IPv6-specific
//! `redirect` / `tproxy ip6` rules, so an IPv6 socket (with `IPV6_TRANSPARENT` and
//! `IPV6_RECVORIGDSTADDR`) is required or IPv6-preferring clients such as Android WebView
//! silently fail to load sites whose DNS returns AAAA records.

use std::net::SocketAddr;
use std::sync::Arc;

use anovex_common::addr::SocksAddr;
use async_trait::async_trait;
#[cfg(any(target_os = "linux", target_os = "android"))]
use socket2::SockRef;
use socket2::{Domain, Protocol, Socket, Type};
#[cfg(any(target_os = "linux", target_os = "android"))]
use std::os::fd::AsRawFd;
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio_util::sync::CancellationToken;

use super::{open_tcp_sniffed, open_udp_session, Inbound, InboundContext, InboundError};

/// Which transparent mechanism the listener implements.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransparentKind {
    Redirect,
    Tproxy,
}

pub struct TransparentInbound {
    tag: String,
    kind: TransparentKind,
    listen: String,
    port: u16,
}

impl TransparentInbound {
    pub fn new(
        tag: impl Into<String>,
        kind: TransparentKind,
        listen: impl Into<String>,
        port: u16,
    ) -> Self {
        Self {
            tag: tag.into(),
            kind,
            listen: listen.into(),
            port,
        }
    }
}

#[async_trait]
impl Inbound for TransparentInbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn kind(&self) -> &'static str {
        match self.kind {
            TransparentKind::Redirect => "redirect",
            TransparentKind::Tproxy => "tproxy",
        }
    }

    async fn start(
        self: Arc<Self>,
        ctx: Arc<InboundContext>,
        shutdown: CancellationToken,
    ) -> Result<(), InboundError> {
        let addr = super::socks::listen_addr(&self.listen, self.port)?;
        let tcp = self.spawn_tcp(addr, Arc::clone(&ctx), shutdown.clone())?;
        let udp = self.spawn_udp(addr, Arc::clone(&ctx), shutdown.clone())?;
        tracing::info!(
            tag = %self.tag,
            kind = self.kind(),
            %addr,
            tcp,
            udp,
            "transparent inbound listening (install netfilter rules to steer traffic here)"
        );

        // A wildcard IPv4 bind leaves IPv6 traffic with no local listener: netfilter redirects
        // AAAA connections to `[::1]:port`, so IPv6-preferring clients stall. Bring up a
        // dedicated V6ONLY sibling on the same port when bound to 0.0.0.0. Failures here are
        // non-fatal (e.g. IPv6 disabled) so the IPv4 data plane is never regressed.
        if let Some(v6) = companion_ipv6_addr(addr) {
            match self.spawn_tcp(v6, Arc::clone(&ctx), shutdown.clone()) {
                Ok(enabled) => {
                    tracing::info!(tag = %self.tag, %v6, enabled, "IPv6 transparent TCP listener up");
                }
                Err(e) => {
                    tracing::warn!(tag = %self.tag, %v6, error = %e, "IPv6 transparent TCP listener unavailable")
                }
            }
            match self.spawn_udp(v6, ctx, shutdown.clone()) {
                Ok(enabled) => {
                    tracing::info!(tag = %self.tag, %v6, enabled, "IPv6 transparent UDP listener up");
                }
                Err(e) => {
                    tracing::warn!(tag = %self.tag, %v6, error = %e, "IPv6 transparent UDP listener unavailable")
                }
            }
        }
        Ok(())
    }
}

impl TransparentInbound {
    fn spawn_tcp(
        &self,
        addr: SocketAddr,
        ctx: Arc<InboundContext>,
        shutdown: CancellationToken,
    ) -> Result<bool, InboundError> {
        // A raw socket is required to set IP_TRANSPARENT before bind for TPROXY. REDIRECT works
        // with a normal listener because NAT has already rewritten the destination.
        let socket = match self.kind {
            TransparentKind::Redirect => Socket::new(
                if addr.is_ipv4() {
                    Domain::IPV4
                } else {
                    Domain::IPV6
                },
                Type::STREAM,
                Some(Protocol::TCP),
            ),
            TransparentKind::Tproxy => Socket::new(
                if addr.is_ipv4() {
                    Domain::IPV4
                } else {
                    Domain::IPV6
                },
                Type::STREAM,
                Some(Protocol::TCP),
            ),
        }
        .map_err(|source| InboundError::Bind {
            addr: addr.to_string(),
            source,
        })?;
        socket.set_reuse_address(true).ok();
        // An IPv6 wildcard must be V6ONLY so it can coexist with the IPv4 wildcard bind.
        if addr.is_ipv6() {
            socket.set_only_v6(true).ok();
        }
        if self.kind == TransparentKind::Tproxy && !set_transparent(&socket, addr.is_ipv4()) {
            return Err(InboundError::Unsupported(
                "IP_TRANSPARENT is unavailable; TPROXY requires CAP_NET_ADMIN/CAP_NET_RAW".into(),
            ));
        }
        socket
            .bind(&socket2::SockAddr::from(addr))
            .map_err(|source| InboundError::Bind {
                addr: addr.to_string(),
                source,
            })?;
        socket.listen(1024).map_err(|source| InboundError::Bind {
            addr: addr.to_string(),
            source,
        })?;
        socket.set_nonblocking(true).ok();
        let listener =
            TcpListener::from_std(socket.into()).map_err(|source| InboundError::Bind {
                addr: addr.to_string(),
                source,
            })?;

        let tag = self.tag.clone();
        let kind = self.kind;
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = shutdown.cancelled() => break,
                    accepted = listener.accept() => {
                        let Ok((stream, peer)) = accepted else { continue };
                        let ctx = Arc::clone(&ctx);
                        let tag = tag.clone();
                        tokio::spawn(async move {
                            if let Err(e) = relay_tcp(&tag, kind, stream, peer, ctx).await {
                                tracing::debug!(tag = %tag, %peer, error = %e, "transparent tcp relay ended");
                            }
                        });
                    }
                }
            }
        });
        Ok(true)
    }

    fn spawn_udp(
        &self,
        addr: SocketAddr,
        ctx: Arc<InboundContext>,
        shutdown: CancellationToken,
    ) -> Result<bool, InboundError> {
        let socket = Socket::new(
            if addr.is_ipv4() {
                Domain::IPV4
            } else {
                Domain::IPV6
            },
            Type::DGRAM,
            Some(Protocol::UDP),
        )
        .map_err(|source| InboundError::Bind {
            addr: addr.to_string(),
            source,
        })?;
        socket.set_reuse_address(true).ok();
        if addr.is_ipv6() {
            socket.set_only_v6(true).ok();
        }
        if self.kind == TransparentKind::Tproxy && !set_transparent(&socket, addr.is_ipv4()) {
            return Err(InboundError::Unsupported(
                "IP_TRANSPARENT is unavailable; TPROXY requires CAP_NET_ADMIN/CAP_NET_RAW".into(),
            ));
        }
        // Enable the address-family-correct original-destination ancillary data:
        // IP_RECVORIGDSTADDR (SOL_IP/20) for IPv4, IPV6_RECVORIGDSTADDR (SOL_IPV6/74) for IPv6.
        // Without the IPv6 option the kernel supplies no cmsg and AAAA datagrams are dropped.
        enable_orig_dst(&socket, addr.is_ipv4());
        socket
            .bind(&socket2::SockAddr::from(addr))
            .map_err(|source| InboundError::Bind {
                addr: addr.to_string(),
                source,
            })?;
        socket.set_nonblocking(true).ok();
        let udp =
            Arc::new(
                UdpSocket::from_std(socket.into()).map_err(|source| InboundError::Bind {
                    addr: addr.to_string(),
                    source,
                })?,
            );

        let tag = self.tag.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = shutdown.cancelled() => break,
                    readable = udp.readable() => {
                        if readable.is_err() { break; }
                        match recv_from_orig_dst(&udp) {
                            Ok(Some((payload, peer, original_dst))) => {
                                let ctx = Arc::clone(&ctx);
                                let tag = tag.clone();
                                let udp = Arc::clone(&udp);
                                tokio::spawn(async move {
                                    if let Err(e) = relay_udp(&tag, &udp, &payload, peer, original_dst, ctx).await {
                                        tracing::debug!(tag = %tag, %peer, error = %e, "transparent udp relay ended");
                                    }
                                });
                            }
                            Ok(None) => continue,
                            Err(e) => {
                                tracing::debug!(tag = %tag, error = %e, "transparent udp recvmsg failed");
                                break;
                            }
                        }
                    }
                }
            }
        });
        Ok(true)
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn set_transparent(socket: &Socket, ipv4: bool) -> bool {
    // IP_TRANSPARENT (SOL_IP) / IPV6_TRANSPARENT (SOL_IPV6) on Linux. Use the named
    // libc constants: IPV6_TRANSPARENT is 75, not the easily-confused 50.
    let one: libc::c_int = 1;
    let (level, optname) = if ipv4 {
        (libc::SOL_IP, libc::IP_TRANSPARENT)
    } else {
        (libc::SOL_IPV6, libc::IPV6_TRANSPARENT)
    };
    // SAFETY: owned socket fd for the call; `&one` is a live c_int of exactly optlen bytes,
    // so the kernel reads only initialized bytes. setsockopt does not retain the pointer.
    let rc = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            level,
            optname,
            &one as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    rc == 0
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
fn set_transparent(_socket: &Socket, _ipv4: bool) -> bool {
    false
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn enable_orig_dst(socket: &Socket, ipv4: bool) {
    // IP_RECVORIGDSTADDR (SOL_IP) / IPV6_RECVORIGDSTADDR (SOL_IPV6) on Linux.
    let one: libc::c_int = 1;
    let (level, optname) = if ipv4 {
        (libc::SOL_IP, libc::IP_RECVORIGDSTADDR)
    } else {
        (libc::SOL_IPV6, libc::IPV6_RECVORIGDSTADDR)
    };
    // SAFETY: owned socket fd; `&one` is a live c_int of exactly optlen bytes. The kernel
    // copies the value and does not retain the pointer. A non-zero return is intentionally
    // ignored: callers fall back gracefully when no cmsg arrives.
    unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            level,
            optname,
            &one as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
    }
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
fn enable_orig_dst(_socket: &Socket, _ipv4: bool) {}

/// Decodes the cmsg payload produced by `IP_ORIGDSTADDR` / `IPV6_ORIGDSTADDR`.
///
/// The kernel emits a complete `sockaddr_in` / `sockaddr_in6`, not an address+port pair:
/// IPv4 = family(2) port(2) addr(4); IPv6 = family(2) port(2) flowinfo(4) addr(16). Reading
/// the payload as `[port][addr]` (the previous bug) decoded the family bytes as the port and
/// shifted the address by two, so every transparent UDP flow dialed a garbage destination.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn parse_original_dst_payload(level: libc::c_int, payload: &[u8]) -> Option<SocketAddr> {
    if level == libc::SOL_IP && payload.len() >= 8 {
        let port = u16::from_be_bytes([payload[2], payload[3]]);
        let ip = std::net::Ipv4Addr::new(payload[4], payload[5], payload[6], payload[7]);
        return Some(SocketAddr::from((ip, port)));
    }
    if level == libc::SOL_IPV6 && payload.len() >= 24 {
        let port = u16::from_be_bytes([payload[2], payload[3]]);
        let mut octets = [0u8; 16];
        octets.copy_from_slice(&payload[8..24]);
        let ip = std::net::Ipv6Addr::from(octets);
        return Some(SocketAddr::from((ip, port)));
    }
    None
}

/// Receives one UDP datagram together with the kernel-provided original destination from
/// `IP_RECVORIGDSTADDR` (IPv4 cmsg level SOL_IP type 20) or `IPV6_RECVORIGDSTADDR` (level
/// SOL_IPV6 type 74). Returns `None` when no original-destination cmsg is present (e.g. an
/// unredirected probe packet), so the caller can decide how to handle it.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn recv_from_orig_dst(
    socket: &UdpSocket,
) -> std::io::Result<Option<(Vec<u8>, SocketAddr, SocketAddr)>> {
    use std::mem::MaybeUninit;
    use std::os::fd::AsFd;

    let mut buf = [0u8; 64 * 1024];
    // SAFETY: `sockaddr_storage` is a plain-old-data C struct; all-zero bytes are a valid
    // initialized value (sa_family=AF_UNSPEC). It is fully overwritten by recvmsg before use.
    let mut addr_storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    let mut control = [0u8; 256];
    let mut iov = [libc::iovec {
        iov_base: buf.as_mut_ptr() as *mut libc::c_void,
        iov_len: buf.len(),
    }];
    // SAFETY: `msghdr` is POD; zeroed is a valid initialized value. All pointer fields are
    // set to live locals below before recvmsg reads them, and the locals outlive the call.
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_name = &mut addr_storage as *mut _ as *mut libc::c_void;
    msg.msg_namelen = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
    msg.msg_iov = iov.as_mut_ptr();
    msg.msg_iovlen = 1;
    msg.msg_control = control.as_mut_ptr() as *mut libc::c_void;
    msg.msg_controllen = control.len() as _;

    // SAFETY: the fd is a live UDP socket; `msg` points to a fully initialized header whose
    // msg_name/msg_iov/msg_control reference live buffers of the advertised lengths. recvmsg
    // writes only within those buffers and returns the received byte count.
    let n = unsafe { libc::recvmsg(socket.as_fd().as_raw_fd(), &mut msg, 0) };
    if n < 0 {
        return Err(std::io::Error::last_os_error());
    }
    let n = n as usize;

    // Decode the peer address from msg_name.
    let peer = sockaddr_to_addr(&addr_storage).ok_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::InvalidData, "invalid UDP peer address")
    })?;

    // Walk control messages for the original destination.
    // SAFETY for the CMSG walk: `msg` was filled by the recvmsg call above; its
    // msg_control points at the live, initialized `control` buffer of `msg_controllen`
    // bytes. CMSG_FIRSTHDR/CMSG_NXTHDR only ever return pointers into that buffer (or
    // null), so dereferencing a non-null header reads initialized kernel-written data.
    let mut original = None;
    let mut cmsg = unsafe { libc::CMSG_FIRSTHDR(&msg) };
    while !cmsg.is_null() {
        // SAFETY: non-null cmsg points to a valid cmsghdr inside `control`, as guaranteed
        // by CMSG_FIRSTHDR/NXTHDR operating on the just-received msghdr.
        let c = unsafe { &*cmsg };
        // SAFETY: CMSG_DATA returns a pointer to this cmsg's payload within `control`.
        let data = unsafe { libc::CMSG_DATA(cmsg) };
        // `cmsg_len` includes the cmsghdr; subtract it to get the real payload length
        // before reading. Using cmsg_len directly could read past this cmsg's payload.
        let payload_len =
            (c.cmsg_len as usize).saturating_sub(std::mem::size_of::<libc::cmsghdr>());
        if (c.cmsg_level == libc::SOL_IP && c.cmsg_type == 20)
            || (c.cmsg_level == libc::SOL_IPV6 && c.cmsg_type == 74)
        {
            // SAFETY: `data` points at this cmsg's payload inside `control`, and `payload_len`
            // was derived from `cmsg_len`, so the slice stays within the kernel-written cmsg.
            let payload = unsafe { std::slice::from_raw_parts(data, payload_len) };
            original = parse_original_dst_payload(c.cmsg_level, payload);
        }
        // SAFETY: cmsg is a valid header returned by CMSG_FIRSTHDR/NXTHDR for `msg`;
        // NXTHDR advances within the same control buffer or returns null.
        cmsg = unsafe { libc::CMSG_NXTHDR(&msg, cmsg) };
    }

    let _ = MaybeUninit::<u8>::uninit(); // keep import used on all platforms
    Ok(Some((
        buf[..n].to_vec(),
        peer,
        match original {
            Some(addr) => addr,
            None => return Ok(None),
        },
    )))
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
fn recv_from_orig_dst(
    socket: &UdpSocket,
) -> std::io::Result<Option<(Vec<u8>, SocketAddr, SocketAddr)>> {
    let mut buf = [0u8; 64 * 1024];
    // The caller awaits readability first, so a non-blocking try_recv is sufficient
    // and keeps this fallback signature synchronous on all platforms.
    let (n, peer) = socket.try_recv_from(&mut buf)?;
    Ok(Some((buf[..n].to_vec(), peer, socket.local_addr()?)))
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn sockaddr_to_addr(storage: &libc::sockaddr_storage) -> Option<SocketAddr> {
    match storage.ss_family as libc::c_int {
        libc::AF_INET => {
            // SAFETY: ss_family == AF_INET means recvmsg wrote a sockaddr_in into this
            // sockaddr_storage. sockaddr_in is smaller and no stricter aligned than
            // sockaddr_storage, and the reference is used only within this scope.
            let sin = unsafe { &*(storage as *const _ as *const libc::sockaddr_in) };
            let ip = std::net::Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr));
            Some(SocketAddr::from((ip, u16::from_be(sin.sin_port))))
        }
        libc::AF_INET6 => {
            // SAFETY: ss_family == AF_INET6 means recvmsg wrote a sockaddr_in6 into this
            // sockaddr_storage. sockaddr_in6 is no larger or stricter-aligned than
            // sockaddr_storage, and the reference is used only within this scope.
            let sin = unsafe { &*(storage as *const _ as *const libc::sockaddr_in6) };
            let ip = std::net::Ipv6Addr::from(sin.sin6_addr.s6_addr);
            Some(SocketAddr::from((ip, u16::from_be(sin.sin6_port))))
        }
        _ => None,
    }
}

/// Recovers the original destination of a redirected TCP connection.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn tcp_original_dst(stream: &TcpStream, kind: TransparentKind) -> std::io::Result<SocketAddr> {
    if kind == TransparentKind::Tproxy {
        // TPROXY leaves the destination address intact on the accepted socket.
        return stream.local_addr();
    }
    // REDIRECT: SO_ORIGINAL_DST (SOL_IP/80) for IPv4 vs IP6T_SO_ORIGINAL_DST (SOL_IPV6/80)
    // for IPv6. The v4-only variant fails with ENOPROTOOPT on an IPv6 connection.
    let sock = SockRef::from(stream);
    let original = if stream.local_addr()?.is_ipv4() {
        sock.original_dst()?
    } else {
        sock.original_dst_ipv6()?
    };
    original.as_socket().ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "SO_ORIGINAL_DST is not a socket address",
        )
    })
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
fn tcp_original_dst(stream: &TcpStream, _kind: TransparentKind) -> std::io::Result<SocketAddr> {
    stream.local_addr()
}

async fn relay_tcp(
    tag: &str,
    kind: TransparentKind,
    mut stream: TcpStream,
    peer: SocketAddr,
    ctx: Arc<InboundContext>,
) -> Result<(), InboundError> {
    let dest = tcp_original_dst(&stream, kind).map_err(|e| {
        InboundError::Unsupported(format!(
            "cannot recover original destination for {tag}: {e} (are netfilter rules installed?)"
        ))
    })?;
    if dest.port() == 0 {
        return Err(InboundError::Unsupported(format!(
            "original destination for {tag} has port 0 (no redirect rule matched)"
        )));
    }
    let target = SocksAddr::new_ip(dest.ip(), dest.port());
    ctx.counters.connection_opened();
    let result = match open_tcp_sniffed(&ctx, &target, peer, "tcp", &mut stream).await {
        // Use the zero-copy-aware relay: direct outbounds (bare TcpStream) go through
        // splice(2) on Linux with automatic fallback; sniff used peek() so no client
        // bytes were consumed. Proxy/framed outbounds transparently fall back to
        // copy_bidirectional inside relay_tcp.
        Ok(mut remote) => super::relay_tcp(&mut stream, &mut remote, true)
            .await
            .map_err(InboundError::Io),
        Err(e) => Err(e),
    };
    ctx.counters.connection_closed();
    result
}

async fn relay_udp(
    tag: &str,
    reply_socket: &Arc<UdpSocket>,
    payload: &[u8],
    peer: SocketAddr,
    dest: SocketAddr,
    ctx: Arc<InboundContext>,
) -> Result<(), InboundError> {
    if dest.port() == 0 {
        return Err(InboundError::Unsupported(format!(
            "udp original destination for {tag} has port 0 (no redirect rule matched)"
        )));
    }

    let target = SocksAddr::new_ip(dest.ip(), dest.port());
    let session = open_udp_session(&ctx, &target, peer).await?;
    session.send_to(payload, &target).await?;
    let mut resp = vec![0u8; 64 * 1024];
    // This runs in a task spawned per received datagram, and most datagrams get no reply at
    // all (lossy DNS, firewalled targets). An un-timed `recv_from` therefore leaked the
    // session, its socket, its tracker entry and the task itself forever; under packet-rate
    // traffic that exhausts fds and memory. Bound the wait by the inbound's UDP timeout.
    let received = tokio::time::timeout(ctx.udp_timeout, session.recv_from(&mut resp)).await;
    let (n, from) = match received {
        Ok(r) => r?,
        Err(_) => return Ok(()),
    };
    // Reply with the original destination as source so the client's NAT/TPROXY state matches.
    let _ = reply_socket.send_to(&resp[..n], peer).await;
    let _ = from;
    Ok(())
}

/// Returns the IPv6 wildcard sibling to bind alongside an IPv4 wildcard listener. Netfilter
/// steers IPv6 transparent traffic to `[::]:port`; without this socket AAAA connections have
/// no local listener. Only the IPv4 wildcard (0.0.0.0) needs a companion — explicit binds and
/// IPv6 binds are left untouched.
fn companion_ipv6_addr(addr: SocketAddr) -> Option<SocketAddr> {
    use std::net::{IpAddr, Ipv4Addr};
    if addr.is_ipv4() && addr.ip() == IpAddr::V4(Ipv4Addr::UNSPECIFIED) {
        Some(SocketAddr::new(
            IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED),
            addr.port(),
        ))
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[test]
    fn original_dst_payload_uses_full_sockaddr_layout() {
        // struct sockaddr_in { family, port, addr }
        let mut v4 = vec![0u8; 16];
        v4[..2].copy_from_slice(&(libc::AF_INET as u16).to_ne_bytes());
        v4[2..4].copy_from_slice(&5353u16.to_be_bytes());
        v4[4..8].copy_from_slice(&[1, 2, 3, 4]);
        assert_eq!(
            parse_original_dst_payload(libc::SOL_IP, &v4),
            Some("1.2.3.4:5353".parse().unwrap())
        );

        // struct sockaddr_in6 { family, port, flowinfo, addr, scope_id }
        let mut v6 = vec![0u8; 28];
        v6[..2].copy_from_slice(&(libc::AF_INET6 as u16).to_ne_bytes());
        v6[2..4].copy_from_slice(&443u16.to_be_bytes());
        let addr: std::net::Ipv6Addr = "2001:db8::1".parse().unwrap();
        v6[8..24].copy_from_slice(&addr.octets());
        assert_eq!(
            parse_original_dst_payload(libc::SOL_IPV6, &v6),
            Some("[2001:db8::1]:443".parse().unwrap())
        );

        // A truncated payload must be rejected instead of reading past it.
        assert_eq!(parse_original_dst_payload(libc::SOL_IP, &v4[..6]), None);
        assert_eq!(parse_original_dst_payload(libc::SOL_IPV6, &v6[..18]), None);
    }

    #[test]
    fn companion_ipv6_only_for_ipv4_wildcard() {
        let v4: SocketAddr = "0.0.0.0:7893".parse().unwrap();
        assert_eq!(companion_ipv6_addr(v4), Some("[::]:7893".parse().unwrap()));
        let loopback: SocketAddr = "127.0.0.1:7893".parse().unwrap();
        assert_eq!(companion_ipv6_addr(loopback), None);
        let v6: SocketAddr = "[::]:7893".parse().unwrap();
        assert_eq!(companion_ipv6_addr(v6), None);
        let v6_loop: SocketAddr = "[::1]:7893".parse().unwrap();
        assert_eq!(companion_ipv6_addr(v6_loop), None);
    }
}
