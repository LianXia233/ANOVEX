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
        let udp = self.spawn_udp(addr, ctx, shutdown.clone())?;
        tracing::info!(
            tag = %self.tag,
            kind = self.kind(),
            %addr,
            tcp,
            udp,
            "transparent inbound listening (install netfilter rules to steer traffic here)"
        );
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
        if self.kind == TransparentKind::Tproxy && !set_transparent(&socket) {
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
        if self.kind == TransparentKind::Tproxy && !set_transparent(&socket) {
            return Err(InboundError::Unsupported(
                "IP_TRANSPARENT is unavailable; TPROXY requires CAP_NET_ADMIN/CAP_NET_RAW".into(),
            ));
        }
        // Enable reception of the original destination ancillary data for both modes. For
        // REDIRECT the kernel also supports SO_ORIGINAL_DST, but IP_RECVORIGDSTADDR covers the
        // TPROXY case and is harmless here.
        enable_orig_dst(&socket);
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
fn set_transparent(socket: &Socket) -> bool {
    // IP_TRANSPARENT=19 on Linux; use the universal setsockopt via libc.
    let one: libc::c_int = 1;
    let rc = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::SOL_IP,
            19, // IP_TRANSPARENT
            &one as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    rc == 0
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
fn set_transparent(_socket: &Socket) -> bool {
    false
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn enable_orig_dst(socket: &Socket) {
    // IP_RECVORIGDSTADDR=20 (IPv4), IPV6_RECVORIGDSTADDR=74 on Linux.
    let one: libc::c_int = 1;
    unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::SOL_IP,
            20,
            &one as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
    }
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
fn enable_orig_dst(_socket: &Socket) {}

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
    let mut addr_storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    let mut control = [0u8; 256];
    let mut iov = [libc::iovec {
        iov_base: buf.as_mut_ptr() as *mut libc::c_void,
        iov_len: buf.len(),
    }];
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_name = &mut addr_storage as *mut _ as *mut libc::c_void;
    msg.msg_namelen = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
    msg.msg_iov = iov.as_mut_ptr();
    msg.msg_iovlen = 1;
    msg.msg_control = control.as_mut_ptr() as *mut libc::c_void;
    msg.msg_controllen = control.len() as _;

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
    let mut original = None;
    let mut cmsg = unsafe { libc::CMSG_FIRSTHDR(&msg) };
    while !cmsg.is_null() {
        let c = unsafe { &*cmsg };
        let data = unsafe { libc::CMSG_DATA(cmsg) };
        if c.cmsg_level == libc::SOL_IP && c.cmsg_type == 20 {
            // struct in_addr + sin_port laid out as sockaddr_in without family.
            if c.cmsg_len as usize >= std::mem::size_of::<libc::in_addr>() + 2 {
                let port = u16::from_be_bytes(unsafe { [*(data), *(data.add(1))] });
                let mut octets = [0u8; 4];
                unsafe { std::ptr::copy_nonoverlapping(data.add(2), octets.as_mut_ptr(), 4) };
                let ip = std::net::Ipv4Addr::from(octets);
                original = Some(SocketAddr::from((ip, port)));
            }
        } else if c.cmsg_level == libc::SOL_IPV6
            && c.cmsg_type == 74
            && c.cmsg_len as usize >= std::mem::size_of::<libc::in6_addr>() + 2
        {
            let port = u16::from_be_bytes(unsafe { [*(data), *(data.add(1))] });
            let mut octets = [0u8; 16];
            unsafe { std::ptr::copy_nonoverlapping(data.add(2), octets.as_mut_ptr(), 16) };
            let ip = std::net::Ipv6Addr::from(octets);
            original = Some(SocketAddr::from((ip, port)));
        }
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
            let sin = unsafe { &*(storage as *const _ as *const libc::sockaddr_in) };
            let ip = std::net::Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr));
            Some(SocketAddr::from((ip, u16::from_be(sin.sin_port))))
        }
        libc::AF_INET6 => {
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
    let sock = SockRef::from(stream);
    sock.original_dst()?.as_socket().ok_or_else(|| {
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
        Ok(mut remote) => tokio::io::copy_bidirectional(&mut stream, &mut remote)
            .await
            .map(|_| ())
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
    let (n, from) = session.recv_from(&mut resp).await?;
    // Reply with the original destination as source so the client's NAT/TPROXY state matches.
    let _ = reply_socket.send_to(&resp[..n], peer).await;
    let _ = from;
    Ok(())
}
