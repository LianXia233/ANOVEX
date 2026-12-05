//! Minimal rtnetlink helpers for programming TUN policy routes from inside the process.
//!
//! A TUN inbound only receives traffic when a route table points at the device and an `fwmark`
//! rule steers marked packets into that table. Doing this from an external script is fragile: the
//! kernel drops every route that references a deleted netdev, so the rules have to be re-applied
//! after each restart or crash-respawn — and the respawn happens without any script hook.
//!
//! Only the two messages required here are implemented (`RTM_NEWROUTE`, `RTM_NEWRULE` /
//! `RTM_DELRULE`), with explicit byte layout so no `ip` binary and no netlink crate is needed.

use std::ffi::CString;
use std::io;

const NLMSG_ALIGNTO: usize = 4;
const NLM_F_REQUEST: u16 = 0x0001;
const NLM_F_ACK: u16 = 0x0004;
const NLM_F_REPLACE: u16 = 0x0100;
const NLM_F_EXCL: u16 = 0x0200;
const NLM_F_CREATE: u16 = 0x0400;
const NLMSG_ERROR: u16 = 0x0002;
const NLMSG_DONE: u16 = 0x0003;
const NLMSGHDR_LEN: usize = 16;

const RTM_NEWROUTE: u16 = 24;
const RTM_NEWADDR: u16 = 20;
const RTM_NEWRULE: u16 = 32;
const RTM_DELRULE: u16 = 33;

const RTA_OIF: u16 = 4;
const RTA_TABLE: u16 = 15;
const IFA_ADDRESS: u16 = 1;
const IFA_LOCAL: u16 = 2;
const IFA_FLAGS: u16 = 8;
const IFA_F_PERMANENT: u32 = 0x80;

const FRA_PRIORITY: u16 = 6;
const FRA_FWMARK: u16 = 10;
const FRA_TABLE: u16 = 15;

const RT_TABLE_COMPAT: u8 = 252;
const RTPROT_BOOT: u8 = 3;
const RT_SCOPE_UNIVERSE: u8 = 0;
const RTN_UNICAST: u8 = 1;
const FR_ACT_TO_TBL: u8 = 1;

/// Mark-based policy routing for a TUN device: `fwmark` packets are looked up in `table`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PolicyRoute {
    pub fwmark: u32,
    pub table: u32,
    pub priority: u32,
}

struct Socket {
    fd: libc::c_int,
}

impl Socket {
    fn open() -> io::Result<Self> {
        // SAFETY: plain socket(2) with constant arguments; the fd is owned by `Socket`.
        let fd = unsafe {
            libc::socket(
                libc::AF_NETLINK,
                libc::SOCK_RAW | libc::SOCK_CLOEXEC,
                libc::NETLINK_ROUTE,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `addr` is a zeroed, correctly sized sockaddr_nl owned by this scope.
        unsafe {
            let mut addr: libc::sockaddr_nl = std::mem::zeroed();
            addr.nl_family = libc::AF_NETLINK as libc::sa_family_t;
            if libc::bind(
                fd,
                &addr as *const libc::sockaddr_nl as *const libc::sockaddr,
                std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
            ) < 0
            {
                let err = io::Error::last_os_error();
                libc::close(fd);
                return Err(err);
            }
        }
        Ok(Self { fd })
    }
}

impl Drop for Socket {
    fn drop(&mut self) {
        // SAFETY: `fd` is owned by this `Socket` and closed exactly once.
        unsafe {
            libc::close(self.fd);
        }
    }
}

fn align(len: usize) -> usize {
    (len + NLMSG_ALIGNTO - 1) & !(NLMSG_ALIGNTO - 1)
}

fn push_attr(buf: &mut Vec<u8>, kind: u16, payload: &[u8]) {
    let len = 4 + payload.len();
    buf.extend_from_slice(&(len as u16).to_ne_bytes());
    buf.extend_from_slice(&kind.to_ne_bytes());
    buf.extend_from_slice(payload);
    buf.resize(buf.len() + (align(len) - len), 0);
}

fn ifindex(ifname: &str) -> io::Result<u32> {
    let name = CString::new(ifname)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "interface name contains NUL"))?;
    // SAFETY: `name` is a valid NUL-terminated C string for the duration of the call.
    let idx = unsafe { libc::if_nametoindex(name.as_ptr()) };
    if idx == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(idx)
}

/// Send one netlink request and wait for its acknowledgement.
///
/// `tolerate` lists errno values that mean "already in the desired state" and are therefore
/// reported as success, which keeps repeated startups idempotent.
fn request(
    sock: &Socket,
    msg_type: u16,
    flags: u16,
    payload: &[u8],
    tolerate: &[i32],
) -> io::Result<()> {
    let total = NLMSGHDR_LEN + payload.len();
    let mut buf = Vec::with_capacity(total);
    buf.extend_from_slice(&(total as u32).to_ne_bytes());
    buf.extend_from_slice(&msg_type.to_ne_bytes());
    buf.extend_from_slice(&flags.to_ne_bytes());
    buf.extend_from_slice(&1u32.to_ne_bytes()); // seq
    buf.extend_from_slice(&0u32.to_ne_bytes()); // pid: let the kernel fill it in
    buf.extend_from_slice(payload);

    // SAFETY: `addr`/`buf` are valid for the duration of the call; length matches `buf`.
    let sent = unsafe {
        let mut addr: libc::sockaddr_nl = std::mem::zeroed();
        addr.nl_family = libc::AF_NETLINK as libc::sa_family_t;
        libc::sendto(
            sock.fd,
            buf.as_ptr() as *const libc::c_void,
            buf.len(),
            0,
            &addr as *const libc::sockaddr_nl as *const libc::sockaddr,
            std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
        )
    };
    if sent < 0 {
        return Err(io::Error::last_os_error());
    }

    let mut rx = [0u8; 8192];
    for _ in 0..8 {
        // SAFETY: `rx` is a valid writable buffer of `rx.len()` bytes.
        let n = unsafe { libc::recv(sock.fd, rx.as_mut_ptr() as *mut libc::c_void, rx.len(), 0) };
        if n < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        let n = n as usize;
        let mut off = 0usize;
        while off + NLMSGHDR_LEN <= n {
            let len = u32::from_ne_bytes(rx[off..off + 4].try_into().unwrap()) as usize;
            let msg_type = u16::from_ne_bytes(rx[off + 4..off + 6].try_into().unwrap());
            if len < NLMSGHDR_LEN || off + len > n {
                break;
            }
            if msg_type == NLMSG_ERROR {
                let code = i32::from_ne_bytes(rx[off + 16..off + 20].try_into().unwrap());
                if code == 0 {
                    return Ok(());
                }
                let errno = -code;
                if tolerate.contains(&errno) {
                    return Ok(());
                }
                return Err(io::Error::from_raw_os_error(errno));
            }
            if msg_type == NLMSG_DONE {
                return Ok(());
            }
            off += align(len);
        }
    }
    Err(io::Error::new(
        io::ErrorKind::TimedOut,
        "no netlink acknowledgement received",
    ))
}

fn route_payload_v6(ifindex: u32, table: u32) -> Vec<u8> {
    let mut payload = Vec::with_capacity(40);
    payload.push(libc::AF_INET6 as u8);
    payload.push(0); // rtm_dst_len: default route
    payload.push(0);
    payload.push(0);
    payload.push(if table <= 255 {
        table as u8
    } else {
        RT_TABLE_COMPAT
    });
    payload.push(RTPROT_BOOT);
    payload.push(RT_SCOPE_UNIVERSE);
    payload.push(RTN_UNICAST);
    payload.extend_from_slice(&0u32.to_ne_bytes());
    push_attr(&mut payload, RTA_TABLE, &table.to_ne_bytes());
    push_attr(&mut payload, RTA_OIF, &ifindex.to_ne_bytes());
    payload
}

fn addr_payload_v6(ifindex: u32, addr: &[u8; 16], prefix_len: u8) -> Vec<u8> {
    let mut payload = Vec::with_capacity(48);
    payload.push(libc::AF_INET6 as u8); // ifa_family
    payload.push(prefix_len); // ifa_prefixlen
    payload.push(0); // ifa_flags
    payload.push(0); // ifa_scope
    payload.extend_from_slice(&ifindex.to_ne_bytes());
    push_attr(&mut payload, IFA_LOCAL, addr);
    push_attr(&mut payload, IFA_ADDRESS, addr);
    push_attr(&mut payload, IFA_FLAGS, &IFA_F_PERMANENT.to_ne_bytes());
    payload
}

fn route_payload(ifindex: u32, table: u32) -> Vec<u8> {
    let mut payload = Vec::with_capacity(40);
    payload.push(libc::AF_INET as u8); // rtm_family
    payload.push(0); // rtm_dst_len: default route
    payload.push(0); // rtm_src_len
    payload.push(0); // rtm_tos
    payload.push(if table <= 255 {
        table as u8
    } else {
        RT_TABLE_COMPAT
    });
    payload.push(RTPROT_BOOT);
    payload.push(RT_SCOPE_UNIVERSE);
    payload.push(RTN_UNICAST);
    payload.extend_from_slice(&0u32.to_ne_bytes()); // rtm_flags
    push_attr(&mut payload, RTA_TABLE, &table.to_ne_bytes());
    push_attr(&mut payload, RTA_OIF, &ifindex.to_ne_bytes());
    payload
}

fn rule_payload(route: &PolicyRoute) -> Vec<u8> {
    // struct fib_rule_hdr: family/dst_len/src_len/tos, then `table` as a single byte, res1/res2,
    // action, and `__u32 flags` at offset 8. Tables above 255 travel in FRA_TABLE instead.
    let mut payload = Vec::with_capacity(48);
    // AF_UNSPEC makes the fwmark rule match both IPv4 and IPv6 (same as `ip rule add fwmark`).
    payload.push(libc::AF_UNSPEC as u8);
    payload.push(0); // dst_len
    payload.push(0); // src_len
    payload.push(0); // tos
    payload.push(if route.table <= 255 {
        route.table as u8
    } else {
        RT_TABLE_COMPAT
    });
    payload.push(0); // res1
    payload.push(0); // res2
    payload.push(FR_ACT_TO_TBL);
    payload.extend_from_slice(&0u32.to_ne_bytes()); // flags
    push_attr(&mut payload, FRA_FWMARK, &route.fwmark.to_ne_bytes());
    push_attr(&mut payload, FRA_TABLE, &route.table.to_ne_bytes());
    push_attr(&mut payload, FRA_PRIORITY, &route.priority.to_ne_bytes());
    payload
}

/// Assigns an IPv6 address to the TUN device. Idempotent (EEXIST is success).
pub fn add_ipv6_address(ifname: &str, addr: [u8; 16], prefix_len: u8) -> io::Result<()> {
    let index = ifindex(ifname)?;
    let sock = Socket::open()?;
    request(
        &sock,
        RTM_NEWADDR,
        NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE,
        &addr_payload_v6(index, &addr, prefix_len),
        &[libc::EEXIST],
    )
}

/// Install `default dev <ifname> table <table>` plus the `fwmark` rule that selects the table.
///
/// Both operations are idempotent: the route uses `NLM_F_REPLACE`, and an existing rule reports
/// `EEXIST`, which is treated as success.
pub fn install_policy_route(ifname: &str, route: &PolicyRoute) -> io::Result<()> {
    let index = ifindex(ifname)?;
    let sock = Socket::open()?;
    request(
        &sock,
        RTM_NEWROUTE,
        NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE,
        &route_payload(index, route.table),
        &[],
    )?;
    // IPv6 route in the same policy table; kernels without IPv6 report EAFNOSUPPORT.
    request(
        &sock,
        RTM_NEWROUTE,
        NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE,
        &route_payload_v6(index, route.table),
        &[libc::EAFNOSUPPORT, libc::EEXIST],
    )?;
    request(
        &sock,
        RTM_NEWRULE,
        NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL,
        &rule_payload(route),
        &[libc::EEXIST],
    )
}

/// Remove the `fwmark` rule installed by [`install_policy_route`]. A missing rule is not an error.
pub fn remove_policy_route(route: &PolicyRoute) -> io::Result<()> {
    let sock = Socket::open()?;
    request(
        &sock,
        RTM_DELRULE,
        NLM_F_REQUEST | NLM_F_ACK,
        &rule_payload(route),
        &[libc::ENOENT, libc::ESRCH],
    )
}

/// Set `net.ipv4.conf.<ifname>.rp_filter`. The TUN device carries addresses that are not
/// reachable through any other interface, so strict reverse-path filtering would drop its packets.
pub fn set_rp_filter(ifname: &str, value: u8) -> io::Result<()> {
    std::fs::write(
        format!("/proc/sys/net/ipv4/conf/{ifname}/rp_filter"),
        value.to_string(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn route_payload_is_aligned_and_carries_table_and_oif() {
        let payload = route_payload(7, 105);
        assert_eq!(payload.len() % NLMSG_ALIGNTO, 0);
        assert_eq!(payload[0], libc::AF_INET as u8);
        assert_eq!(payload[4], 105); // rtm_table
        assert_eq!(payload[7], RTN_UNICAST);
        // rtmsg occupies bytes 0..12; RTA_TABLE then RTA_OIF follow as 8-byte attributes.
        assert_eq!(
            u16::from_ne_bytes(payload[14..16].try_into().unwrap()),
            RTA_TABLE
        );
        assert_eq!(u32::from_ne_bytes(payload[16..20].try_into().unwrap()), 105);
        assert_eq!(
            u16::from_ne_bytes(payload[22..24].try_into().unwrap()),
            RTA_OIF
        );
        assert_eq!(u32::from_ne_bytes(payload[24..28].try_into().unwrap()), 7);
    }

    #[test]
    fn rule_payload_matches_kernel_fib_rule_hdr() {
        let route = PolicyRoute {
            fwmark: 0x163,
            table: 105,
            priority: 105,
        };
        let payload = rule_payload(&route);
        assert_eq!(payload.len() % NLMSG_ALIGNTO, 0);
        // fib_rule_hdr is 12 bytes: 4 single-byte fields, u8 table, res1/res2, action, u32 flags.
        assert_eq!(payload[4], 105);
        assert_eq!(payload[7], FR_ACT_TO_TBL);
        assert_eq!(u32::from_ne_bytes(payload[8..12].try_into().unwrap()), 0);
        // Attributes follow the header: FRA_FWMARK, FRA_TABLE, FRA_PRIORITY.
        assert_eq!(
            u16::from_ne_bytes(payload[14..16].try_into().unwrap()),
            FRA_FWMARK
        );
        assert_eq!(
            u32::from_ne_bytes(payload[16..20].try_into().unwrap()),
            0x163
        );
        assert_eq!(
            u16::from_ne_bytes(payload[22..24].try_into().unwrap()),
            FRA_TABLE
        );
        assert_eq!(u32::from_ne_bytes(payload[24..28].try_into().unwrap()), 105);
        assert_eq!(
            u16::from_ne_bytes(payload[30..32].try_into().unwrap()),
            FRA_PRIORITY
        );
        assert_eq!(u32::from_ne_bytes(payload[32..36].try_into().unwrap()), 105);
    }

    #[test]
    fn rule_payload_uses_compat_table_for_large_ids() {
        let route = PolicyRoute {
            fwmark: 0x163,
            table: 1000,
            priority: 105,
        };
        let payload = rule_payload(&route);
        assert_eq!(payload[4], RT_TABLE_COMPAT);
        assert_eq!(
            u32::from_ne_bytes(payload[24..28].try_into().unwrap()),
            1000
        );
    }

    #[test]
    fn large_table_uses_compat_placeholder() {
        let payload = route_payload(3, 1000);
        assert_eq!(payload[4], RT_TABLE_COMPAT);
        assert_eq!(
            u32::from_ne_bytes(payload[16..20].try_into().unwrap()),
            1000
        );
    }
    #[test]
    fn ipv6_route_and_address_payloads_are_well_formed() {
        let route = route_payload_v6(7, 105);
        assert_eq!(route.len() % NLMSG_ALIGNTO, 0);
        assert_eq!(route[0], libc::AF_INET6 as u8);
        assert_eq!(route[4], 105);
        assert_eq!(route[7], RTN_UNICAST);

        let addr = [0xfd, 0x00, 0x00, 0x99, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        let payload = addr_payload_v6(7, &addr, 126);
        assert_eq!(payload.len() % NLMSG_ALIGNTO, 0);
        assert_eq!(payload[0], libc::AF_INET6 as u8);
        assert_eq!(payload[1], 126);
        assert_eq!(u32::from_ne_bytes(payload[4..8].try_into().unwrap()), 7);
        // IFA_LOCAL is the first attribute after the 8-byte ifaddrmsg.
        assert_eq!(
            u16::from_ne_bytes(payload[10..12].try_into().unwrap()),
            IFA_LOCAL
        );
        assert_eq!(&payload[12..28], &addr);
    }
}
