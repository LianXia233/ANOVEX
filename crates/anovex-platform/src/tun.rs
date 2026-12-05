//! TUN device abstraction for the userspace network stack.
//!
//! A TUN device is a virtual point-to-point IP layer device: reads/writes are raw IP packets
//! (no Ethernet header). Two implementations are provided:
//!
//! - [`LinuxTunDevice`] opens `/dev/net/tun` and configures it via the `TUNSETIFF` ioctl. Creating
//!   it requires `CAP_NET_ADMIN`; when unavailable, construction fails with a clear error rather
//!   than pretending to work.
//! - [`MemoryTunDevice`] is an in-memory device that carries the same raw IP packets through
//!   bounded queues. It makes the whole tun2socks data plane testable in environments without a
//!   kernel TUN device (CI, unprivileged sandboxes).
//!
//! Both implement the `smoltcp::phy::Device` trait so the same userspace TCP/IP stack drives them.

use std::collections::VecDeque;
use std::io;
#[cfg(target_os = "linux")]
use std::os::fd::{AsRawFd, RawFd};
use std::sync::Arc;

use parking_lot::Mutex;
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::time::Instant;

// Linux TUN ioctl definitions (from linux/if_tun.h). Kept local to avoid a libc-version dependency.
#[cfg(target_os = "linux")]
const TUNSETIFF: u64 = 0x4004_54ca;
#[cfg(target_os = "linux")]
const IFF_TUN: i16 = 0x0001;
#[cfg(target_os = "linux")]
const IFF_NO_PI: i16 = 0x1000;
#[cfg(target_os = "linux")]
const IFNAMSIZ: usize = 16;

#[cfg(target_os = "linux")]
#[repr(C)]
struct Ifreq {
    ifr_name: [u8; IFNAMSIZ],
    ifr_flags: i16,
    ifr_padding: [u8; 22], // union sockaddr + remainder; 40 bytes total on 64-bit
}

#[cfg(target_os = "linux")]
impl Ifreq {
    fn new(name: &str, flags: i16) -> Self {
        let mut req = Ifreq {
            ifr_name: [0u8; IFNAMSIZ],
            ifr_flags: flags,
            ifr_padding: [0u8; 22],
        };
        let bytes = name.as_bytes();
        let n = bytes.len().min(IFNAMSIZ - 1);
        req.ifr_name[..n].copy_from_slice(&bytes[..n]);
        req
    }
}

/// Errors from TUN device setup.
#[derive(Debug, thiserror::Error)]
pub enum TunError {
    #[error("open /dev/net/tun: {0}")]
    Open(#[source] io::Error),
    #[error("TUNSETIFF ioctl (needs CAP_NET_ADMIN): {0}")]
    Ioctl(#[source] io::Error),
    #[error("invalid interface name")]
    InvalidName,
    #[error("TUN devices are only supported on Linux")]
    Unsupported,
}

/// Mark-based policy routing programmed by the process itself.
///
/// The kernel drops routes that reference a deleted netdev, so an externally managed route table
/// silently disappears whenever the device is recreated (restart, crash respawn). Programming it
/// from `open()` keeps the data path correct for the whole lifetime of the device.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TunPolicyRoute {
    /// `fwmark` value that selects [`TunPolicyRoute::table`].
    pub fwmark: u32,
    /// Route table holding `default dev <tun>`.
    pub table: u32,
    /// Priority of the `fwmark` rule.
    pub priority: u32,
}

/// Configuration shared by TUN device implementations.
#[derive(Debug, Clone)]
pub struct TunConfig {
    pub name: String,
    pub mtu: usize,
    /// When set, `open()` installs the policy route and rule for this device.
    pub policy_route: Option<TunPolicyRoute>,
}

impl Default for TunConfig {
    fn default() -> Self {
        Self {
            name: "anovex0".into(),
            mtu: 1500,
            policy_route: None,
        }
    }
}

// ---------------------------------------------------------------------------
// Linux TUN device
// ---------------------------------------------------------------------------

#[cfg(target_os = "linux")]
mod linux {
    use super::*;

    /// Natively configure interface MTU, 10.99.0.1/30 IPv4 address, and IFF_UP via ioctl
    /// so the TUN device is immediately usable without calling external `ip` commands.
    fn configure_interface(name: &str, mtu: usize) {
        // SAFETY: plain socket(2) with constant AF_INET/SOCK_DGRAM/0 arguments; the
        // returned fd is owned by this function and closed on every exit path below.
        let sock = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM, 0) };
        if sock < 0 {
            return;
        }
        let mut req_name = [0 as libc::c_char; libc::IFNAMSIZ];
        for (i, b) in name.bytes().take(libc::IFNAMSIZ - 1).enumerate() {
            req_name[i] = b as libc::c_char;
        }

        // 1. Set MTU (SIOCSIFMTU = 0x8922)
        // SAFETY: `ifr` is a zeroed, fully initialized ifreq whose ifr_name is a NUL-padded
        // interface name and ifru_mtu is initialized. `sock` is the live socket owned above.
        // ioctl reads/writes only within `ifr` and does not retain the pointer.
        unsafe {
            let mut ifr: libc::ifreq = std::mem::zeroed();
            ifr.ifr_name = req_name;
            ifr.ifr_ifru.ifru_mtu = mtu as libc::c_int;
            let _ = libc::ioctl(sock, libc::SIOCSIFMTU as libc::Ioctl, &ifr);
        }

        // 2. Set IPv4 address 10.99.0.1 (SIOCSIFADDR = 0x8916)
        // SAFETY: `ifr` is a zeroed ifreq with a valid ifr_name; we write an initialized
        // sockaddr_in into its ifru_addr union slot via the sockaddr pointer cast, which
        // is exactly the layout the kernel expects for SIOCSIFADDR. `sa` outlives the write.
        unsafe {
            let mut ifr: libc::ifreq = std::mem::zeroed();
            ifr.ifr_name = req_name;
            let mut sa: libc::sockaddr_in = std::mem::zeroed();
            sa.sin_family = libc::AF_INET as libc::sa_family_t;
            sa.sin_addr.s_addr = u32::from_ne_bytes([10, 99, 0, 1]);
            std::ptr::write(
                &mut ifr.ifr_ifru.ifru_addr as *mut libc::sockaddr as *mut libc::sockaddr_in,
                sa,
            );
            let _ = libc::ioctl(sock, libc::SIOCSIFADDR as libc::Ioctl, &ifr);
        }

        // 3. Set IPv4 netmask 255.255.255.252 (/30) (SIOCSIFNETMASK = 0x891c)
        // SAFETY: same as above — `ifr` is a zeroed ifreq with valid ifr_name and we write
        // an initialized sockaddr_in into ifru_netmask, the layout SIOCSIFNETMASK expects.
        unsafe {
            let mut ifr: libc::ifreq = std::mem::zeroed();
            ifr.ifr_name = req_name;
            let mut sa: libc::sockaddr_in = std::mem::zeroed();
            sa.sin_family = libc::AF_INET as libc::sa_family_t;
            sa.sin_addr.s_addr = u32::from_ne_bytes([255, 255, 255, 252]);
            std::ptr::write(
                &mut ifr.ifr_ifru.ifru_netmask as *mut libc::sockaddr as *mut libc::sockaddr_in,
                sa,
            );
            let _ = libc::ioctl(sock, libc::SIOCSIFNETMASK as libc::Ioctl, &ifr);
        }

        // 4. Bring interface UP + RUNNING (SIOCGIFFLAGS / SIOCSIFFLAGS)
        // SAFETY: `ifr` is a zeroed, live ifreq with valid ifr_name; SIOCGIFFLAGS fills its
        // flag slot, we OR in IFF_UP|IFF_RUNNING, and SIOCSIFFLAGS writes it back. `sock`
        // is the owned live socket; close(sock) runs exactly once at the end of this block.
        unsafe {
            let mut ifr: libc::ifreq = std::mem::zeroed();
            ifr.ifr_name = req_name;
            if libc::ioctl(sock, libc::SIOCGIFFLAGS as libc::Ioctl, &mut ifr) == 0 {
                ifr.ifr_ifru.ifru_flags |= (libc::IFF_UP | libc::IFF_RUNNING) as libc::c_short;
                let _ = libc::ioctl(sock, libc::SIOCSIFFLAGS as libc::Ioctl, &ifr);
            }
            libc::close(sock);
        }
    }

    /// A real Linux TUN device. Only constructible when the host grants `CAP_NET_ADMIN`.
    pub struct LinuxTunDevice {
        fd: std::fs::File,
        mtu: usize,
        policy_route: Option<TunPolicyRoute>,
    }

    impl Drop for LinuxTunDevice {
        fn drop(&mut self) {
            // The kernel removes the routes by itself when the netdev goes away, but the `fwmark`
            // rule survives and would keep steering marked traffic into an empty table.
            if let Some(route) = self.policy_route {
                let policy = crate::netlink::PolicyRoute {
                    fwmark: route.fwmark,
                    table: route.table,
                    priority: route.priority,
                };
                if let Err(e) = crate::netlink::remove_policy_route(&policy) {
                    tracing::debug!(error = %e, "tun policy rule removal failed");
                }
            }
        }
    }

    /// Bounded write retries while the device queue is full (`EAGAIN` on a non-blocking fd).
    const WRITE_RETRIES: u32 = 32;

    impl LinuxTunDevice {
        pub fn open(config: &TunConfig) -> Result<Self, TunError> {
            use std::os::unix::fs::OpenOptionsExt;
            if config.name.is_empty() || config.name.len() >= IFNAMSIZ {
                return Err(TunError::InvalidName);
            }
            let file = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                // Non-blocking is mandatory: `Device::receive` has to report "no packet queued"
                // instead of parking the async task inside a blocking read. With a blocking fd the
                // bridge's drain loop never returns once the queue is empty, so `pump_outbound` /
                // `pump_udp` never run and no response ever reaches the client.
                .custom_flags(libc::O_NONBLOCK)
                .open("/dev/net/tun")
                .map_err(TunError::Open)?;
            let mut req = Ifreq::new(&config.name, IFF_TUN | IFF_NO_PI);
            // SAFETY: `req` is a valid `Ifreq` and TUNSETIFF expects a pointer to it.
            let rc = unsafe {
                libc::ioctl(
                    file.as_raw_fd(),
                    TUNSETIFF as libc::Ioctl,
                    &mut req as *mut Ifreq,
                )
            };
            if rc < 0 {
                return Err(TunError::Ioctl(io::Error::last_os_error()));
            }
            configure_interface(&config.name, config.mtu);
            // Stable ULA for the IPv6 side of the userspace stack. Kernel routes for it are
            // installed by the policy-route step below; failure only means IPv6 is unavailable.
            let v6: [u8; 16] = std::net::Ipv6Addr::new(0xfd00, 0x99, 0, 0, 0, 0, 0, 1).octets();
            if let Err(e) = crate::netlink::add_ipv6_address(&config.name, v6, 126) {
                tracing::debug!(interface = %config.name, error = %e, "tun ipv6 address setup failed");
            }
            if let Some(route) = config.policy_route {
                // Reverse-path filtering would drop packets the stack injects for addresses that no
                // other interface owns; sing-tun relaxes it for the same reason.
                if let Err(e) = crate::netlink::set_rp_filter(&config.name, 0) {
                    tracing::warn!(interface = %config.name, error = %e, "tun rp_filter setup failed");
                }
                let policy = crate::netlink::PolicyRoute {
                    fwmark: route.fwmark,
                    table: route.table,
                    priority: route.priority,
                };
                match crate::netlink::install_policy_route(&config.name, &policy) {
                    Ok(()) => tracing::info!(
                        interface = %config.name,
                        fwmark = route.fwmark,
                        table = route.table,
                        priority = route.priority,
                        "tun policy route installed"
                    ),
                    Err(e) => tracing::warn!(
                        interface = %config.name,
                        error = %e,
                        "tun policy route setup failed"
                    ),
                }
            }
            Ok(Self {
                fd: file,
                mtu: config.mtu,
                policy_route: config.policy_route,
            })
        }

        pub fn raw_fd(&self) -> RawFd {
            self.fd.as_raw_fd()
        }

        fn read_packet(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            use std::os::fd::AsRawFd;
            // SAFETY: buf is a valid writable slice; read up to its length.
            let n = unsafe {
                libc::read(
                    self.fd.as_raw_fd(),
                    buf.as_mut_ptr() as *mut libc::c_void,
                    buf.len(),
                )
            };
            if n < 0 {
                Err(io::Error::last_os_error())
            } else {
                Ok(n as usize)
            }
        }
    }

    pub struct TunRxToken(Vec<u8>);
    impl RxToken for TunRxToken {
        fn consume<R, F>(self, f: F) -> R
        where
            F: FnOnce(&mut [u8]) -> R,
        {
            let mut buf = self.0;
            f(&mut buf)
        }
    }

    pub struct TunTxToken {
        fd: RawFd,
        mtu: usize,
    }
    impl TxToken for TunTxToken {
        fn consume<R, F>(self, len: usize, f: F) -> R
        where
            F: FnOnce(&mut [u8]) -> R,
        {
            let mut buf = vec![0u8; len.min(self.mtu * 2)];
            let r = f(&mut buf);
            let to_write = buf.len().min(len);
            // The fd is non-blocking (see `open`), so a full device queue yields `EAGAIN`. Wait for
            // writability a bounded number of times instead of silently dropping the packet.
            for _ in 0..WRITE_RETRIES {
                // SAFETY: buf is a valid readable slice of `to_write` bytes.
                let n =
                    unsafe { libc::write(self.fd, buf.as_ptr() as *const libc::c_void, to_write) };
                if n >= 0 {
                    return r;
                }
                let err = io::Error::last_os_error();
                if err.kind() != io::ErrorKind::WouldBlock {
                    tracing::debug!(len = to_write, error = %err, "tun write failed");
                    break;
                }
                let mut pfd = libc::pollfd {
                    fd: self.fd,
                    events: libc::POLLOUT,
                    revents: 0,
                };
                // SAFETY: pfd is a valid single-entry pollfd array; timeout is in milliseconds.
                unsafe {
                    libc::poll(&mut pfd as *mut libc::pollfd, 1, 1);
                }
            }
            r
        }
    }

    impl Device for LinuxTunDevice {
        type RxToken<'a>
            = TunRxToken
        where
            Self: 'a;
        type TxToken<'a>
            = TunTxToken
        where
            Self: 'a;

        fn receive(
            &mut self,
            _timestamp: Instant,
        ) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
            let mut buf = vec![0u8; self.mtu * 2];
            let n = self.read_packet(&mut buf).ok()?;
            if n == 0 {
                return None;
            }
            buf.truncate(n);
            Some((
                TunRxToken(buf),
                TunTxToken {
                    fd: self.raw_fd(),
                    mtu: self.mtu,
                },
            ))
        }

        fn transmit(&mut self, _timestamp: Instant) -> Option<Self::TxToken<'_>> {
            Some(TunTxToken {
                fd: self.raw_fd(),
                mtu: self.mtu,
            })
        }

        fn capabilities(&self) -> DeviceCapabilities {
            let mut caps = DeviceCapabilities::default();
            caps.medium = Medium::Ip;
            caps.max_transmission_unit = self.mtu;
            caps
        }
    }
}

#[cfg(target_os = "linux")]
pub use linux::LinuxTunDevice;

/// Non-Linux stub: constructing a kernel TUN device is unsupported, and reports it explicitly
/// instead of failing to compile the whole workspace on other targets.
#[cfg(not(target_os = "linux"))]
pub struct LinuxTunDevice;

#[cfg(not(target_os = "linux"))]
impl LinuxTunDevice {
    pub fn open(_config: &TunConfig) -> Result<Self, TunError> {
        Err(TunError::Unsupported)
    }
}

/// The stub never yields packets; `open()` always fails first, but implementing the trait keeps
/// the shared `TunBridge` type usable on every target.
#[cfg(not(target_os = "linux"))]
impl Device for LinuxTunDevice {
    type RxToken<'a>
        = TunRxToken
    where
        Self: 'a;
    type TxToken<'a>
        = TunTxToken
    where
        Self: 'a;

    fn receive(&mut self, _timestamp: Instant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        None
    }

    fn transmit(&mut self, _timestamp: Instant) -> Option<Self::TxToken<'_>> {
        None
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = 1500;
        caps
    }
}

/// Placeholder token types for the non-Linux stub (never constructed).
#[cfg(not(target_os = "linux"))]
pub struct TunRxToken;
#[cfg(not(target_os = "linux"))]
pub struct TunTxToken;

#[cfg(not(target_os = "linux"))]
impl RxToken for TunRxToken {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        f(&mut [])
    }
}

#[cfg(not(target_os = "linux"))]
impl TxToken for TunTxToken {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buf = vec![0u8; len];
        f(&mut buf)
    }
}

// ---------------------------------------------------------------------------
// In-memory TUN device (testable)
// ---------------------------------------------------------------------------

struct SharedQueue {
    /// Packets read from the device (kernel -> stack direction).
    inbound: VecDeque<Vec<u8>>,
    /// Packets written to the device (stack -> kernel direction).
    outbound: VecDeque<Vec<u8>>,
}

/// An in-memory TUN device. `inject()` feeds a raw IP packet as if the kernel sent it, and
/// `drain_outbound()` returns packets the stack wrote back. Useful for E2E tests of the stack.
#[derive(Clone)]
pub struct MemoryTunDevice {
    shared: Arc<Mutex<SharedQueue>>,
    mtu: usize,
}

impl MemoryTunDevice {
    pub fn new(mtu: usize) -> Self {
        Self {
            shared: Arc::new(Mutex::new(SharedQueue {
                inbound: VecDeque::new(),
                outbound: VecDeque::new(),
            })),
            mtu,
        }
    }

    /// Feed a raw IP packet into the device's receive path.
    pub fn inject(&self, packet: Vec<u8>) {
        self.shared.lock().inbound.push_back(packet);
    }

    /// Take all packets emitted by the stack toward the kernel.
    pub fn drain_outbound(&self) -> Vec<Vec<u8>> {
        self.shared.lock().outbound.drain(..).collect()
    }

    pub fn pending_inbound(&self) -> usize {
        self.shared.lock().inbound.len()
    }
}

pub struct MemRxToken(Vec<u8>);
impl RxToken for MemRxToken {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buf = self.0;
        f(&mut buf)
    }
}

pub struct MemTxToken {
    shared: Arc<Mutex<SharedQueue>>,
}
impl TxToken for MemTxToken {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buf = vec![0u8; len];
        let r = f(&mut buf);
        self.shared.lock().outbound.push_back(buf);
        r
    }
}

impl Device for MemoryTunDevice {
    type RxToken<'a>
        = MemRxToken
    where
        Self: 'a;
    type TxToken<'a>
        = MemTxToken
    where
        Self: 'a;

    fn receive(&mut self, _timestamp: Instant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let packet = self.shared.lock().inbound.pop_front()?;
        Some((
            MemRxToken(packet),
            MemTxToken {
                shared: self.shared.clone(),
            },
        ))
    }

    fn transmit(&mut self, _timestamp: Instant) -> Option<Self::TxToken<'_>> {
        Some(MemTxToken {
            shared: self.shared.clone(),
        })
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = self.mtu;
        caps
    }
}

/// Default gateway address used by the userspace stack when none is configured.
pub fn tun_gateway() -> std::net::Ipv4Addr {
    std::net::Ipv4Addr::new(10, 0, 0, 1)
}

#[cfg(test)]
mod tests {
    use super::*;
    use smoltcp::phy::Device;

    #[test]
    fn memory_device_roundtrip() {
        let mut dev = MemoryTunDevice::new(1500);
        dev.inject(vec![0x45, 0, 0, 20]);
        assert_eq!(dev.pending_inbound(), 1);
        let now = Instant::from_millis(0);
        let (rx, _tx) = dev.receive(now).expect("rx token");
        rx.consume(|buf| assert_eq!(buf[0], 0x45));
        assert_eq!(dev.pending_inbound(), 0);

        let tx = dev.transmit(now).expect("tx token");
        tx.consume(4, |buf| {
            buf.copy_from_slice(&[0x45, 0, 0, 21]);
        });
        let out = dev.drain_outbound();
        assert_eq!(out.len(), 1);
        assert_eq!(out[0], vec![0x45, 0, 0, 21]);
    }

    #[test]
    fn capabilities_are_ip_medium() {
        let dev = MemoryTunDevice::new(1400);
        let caps = dev.capabilities();
        assert_eq!(caps.medium, Medium::Ip);
        assert_eq!(caps.max_transmission_unit, 1400);
    }
}
