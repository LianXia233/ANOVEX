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

/// Configuration shared by TUN device implementations.
#[derive(Debug, Clone)]
pub struct TunConfig {
    pub name: String,
    pub mtu: usize,
}

impl Default for TunConfig {
    fn default() -> Self {
        Self {
            name: "anovex0".into(),
            mtu: 1500,
        }
    }
}

// ---------------------------------------------------------------------------
// Linux TUN device
// ---------------------------------------------------------------------------

#[cfg(target_os = "linux")]
mod linux {
    use super::*;

    /// A real Linux TUN device. Only constructible when the host grants `CAP_NET_ADMIN`.
    pub struct LinuxTunDevice {
        fd: std::fs::File,
        mtu: usize,
    }

    impl LinuxTunDevice {
        pub fn open(config: &TunConfig) -> Result<Self, TunError> {
            if config.name.is_empty() || config.name.len() >= IFNAMSIZ {
                return Err(TunError::InvalidName);
            }
            let file = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open("/dev/net/tun")
                .map_err(TunError::Open)?;
            let mut req = Ifreq::new(&config.name, IFF_TUN | IFF_NO_PI);
            // SAFETY: `req` is a valid `Ifreq` and TUNSETIFF expects a pointer to it.
            let rc = unsafe {
                libc::ioctl(
                    file.as_raw_fd(),
                    TUNSETIFF as libc::c_ulong,
                    &mut req as *mut Ifreq,
                )
            };
            if rc < 0 {
                return Err(TunError::Ioctl(io::Error::last_os_error()));
            }
            Ok(Self {
                fd: file,
                mtu: config.mtu,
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
            // SAFETY: buf initialized by the closure; write exactly its produced length.
            let n = unsafe {
                libc::write(
                    self.fd,
                    buf.as_ptr() as *const libc::c_void,
                    buf.len().min(len),
                )
            };
            let _ = n;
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
