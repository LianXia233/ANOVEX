//! Linux process lookup for `route.find_process` and process/user rule matchers.
//!
//! The kernel does not expose the peer process of a TCP connection directly. We follow the same
//! approach as common userspace tools: read the socket inode of the accepted/local socket from
//! `/proc/self/fd/<fd>`, find the owning process by scanning `/proc/<pid>/fd/*` symlinks for
//! `socket:[inode]`, then read `comm`, `exe` and `status` from that process. All operations are
//! read-only. On non-Linux or when `/proc` is unavailable, lookups simply return `None`.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::Path;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessInfo {
    pub pid: u32,
    /// `/proc/<pid>/comm` (kernel comm, typically the executable basename).
    pub name: String,
    /// `/proc/<pid>/exe` symlink target (may be empty if the process vanished or is restricted).
    pub path: String,
    /// Real UID from `/proc/<pid>/status` `Uid:` line.
    pub uid: u32,
}

/// Cache entry: a process may exit between the fd scan and the metadata read; negative results
/// are cached briefly to avoid rescanning all of `/proc` for every datagram on a dead socket.
struct Cached {
    info: Option<ProcessInfo>,
    at: Instant,
}

/// Read-only, cached `/proc` process resolver. Cheap to clone; the cache is shared.
#[derive(Clone)]
pub struct ProcessLookup {
    cache: std::sync::Arc<parking_lot::Mutex<HashMap<u64, Cached>>>,
    ttl: Duration,
}

impl std::fmt::Debug for ProcessLookup {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProcessLookup")
            .field("ttl", &self.ttl)
            .finish_non_exhaustive()
    }
}

impl Default for ProcessLookup {
    fn default() -> Self {
        Self::new()
    }
}

impl ProcessLookup {
    pub fn new() -> Self {
        Self {
            cache: std::sync::Arc::new(parking_lot::Mutex::new(HashMap::new())),
            ttl: Duration::from_secs(5),
        }
    }

    pub fn with_ttl(ttl: Duration) -> Self {
        Self {
            cache: std::sync::Arc::new(parking_lot::Mutex::new(HashMap::new())),
            ttl,
        }
    }

    /// Resolves the process that owns the socket with the given inode.
    pub fn by_inode(&self, inode: u64) -> Option<ProcessInfo> {
        if let Some(cached) = self.cache.lock().get(&inode) {
            if cached.at.elapsed() < self.ttl {
                return cached.info.clone();
            }
        }
        let info = lookup_inode(inode);
        self.cache.lock().insert(
            inode,
            Cached {
                info: info.clone(),
                at: Instant::now(),
            },
        );
        info
    }

    /// Resolves the process owning the local endpoint of a peer connection via
    /// `/proc/net/tcp{,6}`, using the inode cache. Only meaningful for connections whose peer
    /// endpoint belongs to a process on this host (loopback / local clients).
    pub fn by_peer_addr_cached(&self, peer: SocketAddr) -> Option<ProcessInfo> {
        let inode = find_inode_by_remote(peer)?;
        self.by_inode(inode)
    }

    /// Clears the cache. Useful when process state is known to have changed.
    pub fn reset(&self) {
        self.cache.lock().clear();
    }
}

/// Extracts the socket inode from the `/proc/self/fd/<fd>` symlink target (`socket:[N]`).
pub fn socket_inode(fd: i32) -> Option<u64> {
    if fd < 0 {
        return None;
    }
    let link = std::fs::read_link(format!("/proc/self/fd/{fd}")).ok()?;
    parse_socket_link(&link.to_string_lossy())
}

pub fn parse_socket_link(target: &str) -> Option<u64> {
    let inner = target.strip_prefix("socket:[")?.strip_suffix(']')?;
    inner.parse().ok()
}

/// Scans `/proc/<pid>/fd/*` for `socket:[inode]` and returns the owning pid.
fn scan_owning_pid(inode: u64) -> Option<u32> {
    let proc = Path::new("/proc");
    if !proc.exists() {
        return None;
    }
    let mut best: Option<(u32, u64)> = None;
    for entry in std::fs::read_dir(proc).ok()? {
        let entry = entry.ok()?;
        let name = entry.file_name();
        let name = name.to_string_lossy();
        let pid: u32 = match name.parse() {
            Ok(pid) => pid,
            Err(_) => continue,
        };
        let fd_dir = entry.path().join("fd");
        let Ok(fds) = std::fs::read_dir(fd_dir) else {
            continue;
        };
        for fd in fds.flatten() {
            let Ok(target) = std::fs::read_link(fd.path()) else {
                continue;
            };
            if parse_socket_link(&target.to_string_lossy()) == Some(inode) {
                // Prefer the most recently started process if the inode appears twice (rare,
                // e.g. across PID namespaces); newer pid implies newer start.
                let started = process_start_time(pid).unwrap_or(0);
                if best.map(|(_, s)| started >= s).unwrap_or(true) {
                    best = Some((pid, started));
                }
            }
        }
    }
    best.map(|(pid, _)| pid)
}

fn process_start_time(pid: u32) -> Option<u64> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    // field 22 is starttime; the comm field (2, in parentheses) may contain spaces.
    let after_comm = stat.rsplit_once(") ")?.1;
    after_comm.split_whitespace().nth(19)?.parse().ok()
}

fn lookup_inode(inode: u64) -> Option<ProcessInfo> {
    let pid = scan_owning_pid(inode)?;
    let name = std::fs::read_to_string(format!("/proc/{pid}/comm"))
        .ok()?
        .trim()
        .to_string();
    let path = std::fs::read_link(format!("/proc/{pid}/exe"))
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default();
    let uid = read_real_uid(pid).unwrap_or(u32::MAX);
    Some(ProcessInfo {
        pid,
        name,
        path,
        uid,
    })
}

fn read_real_uid(pid: u32) -> Option<u32> {
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("Uid:") {
            return rest.split_whitespace().next()?.parse().ok();
        }
    }
    None
}

/// Reads the listening socket inode for a connected stream via its raw fd. Callers pass the fd
/// obtained from `AsRawFd` before moving the stream into the async runtime.
pub fn inode_for_stream_fd(fd: i32) -> Option<u64> {
    socket_inode(fd)
}

fn find_inode_by_remote(peer: SocketAddr) -> Option<u64> {
    let path = match peer.ip() {
        IpAddr::V4(_) => "/proc/net/tcp",
        IpAddr::V6(_) => "/proc/net/tcp6",
    };
    let content = std::fs::read_to_string(path).ok()?;
    let target_port = format!("{:04X}", peer.port());
    let target_ip = match peer.ip() {
        IpAddr::V4(ip) => encode_ipv4_le(ip),
        IpAddr::V6(ip) => encode_ipv6_le(ip),
    };
    for line in content.lines().skip(1) {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 10 {
            continue;
        }
        // state 01 == TCP_ESTABLISHED (0A is LISTEN)
        if fields[3] != "01" {
            continue;
        }
        let local = fields[1];
        let (ip, port) = local.split_once(':')?;
        if port == target_port && ip == target_ip {
            if let Ok(inode) = fields[9].parse() {
                return Some(inode);
            }
        }
    }
    None
}

fn encode_ipv4_le(ip: Ipv4Addr) -> String {
    let octets = ip.octets();
    format!(
        "{:02X}{:02X}{:02X}{:02X}",
        octets[3], octets[2], octets[1], octets[0]
    )
}

fn encode_ipv6_le(ip: Ipv6Addr) -> String {
    let segments = ip.segments();
    let mut out = String::new();
    for seg in segments.iter().rev() {
        out.push_str(&format!("{:04X}", seg.swap_bytes()));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_socket_link() {
        assert_eq!(parse_socket_link("socket:[12345]"), Some(12345));
        assert_eq!(parse_socket_link("socket:[0]"), Some(0));
        assert_eq!(parse_socket_link("pipe:[42]"), None);
        assert_eq!(parse_socket_link("socket:[abc]"), None);
        assert_eq!(parse_socket_link("/tmp/foo"), None);
    }

    #[test]
    fn encodes_ipv4_little_endian() {
        assert_eq!(encode_ipv4_le(Ipv4Addr::new(127, 0, 0, 1)), "0100007F");
        assert_eq!(encode_ipv4_le(Ipv4Addr::new(192, 168, 1, 2)), "0201A8C0");
    }

    #[test]
    fn inode_lookup_is_cached() {
        let lookup = ProcessLookup::with_ttl(Duration::from_secs(60));
        // An impossible inode should resolve to None and be cached as such.
        assert_eq!(lookup.by_inode(u64::MAX), None);
        assert!(lookup.cache.lock().contains_key(&u64::MAX));
        lookup.reset();
        assert!(lookup.cache.lock().is_empty());
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[test]
    fn resolves_local_process_by_peer_addr() {
        use std::net::TcpListener;
        // Keep the client socket alive so its /proc/net/tcp entry stays ESTABLISHED.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let client = std::net::TcpStream::connect(addr).unwrap();
        let (_server, peer) = listener.accept().unwrap();
        let lookup = ProcessLookup::new();
        let info = lookup
            .by_peer_addr_cached(peer)
            .expect("local peer resolves");
        assert!(info.pid > 0);
        assert!(!info.name.is_empty());
        assert_ne!(info.uid, u32::MAX);
        drop(client);
    }

    #[test]
    fn parse_net_tcp_established_line() {
        // sl local_address rem_address st ... inode
        let line = "   0: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000 0 12345 1 0000000000000000";
        let fields: Vec<&str> = line.split_whitespace().collect();
        assert_eq!(fields[1], "0100007F:1F90");
        assert_eq!(fields[3], "0A");
        assert_eq!(fields[9].parse::<u64>().unwrap(), 12345);
    }
}
