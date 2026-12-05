//! Linux zero-copy TCP relay built on `splice(2)`.
//!
//! `splice` moves bytes between two file descriptors through the kernel pipe buffer without
//! copying them into userspace. For a plain TCP-to-TCP relay (direct / transparent inbound to a
//! direct outbound) this removes both the 8 KiB user-space buffer and the two memory copies per
//! direction that `tokio::io::copy_bidirectional` performs.
//!
//! The module is self-contained and falls back cleanly:
//! - On non-Linux targets [`splice_bidirectional`] returns `Unsupported`, so callers keep using
//!   `copy_bidirectional`.
//! - On Linux, an unexpected `splice` errno abandons the relay and tells the caller to fall back.
//!
//! Byte accounting is left to the caller: [`SpliceResult`] reports how many bytes moved in each
//! direction so connection/tracker counters can be updated exactly once (splice bypasses the
//! `TrackedStream` wrapper, so those bytes would otherwise go unaccounted).

use std::io;

/// Bytes moved in each direction by a completed splice relay.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct SpliceResult {
    /// Bytes moved from the client socket to the upstream socket.
    pub client_to_upstream: u64,
    /// Bytes moved from the upstream socket back to the client socket.
    pub upstream_to_client: u64,
}

/// Error returned when zero-copy relaying is unavailable or fails mid-stream. Every variant means
/// "the caller should fall back to copy_bidirectional".
#[derive(Debug)]
pub enum SpliceError {
    /// The platform or fd combination does not support splice.
    Unsupported(String),
    /// Standard I/O failure during the relay.
    Io(io::Error),
}

impl From<io::Error> for SpliceError {
    fn from(e: io::Error) -> Self {
        SpliceError::Io(e)
    }
}

/// Zero-copy bidirectional relay between two connected TCP sockets.
///
/// `client` is the local/accepted side and `upstream` is the dialed direct-outbound side. Both
/// must be plain `tokio::net::TcpStream`s with no userspace framing (TLS/proxy protocols). On
/// success the returned [`SpliceResult`] carries per-direction byte counts for accounting.
#[cfg(target_os = "linux")]
pub async fn splice_bidirectional(
    client: &tokio::net::TcpStream,
    upstream: &tokio::net::TcpStream,
) -> Result<SpliceResult, SpliceError> {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use tokio::io::unix::AsyncFd;

    const CHUNK: usize = 64 * 1024;

    /// One `splice(2)` call. Returns Ok(n) with n >= 0.
    fn splice_once(src: i32, dst: i32, len: usize, move_flag: bool) -> io::Result<usize> {
        let flags = libc::SPLICE_F_NONBLOCK | if move_flag { libc::SPLICE_F_MOVE } else { 0 };
        // SAFETY: src/dst are owned, live fd numbers for the duration of the call (pipe ends are
        // OwnedFd, sockets are tokio TcpStream clones held by the pump). splice neither closes nor
        // takes ownership of either fd; offsets are NULL because sockets/pipes have no file offset.
        let n = unsafe {
            libc::splice(
                src,
                std::ptr::null_mut(),
                dst,
                std::ptr::null_mut(),
                len,
                flags,
            )
        };
        if n < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(n as usize)
        }
    }

    fn make_pipe() -> io::Result<(OwnedFd, OwnedFd)> {
        let mut fds = [-1_i32; 2];
        // SAFETY: `fds` is a valid two-element c_int array; pipe2 writes two new fds into it.
        // O_CLOEXEC avoids leaking to children and O_NONBLOCK is required for SPLICE_F_NONBLOCK.
        let rc = unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC | libc::O_NONBLOCK) };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: pipe2 succeeded, so both fds are valid and now uniquely owned by OwnedFd.
        Ok(unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) })
    }

    /// Duplicates a socket fd so AsyncFd can own a handle to the same underlying socket. The dup
    /// shares the socket's readiness with the original tokio TcpStream, which is exactly what we
    /// need to wait for readability/writability during a non-blocking splice.
    fn dup_fd(fd: i32) -> io::Result<OwnedFd> {
        // SAFETY: `fd` is a live fd owned by a tokio TcpStream for the duration of this call.
        // dup returns a new fd referring to the same open file description; we hand it to OwnedFd.
        let copy = unsafe { libc::dup(fd) };
        if copy < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: dup succeeded, `copy` is a valid, uniquely owned fd.
        Ok(unsafe { OwnedFd::from_raw_fd(copy) })
    }

    /// Half-close the write side of a socket fd (SHUT_WR), mirroring tokio's AsyncWrite::shutdown.
    fn libc_shutdown_write(fd: i32) {
        // SAFETY: `fd` is a live socket fd; shutting down its write half is always safe and
        // idempotent here (we ignore errors).
        unsafe {
            libc::shutdown(fd, libc::SHUT_WR);
        }
    }

    /// Pump one direction until the source reaches EOF. On EOF, half-close the destination's
    /// write side so the peer can drain and terminate (TCP half-close, matching
    /// `copy_bidirectional`). Returns bytes moved.
    async fn pump(
        src_fd: i32,
        dst_fd: i32,
        src_ready_fd: OwnedFd,
        dst_ready_fd: OwnedFd,
    ) -> Result<u64, SpliceError> {
        let (pipe_r, pipe_w) = make_pipe()?;
        // `AsyncFd::new` is deprecated in newer tokio in favour of `register` (which requires
        // manual waker management). The owned fd we pass is I/O-safe and lives as long as the
        // AsyncFd, so the legacy constructor remains sound for our use; keep it for compatibility
        // with the workspace's pinned tokio 1.x version.
        #[allow(deprecated)]
        let src_ready = AsyncFd::new(src_ready_fd).map_err(SpliceError::Io)?;
        #[allow(deprecated)]
        let dst_ready = AsyncFd::new(dst_ready_fd).map_err(SpliceError::Io)?;
        let mut total = 0u64;

        loop {
            // --- src -> pipe write end (wait for source readability on EAGAIN) ---
            let n = loop {
                let mut guard = src_ready.readable().await.map_err(SpliceError::Io)?;
                let res = splice_once(src_fd, pipe_w.as_raw_fd(), CHUNK, true);
                match res {
                    Ok(0) => {
                        // Source EOF: half-close peer write so the other direction can finish.
                        libc_shutdown_write(dst_fd);
                        return Ok(total);
                    }
                    Ok(n) => break n,
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        guard.clear_ready();
                        continue;
                    }
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    // SPLICE_F_MOVE is rejected for some fd pairs; retry once without it.
                    Err(e) if e.raw_os_error() == Some(libc::EINVAL) => {
                        match splice_once(src_fd, pipe_w.as_raw_fd(), CHUNK, false) {
                            Ok(0) => {
                                libc_shutdown_write(dst_fd);
                                return Ok(total);
                            }
                            Ok(n) => break n,
                            Err(e2) if e2.kind() == io::ErrorKind::WouldBlock => {
                                guard.clear_ready();
                                continue;
                            }
                            Err(e2) if e2.kind() == io::ErrorKind::Interrupted => continue,
                            Err(e2) => return Err(SpliceError::Io(e2)),
                        }
                    }
                    Err(e) => return Err(SpliceError::Io(e)),
                }
            };

            // --- pipe read end -> dst (wait for destination writability on EAGAIN) ---
            let mut written = 0usize;
            while written < n {
                let res = splice_once(pipe_r.as_raw_fd(), dst_fd, n - written, true);
                match res {
                    Ok(0) => {
                        return Err(SpliceError::Io(io::Error::new(
                            io::ErrorKind::WriteZero,
                            "splice to socket wrote zero bytes",
                        )))
                    }
                    Ok(m) => written += m,
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        let mut guard = dst_ready.writable().await.map_err(SpliceError::Io)?;
                        guard.clear_ready();
                    }
                    Err(e) if e.raw_os_error() == Some(libc::EINVAL) => {
                        match splice_once(pipe_r.as_raw_fd(), dst_fd, n - written, false) {
                            Ok(0) => {
                                return Err(SpliceError::Io(io::Error::new(
                                    io::ErrorKind::WriteZero,
                                    "splice to socket wrote zero bytes",
                                )))
                            }
                            Ok(m) => written += m,
                            Err(_) => return Err(SpliceError::Io(e)),
                        }
                    }
                    Err(e) => return Err(SpliceError::Io(e)),
                }
            }
            total += n as u64;
        }
    }

    let client_fd = client.as_raw_fd();
    let upstream_fd = upstream.as_raw_fd();
    // Each direction needs its own readiness handles (dup'd fds share the socket's epoll state).
    // CI direction: source=client, destination=upstream.
    let c2u = tokio::spawn(async move {
        let src_ready = dup_fd(client_fd)?;
        let dst_ready = dup_fd(upstream_fd)?;
        pump(client_fd, upstream_fd, src_ready, dst_ready).await
    });
    // UI direction: source=upstream, destination=client.
    let u2c = tokio::spawn(async move {
        let src_ready = dup_fd(upstream_fd)?;
        let dst_ready = dup_fd(client_fd)?;
        pump(upstream_fd, client_fd, src_ready, dst_ready).await
    });

    let (a, b) = tokio::join!(c2u, u2c);
    let a = a.map_err(|e| SpliceError::Io(io::Error::other(e)))?;
    let b = b.map_err(|e| SpliceError::Io(io::Error::other(e)))?;
    Ok(SpliceResult {
        client_to_upstream: a?,
        upstream_to_client: b?,
    })
}

#[cfg(not(target_os = "linux"))]
pub async fn splice_bidirectional(
    _client: &tokio::net::TcpStream,
    _upstream: &tokio::net::TcpStream,
) -> Result<SpliceResult, SpliceError> {
    Err(SpliceError::Unsupported(
        "splice zero-copy is only available on Linux".into(),
    ))
}

#[cfg(test)]
#[cfg(target_os = "linux")]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    /// Bridges two accepted sockets with splice and returns the byte counts.
    #[tokio::test]
    async fn splice_relays_both_directions() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let bridge = tokio::spawn(async move {
            let a = listener.accept().await.unwrap().0;
            let b = listener.accept().await.unwrap().0;
            splice_bidirectional(&a, &b).await
        });

        let mut client = TcpStream::connect(addr).await.unwrap();
        let mut upstream = TcpStream::connect(addr).await.unwrap();

        // client -> upstream
        client.write_all(b"ping-from-client").await.unwrap();
        let mut buf = [0u8; 64];
        let n = upstream.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"ping-from-client");

        // upstream -> client
        upstream.write_all(b"pong-from-upstream").await.unwrap();
        let n = client.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"pong-from-upstream");

        // Closing both ends lets both pumps observe EOF and the bridge finish.
        drop(client);
        drop(upstream);
        let result = bridge.await.unwrap().unwrap();
        assert!(result.client_to_upstream >= 16, "c2u bytes accounted");
        assert!(result.upstream_to_client >= 18, "u2c bytes accounted");
    }

    #[tokio::test]
    async fn splice_moves_large_payload() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let bridge = tokio::spawn(async move {
            let a = listener.accept().await.unwrap().0;
            let b = listener.accept().await.unwrap().0;
            splice_bidirectional(&a, &b).await
        });

        let client = TcpStream::connect(addr).await.unwrap();
        let mut upstream = TcpStream::connect(addr).await.unwrap();

        let payload = vec![0x5A_u8; 256 * 1024];
        let write_payload = payload.clone();
        let writer = tokio::spawn(async move {
            let mut c = client;
            c.write_all(&write_payload).await.unwrap();
            c.shutdown().await.unwrap();
        });

        let mut received = Vec::with_capacity(payload.len());
        let mut buf = [0u8; 16384];
        loop {
            let n = upstream.read(&mut buf).await.unwrap();
            if n == 0 {
                break;
            }
            received.extend_from_slice(&buf[..n]);
        }
        assert_eq!(received.len(), payload.len(), "full payload relayed");
        assert_eq!(received, payload, "payload bytes identical after splice");
        writer.await.unwrap();
        drop(upstream);
        let result = bridge.await.unwrap().unwrap();
        assert_eq!(result.client_to_upstream, payload.len() as u64);
    }
}
