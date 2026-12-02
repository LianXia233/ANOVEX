//! QUIC endpoint adapter over [`DatagramConnector`] for DNS detour (`quic` / `h3`).
//!
//! Quinn accepts any `AsyncUdpSocket` implementation via `Endpoint::new_with_abstract_socket`.
//! This module bridges a `Box<dyn DatagramSocket>` (e.g. an outbound UDP proxy session) to
//! `quinn::AsyncUdpSocket` using bounded send/recv channels so DoQ and DoH3 can tunnel over
//! proxy outbounds without local UDP sockets or local DNS resolution leaks.

use std::fmt;
use std::future::Future;
use std::io::{self, IoSliceMut};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};

use anovex_common::addr::SocksAddr;
use quinn::udp::{RecvMeta, Transmit};
use quinn::{AsyncUdpSocket, ClientConfig, Endpoint, EndpointConfig, TokioRuntime, UdpPoller};
use tokio::sync::mpsc;
use tokio::sync::Notify;

use super::udp::{DatagramConnector, DatagramSocket};
use super::DnsError;

const CHANNEL_CAPACITY: usize = 256;

struct DetourUdpSocket {
    remote_addr: SocketAddr,
    local_addr: SocketAddr,
    send_tx: mpsc::Sender<Vec<u8>>,
    recv_rx: std::sync::Mutex<mpsc::Receiver<Vec<u8>>>,
    writable: Arc<AtomicBool>,
    writable_notify: Arc<Notify>,
}

impl fmt::Debug for DetourUdpSocket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DetourUdpSocket")
            .field("remote_addr", &self.remote_addr)
            .finish()
    }
}

struct DetourUdpPoller {
    writable: Arc<AtomicBool>,
    notify: Arc<Notify>,
    fut: Option<Pin<Box<dyn Future<Output = ()> + Send + Sync>>>,
}

impl fmt::Debug for DetourUdpPoller {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DetourUdpPoller").finish()
    }
}

impl UdpPoller for DetourUdpPoller {
    fn poll_writable(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.writable.load(Ordering::Acquire) {
            self.fut = None;
            return Poll::Ready(Ok(()));
        }
        if self.fut.is_none() {
            let notify = Arc::clone(&self.notify);
            self.fut = Some(Box::pin(async move {
                notify.notified().await;
            }));
        }
        let res = self.fut.as_mut().expect("just set").as_mut().poll(cx);
        if res.is_ready() {
            self.fut = None;
            Poll::Ready(Ok(()))
        } else {
            Poll::Pending
        }
    }
}

impl AsyncUdpSocket for DetourUdpSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(DetourUdpPoller {
            writable: Arc::clone(&self.writable),
            notify: Arc::clone(&self.writable_notify),
            fut: None,
        })
    }

    fn try_send(&self, transmit: &Transmit) -> io::Result<()> {
        match self.send_tx.try_send(transmit.contents.to_vec()) {
            Ok(()) => Ok(()),
            Err(mpsc::error::TrySendError::Full(_)) => {
                self.writable.store(false, Ordering::Release);
                Err(io::Error::from(io::ErrorKind::WouldBlock))
            }
            Err(mpsc::error::TrySendError::Closed(_)) => {
                Err(io::Error::from(io::ErrorKind::BrokenPipe))
            }
        }
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        if bufs.is_empty() || meta.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let mut rx = self
            .recv_rx
            .lock()
            .map_err(|_| io::Error::other("detour udp recv lock poisoned"))?;
        match rx.poll_recv(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(None) => Poll::Ready(Err(io::Error::from(io::ErrorKind::UnexpectedEof))),
            Poll::Ready(Some(pkt)) => {
                let n = pkt.len().min(bufs[0].len());
                bufs[0][..n].copy_from_slice(&pkt[..n]);
                meta[0] = RecvMeta {
                    addr: self.remote_addr,
                    len: n,
                    stride: n,
                    ecn: None,
                    dst_ip: None,
                };
                Poll::Ready(Ok(1))
            }
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.local_addr)
    }
}

/// Opens a [`DatagramSocket`] through `connector` and wraps it in a `quinn::Endpoint`.
/// Returns the endpoint and the synthetic/actual remote `SocketAddr` to pass to `Endpoint::connect`.
pub(crate) async fn detour_quic_endpoint(
    connector: &Arc<dyn DatagramConnector>,
    server: &SocksAddr,
    client_config: ClientConfig,
) -> Result<(Endpoint, SocketAddr), DnsError> {
    let socket: Arc<Box<dyn DatagramSocket>> = Arc::from(
        connector
            .connect(server)
            .await
            .map_err(|e| DnsError::Io(format!("QUIC detour connect to {server}: {e}")))?,
    );
    let remote_addr = server
        .as_socket_addr()
        .unwrap_or_else(|| SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, server.port())));
    let local_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0));

    let (send_tx, mut send_rx) = mpsc::channel::<Vec<u8>>(CHANNEL_CAPACITY);
    let (recv_tx, recv_rx) = mpsc::channel::<Vec<u8>>(CHANNEL_CAPACITY);
    let writable = Arc::new(AtomicBool::new(true));
    let writable_notify = Arc::new(Notify::new());
    let first_sent = Arc::new(Notify::new());

    let send_socket = Arc::clone(&socket);
    let send_writable = Arc::clone(&writable);
    let send_notify = Arc::clone(&writable_notify);
    let send_first = Arc::clone(&first_sent);
    tokio::spawn(async move {
        let mut notified = false;
        while let Some(pkt) = send_rx.recv().await {
            send_writable.store(true, Ordering::Release);
            send_notify.notify_waiters();
            if let Err(e) = send_socket.send(&pkt).await {
                tracing::debug!(error = %e, "quic detour send failed");
                break;
            }
            if !notified {
                notified = true;
                send_first.notify_one();
            }
        }
    });

    let recv_socket = socket;
    tokio::spawn(async move {
        first_sent.notified().await;
        let mut buf = vec![0u8; 65535];
        loop {
            match recv_socket.recv(&mut buf).await {
                Ok(n) if n > 0 => {
                    if recv_tx.send(buf[..n].to_vec()).await.is_err() {
                        break;
                    }
                }
                Ok(_) => continue,
                Err(e) if e.kind() == io::ErrorKind::ConnectionReset => continue,
                Err(e) => {
                    tracing::debug!(error = %e, "quic detour recv failed");
                    break;
                }
            }
        }
    });

    let abstract_socket = Arc::new(DetourUdpSocket {
        remote_addr,
        local_addr,
        send_tx,
        recv_rx: std::sync::Mutex::new(recv_rx),
        writable,
        writable_notify,
    });
    let mut endpoint = Endpoint::new_with_abstract_socket(
        EndpointConfig::default(),
        None,
        abstract_socket,
        Arc::new(TokioRuntime),
    )
    .map_err(|e| DnsError::Io(format!("create detour QUIC endpoint: {e}")))?;
    endpoint.set_default_client_config(client_config);
    Ok((endpoint, remote_addr))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::udp::DatagramSocket;
    use async_trait::async_trait;
    use std::time::Duration;
    use tokio::net::UdpSocket;

    #[derive(Debug)]
    struct LocalUdpConnector;

    #[derive(Debug)]
    struct LocalUdpSocket {
        sock: UdpSocket,
        target: SocketAddr,
    }

    #[async_trait]
    impl DatagramConnector for LocalUdpConnector {
        async fn connect(&self, server: &SocksAddr) -> io::Result<Box<dyn DatagramSocket>> {
            let sock = UdpSocket::bind("127.0.0.1:0").await?;
            let target = server.as_socket_addr().unwrap();
            Ok(Box::new(LocalUdpSocket { sock, target }))
        }
    }

    #[async_trait]
    impl DatagramSocket for LocalUdpSocket {
        async fn send(&self, data: &[u8]) -> io::Result<()> {
            self.sock.send_to(data, self.target).await.map(|_| ())
        }

        async fn recv(&self, buf: &mut [u8]) -> io::Result<usize> {
            let (n, _) = self.sock.recv_from(buf).await?;
            Ok(n)
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn detour_quic_endpoint_sends_and_receives() {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = server.local_addr().unwrap().port();
        let connector: Arc<dyn DatagramConnector> = Arc::new(LocalUdpConnector);
        let addr = SocksAddr::new_ip("127.0.0.1".parse().unwrap(), port);
        let rustls_cfg = crate::tls_client::client_config(&crate::tls_client::TlsClientOptions {
            alpn: vec!["doq".into()],
            insecure: true,
            ..Default::default()
        })
        .unwrap();
        let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(rustls_cfg).unwrap();
        let client_cfg = ClientConfig::new(Arc::new(crypto));
        let (endpoint, remote) = detour_quic_endpoint(&connector, &addr, client_cfg)
            .await
            .unwrap();
        let connecting = endpoint.connect(remote, "localhost").unwrap();
        let mut buf = [0u8; 2048];
        let (n, from) = tokio::time::timeout(Duration::from_secs(2), server.recv_from(&mut buf))
            .await
            .expect("server must receive QUIC initial")
            .unwrap();
        assert!(n > 0);
        eprintln!("server received {n} bytes from {from}");
        drop(connecting);
    }
}
