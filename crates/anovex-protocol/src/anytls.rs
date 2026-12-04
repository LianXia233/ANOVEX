//! AnyTLS: TLS + SHA-256 password authentication + multiplexed stream session.
//! Client opens one stream per connection (protocol-valid); server accepts many streams per session.

use std::io;
use std::sync::Arc;
use std::time::Duration;

use anovex_common::addr::SocksAddr;
use anovex_common::dial::{Dialer, DirectDialer, DomainResolver};
use anovex_dns::tls_client::TlsClientOptions;
use anovex_route::outbound::{
    Outbound, OutboundError, OutboundKind, OutboundStream, OutboundTarget,
};
use async_trait::async_trait;
use bytes::{Buf, BufMut, Bytes};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc;

pub const CMD_WASTE: u8 = 0;
pub const CMD_SYN: u8 = 1;
pub const CMD_PSH: u8 = 2;
pub const CMD_FIN: u8 = 3;
pub const CMD_SETTINGS: u8 = 4;
pub const CMD_ALERT: u8 = 5;
pub const CMD_UPDATE_PADDING: u8 = 6;
pub const CMD_SYNACK: u8 = 7;
pub const CMD_HEART_REQUEST: u8 = 8;
pub const CMD_HEART_RESPONSE: u8 = 9;
pub const CMD_SERVER_SETTINGS: u8 = 10;

pub const DEFAULT_PADDING_SCHEME: &str = "stop=8\n0=30-30\n1=100-400";

#[derive(Debug, Clone)]
pub struct Frame {
    pub command: u8,
    pub stream_id: u32,
    pub data: Bytes,
}

impl Frame {
    pub fn encode(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(7 + self.data.len());
        buf.put_u8(self.command);
        buf.put_u32(self.stream_id);
        buf.put_u16(self.data.len() as u16);
        buf.extend_from_slice(&self.data);
        buf
    }
}

pub async fn read_frame<R: AsyncReadExt + Unpin>(reader: &mut R) -> io::Result<Frame> {
    let mut head = [0u8; 7];
    reader.read_exact(&mut head).await?;
    let mut cursor = &head[..];
    let command = cursor.get_u8();
    let stream_id = cursor.get_u32();
    let length = cursor.get_u16() as usize;
    let mut data = vec![0u8; length];
    reader.read_exact(&mut data).await?;
    Ok(Frame {
        command,
        stream_id,
        data: Bytes::from(data),
    })
}

pub fn password_hash(password: &str) -> [u8; 32] {
    let digest = Sha256::digest(password.as_bytes());
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

pub fn padding_md5() -> String {
    let digest = md5::Md5::digest(DEFAULT_PADDING_SCHEME.as_bytes());
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn settings_payload() -> Bytes {
    Bytes::from(format!(
        "v=2\nclient=anovex/0.1.0\npadding-md5={}",
        padding_md5()
    ))
}

type FrameSender = mpsc::Sender<Frame>;

pub async fn writer_task<W: tokio::io::AsyncWrite + Unpin>(
    mut writer: W,
    mut rx: mpsc::Receiver<Frame>,
) {
    while let Some(frame) = rx.recv().await {
        let bytes = frame.encode();
        if writer.write_all(&bytes).await.is_err() {
            break;
        }
        if writer.flush().await.is_err() {
            break;
        }
    }
    let _ = writer.shutdown().await;
}

pub struct AnyTlsOutbound {
    tag: String,
    server: SocksAddr,
    password: String,
    server_name: Option<String>,
    insecure: bool,
    alpn: Vec<String>,
    dialer: Arc<dyn Dialer>,
    timeout: Duration,
}

impl AnyTlsOutbound {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        tag: impl Into<String>,
        server: SocksAddr,
        password: String,
        server_name: Option<String>,
        insecure: bool,
        alpn: Vec<String>,
        timeout: Duration,
    ) -> Self {
        Self {
            tag: tag.into(),
            server,
            password,
            server_name,
            insecure,
            alpn,
            dialer: DirectDialer::new("anytls-out", timeout),
            timeout,
        }
    }

    /// Scopes this outbound's own server-domain resolution to the proxy-server nameserver.
    pub fn with_resolver(mut self, resolver: Option<Arc<dyn DomainResolver>>) -> Self {
        match resolver {
            Some(resolver) => {
                self.dialer = DirectDialer::new_with_resolver("anytls-out", self.timeout, resolver);
            }
            // No profile nameserver: fail closed instead of leaking the node domain to the
            // system resolver (cross-profile leakage / possible proxy loop).
            None => {
                self.dialer = DirectDialer::new_strict("anytls-out", self.timeout);
            }
        }
        self
    }
}

#[async_trait]
impl Outbound for AnyTlsOutbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn kind(&self) -> OutboundKind {
        OutboundKind::Proxy
    }

    async fn connect(
        &self,
        target: &OutboundTarget,
    ) -> Result<Box<dyn OutboundStream>, OutboundError> {
        let socks_target = match (&target.domain, target.addr) {
            (Some(domain), _) => SocksAddr::Domain(domain.clone(), target.port),
            (None, Some(addr)) => SocksAddr::Ip(addr.ip(), target.port),
            (None, None) => {
                return Err(OutboundError::Invalid("anytls needs a destination".into()))
            }
        };
        let stream = tokio::time::timeout(self.timeout, self.dialer.dial_tcp(&self.server))
            .await
            .map_err(|_| {
                OutboundError::Io(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "anytls dial timeout",
                ))
            })?
            .map_err(OutboundError::Io)?;
        let name = self
            .server_name
            .clone()
            .unwrap_or_else(|| self.server.host_string());
        let config = anovex_dns::tls_client::client_config(&TlsClientOptions {
            alpn: self.alpn.clone(),
            insecure: self.insecure,
            ..Default::default()
        })
        .map_err(|e| OutboundError::Invalid(format!("anytls TLS setup: {e}")))?;
        let connector = tokio_rustls::TlsConnector::from(config);
        let server_name = anovex_dns::tls_client::server_name(&name)
            .map_err(|e| OutboundError::Invalid(format!("anytls SNI: {e}")))?;
        let mut tls = connector
            .connect(server_name, stream)
            .await
            .map_err(|e| OutboundError::Io(io::Error::other(format!("anytls TLS: {e}"))))?;

        // Authentication: sha256(password) | padding length | padding.
        let mut auth = password_hash(&self.password).to_vec();
        let padding_len: u16 = rand::random::<u8>() as u16 % 64;
        auth.extend_from_slice(&padding_len.to_be_bytes());
        auth.extend(std::iter::repeat_n(0u8, padding_len as usize));
        tls.write_all(&auth).await.map_err(OutboundError::Io)?;

        let settings = Frame {
            command: CMD_SETTINGS,
            stream_id: 0,
            data: settings_payload(),
        };
        tls.write_all(&settings.encode())
            .await
            .map_err(OutboundError::Io)?;
        let syn = Frame {
            command: CMD_SYN,
            stream_id: 1,
            data: Bytes::from(crate::shadow::encode_target(&socks_target)),
        };
        tls.write_all(&syn.encode())
            .await
            .map_err(OutboundError::Io)?;
        tls.flush().await.map_err(OutboundError::Io)?;

        // Wait for SYNACK while serving heartbeats/waste.
        loop {
            let frame = tokio::time::timeout(self.timeout, read_frame(&mut tls))
                .await
                .map_err(|_| {
                    OutboundError::Io(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "anytls SYNACK timeout",
                    ))
                })?
                .map_err(OutboundError::Io)?;
            match frame.command {
                CMD_SYNACK if frame.stream_id == 1 => {
                    if !frame.data.is_empty() {
                        return Err(OutboundError::Invalid(format!(
                            "anytls server rejected stream: {}",
                            String::from_utf8_lossy(&frame.data)
                        )));
                    }
                    break;
                }
                CMD_HEART_REQUEST => {
                    let reply = Frame {
                        command: CMD_HEART_RESPONSE,
                        stream_id: frame.stream_id,
                        data: Bytes::new(),
                    };
                    tls.write_all(&reply.encode())
                        .await
                        .map_err(OutboundError::Io)?;
                }
                CMD_WASTE | CMD_SERVER_SETTINGS => {}
                CMD_ALERT => {
                    return Err(OutboundError::Invalid(format!(
                        "anytls alert: {}",
                        String::from_utf8_lossy(&frame.data)
                    )))
                }
                _ => {}
            }
        }

        let (mut read_half, mut write_half) = tokio::io::split(tls);
        let (frame_tx, frame_rx) = mpsc::channel::<Frame>(64);
        tokio::spawn(async move {
            writer_task(&mut write_half, frame_rx).await;
        });
        let (local, bridge) = tokio::io::duplex(64 * 1024);
        let (mut bridge_read, mut bridge_write) = tokio::io::split(bridge);

        let uplink_tx = frame_tx.clone();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 16 * 1024];
            loop {
                match bridge_read.read(&mut buf).await {
                    Ok(0) => break,
                    Ok(n) => {
                        let frame = Frame {
                            command: CMD_PSH,
                            stream_id: 1,
                            data: Bytes::copy_from_slice(&buf[..n]),
                        };
                        if uplink_tx.send(frame).await.is_err() {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
            let _ = uplink_tx
                .send(Frame {
                    command: CMD_FIN,
                    stream_id: 1,
                    data: Bytes::new(),
                })
                .await;
        });

        let (data_send, mut data_recv) = mpsc::channel::<Bytes>(64);
        let heartbeat = frame_tx.clone();
        tokio::spawn(async move {
            while let Ok(frame) = read_frame(&mut read_half).await {
                match frame.command {
                    CMD_PSH if frame.stream_id == 1 => {
                        if data_send.send(frame.data).await.is_err() {
                            break;
                        }
                    }
                    CMD_FIN if frame.stream_id == 1 => break,
                    CMD_HEART_REQUEST => {
                        let _ = heartbeat
                            .send(Frame {
                                command: CMD_HEART_RESPONSE,
                                stream_id: frame.stream_id,
                                data: Bytes::new(),
                            })
                            .await;
                    }
                    CMD_ALERT => break,
                    _ => {}
                }
            }
            drop(data_send);
        });

        tokio::spawn(async move {
            while let Some(data) = data_recv.recv().await {
                if bridge_write.write_all(&data).await.is_err() {
                    break;
                }
            }
            let _ = bridge_write.shutdown().await;
        });

        Ok(Box::new(local))
    }
}

/// Server-side authentication: reads the password hash and padding.
pub async fn server_authenticate<S>(stream: &mut S, password: &str) -> io::Result<()>
where
    S: AsyncReadExt + Unpin,
{
    let mut hash = [0u8; 32];
    stream.read_exact(&mut hash).await?;
    let expected = password_hash(password);
    if hash != expected {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "anytls: authentication failed",
        ));
    }
    let mut len = [0u8; 2];
    stream.read_exact(&mut len).await?;
    let padding = u16::from_be_bytes(len) as usize;
    let mut buf = vec![0u8; padding];
    stream.read_exact(&mut buf).await?;
    Ok(())
}

pub fn synack(stream_id: u32) -> Frame {
    Frame {
        command: CMD_SYNACK,
        stream_id,
        data: Bytes::new(),
    }
}

pub fn server_settings() -> Frame {
    Frame {
        command: CMD_SERVER_SETTINGS,
        stream_id: 0,
        data: Bytes::from_static(b"v=2"),
    }
}

pub fn psh(stream_id: u32, data: Bytes) -> Frame {
    Frame {
        command: CMD_PSH,
        stream_id,
        data,
    }
}

pub fn fin(stream_id: u32) -> Frame {
    Frame {
        command: CMD_FIN,
        stream_id,
        data: Bytes::new(),
    }
}

pub fn heart_response(stream_id: u32) -> Frame {
    Frame {
        command: CMD_HEART_RESPONSE,
        stream_id,
        data: Bytes::new(),
    }
}

/// Server-side stream pump: forwards frames to/from one remote socket.
pub async fn pump_stream<R>(
    stream_id: u32,
    mut events: mpsc::Receiver<PshEvent>,
    frames: FrameSender,
    remote: R,
) where
    R: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let (mut remote_read, mut remote_write) = tokio::io::split(remote);
    let uplink = frames.clone();
    let upload = tokio::spawn(async move {
        let mut buf = vec![0u8; 16 * 1024];
        loop {
            match remote_read.read(&mut buf).await {
                Ok(0) => break,
                Ok(n) => {
                    if uplink
                        .send(psh(stream_id, Bytes::copy_from_slice(&buf[..n])))
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
        let _ = uplink.send(fin(stream_id)).await;
    });
    let download = tokio::spawn(async move {
        while let Some(event) = events.recv().await {
            match event {
                PshEvent::Data(data) => {
                    if remote_write.write_all(&data).await.is_err() {
                        break;
                    }
                }
                PshEvent::Fin => break,
            }
        }
        let _ = remote_write.shutdown().await;
    });
    let _ = upload.await;
    let _ = download.await;
}

#[derive(Debug)]
pub enum PshEvent {
    Data(Bytes),
    Fin,
}

/// Parses the stream target carried by `cmdSYN`.
pub fn syn_target(data: &[u8]) -> io::Result<SocksAddr> {
    crate::shadow::decode_target(data)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn frame_round_trip() {
        let (mut a, mut b) = tokio::io::duplex(256);
        let frame = Frame {
            command: CMD_PSH,
            stream_id: 42,
            data: Bytes::from_static(b"hello"),
        };
        a.write_all(&frame.encode()).await.unwrap();
        let parsed = read_frame(&mut b).await.unwrap();
        assert_eq!(parsed.command, CMD_PSH);
        assert_eq!(parsed.stream_id, 42);
        assert_eq!(&parsed.data[..], b"hello");
    }

    #[test]
    fn password_hash_is_sha256() {
        let hash = password_hash("secret");
        assert_eq!(hash.len(), 32);
        assert_ne!(hash, password_hash("other"));
        assert_eq!(hash[0], 0x2b);
    }

    #[test]
    fn settings_carry_version_and_md5() {
        let payload = settings_payload();
        let text = String::from_utf8(payload.to_vec()).unwrap();
        assert!(text.contains("v=2"));
        assert!(text.contains(&format!("padding-md5={}", padding_md5())));
    }

    #[test]
    fn syn_target_round_trips() {
        let target = SocksAddr::Domain("example.com".into(), 443);
        let encoded = crate::shadow::encode_target(&target);
        assert_eq!(syn_target(&encoded).unwrap(), target);
    }
}
