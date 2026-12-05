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

/// Padding scheme shipped by sing-box / anytls-go. `stop` bounds how many packets carry padding;
/// each line maps a packet index to a size (or a `min-max` random range), and `c` is the
/// "check mark" that ends padding early.
pub const DEFAULT_PADDING_SCHEME: &str = "stop=8\n0=30-30\n1=100-400\n2=400-500,c,500-1000,c,500-1000,c,500-1000,c,500-1000\n3=9-9,500-1000\n4=500-1000\n5=500-1000\n6=500-1000\n7=500-1000";

/// Largest padding payload the reference implementation accepts.
const MAX_PADDING_SIZE: usize = 1 << 20;
/// A `u16` frame length caps one waste frame; larger pads are split.
const MAX_FRAME_SIZE: usize = u16::MAX as usize;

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

/// One entry of a padding scheme: either the check mark or an inclusive random range.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PaddingSize {
    /// `c`: stop padding after this packet.
    CheckMark,
    Size(usize),
}

/// Parsed AnyTLS padding scheme (the `padding-md5` handshake value is its MD5 in hex).
#[derive(Debug, Clone)]
pub struct PaddingScheme {
    raw: String,
    md5: String,
    stop: u32,
    records: std::collections::BTreeMap<u32, Vec<(usize, usize)>>,
}

impl PaddingScheme {
    /// Parses a scheme. Returns `None` when the text carries no usable `stop` line, which is the
    /// reference implementation's `ErrPaddingScheme`.
    pub fn parse(raw: &str) -> Option<Self> {
        let mut stop: Option<i64> = None;
        let mut records = std::collections::BTreeMap::new();
        for line in raw.split('\n') {
            let Some((key, value)) = line.split_once('=') else {
                continue;
            };
            if key == "stop" {
                stop = key_parse_stop(value);
                continue;
            }
            let Ok(packet) = key.parse::<u32>() else {
                continue;
            };
            // Reject keys with leading zeros / signs, mirroring the reference's round-trip check.
            if packet.to_string() != key {
                continue;
            }
            let mut ranges = Vec::new();
            for item in value.split(',') {
                if item == "c" {
                    ranges.push((0usize, 0usize)); // check mark encoded as the (0,0) sentinel
                    continue;
                }
                let Some((min_text, max_text)) = item.split_once('-') else {
                    continue;
                };
                let (Ok(mut min), Ok(mut max)) =
                    (min_text.parse::<usize>(), max_text.parse::<usize>())
                else {
                    continue;
                };
                if min > max {
                    std::mem::swap(&mut min, &mut max);
                }
                if min == 0 || max > MAX_PADDING_SIZE {
                    continue;
                }
                ranges.push((min, max));
            }
            if !ranges.is_empty() {
                records.insert(packet, ranges);
            }
        }
        let stop = stop?;
        let digest = md5::Md5::digest(raw.as_bytes());
        Some(Self {
            raw: raw.to_string(),
            md5: digest.iter().map(|b| format!("{b:02x}")).collect(),
            // A negative stop means "never stop padding" after the u32 cast in the reference.
            stop: u32::try_from(stop).unwrap_or(u32::MAX),
            records,
        })
    }

    pub fn default_scheme() -> Self {
        Self::parse(DEFAULT_PADDING_SCHEME).expect("built-in padding scheme is valid")
    }

    pub fn md5_hex(&self) -> &str {
        &self.md5
    }

    pub fn raw_scheme(&self) -> &str {
        &self.raw
    }

    /// Padding sizes for the given 1-based packet counter. `CheckMark` terminates padding.
    pub fn record_payload_sizes(&self, packet: u32) -> Vec<PaddingSize> {
        let Some(ranges) = self.records.get(&packet) else {
            return Vec::new();
        };
        ranges
            .iter()
            .map(|(min, max)| {
                if *min == 0 && *max == 0 {
                    return PaddingSize::CheckMark;
                }
                if max > min {
                    PaddingSize::Size(min + rand::random::<u32>() as usize % (max - min))
                } else {
                    PaddingSize::Size(*min)
                }
            })
            .collect()
    }

    /// Size of the padding appended to the authentication block (packet 0).
    pub fn handshake_padding(&self) -> usize {
        match self.record_payload_sizes(0).first() {
            Some(PaddingSize::Size(size)) => *size,
            _ => 0,
        }
    }
}

fn key_parse_stop(value: &str) -> Option<i64> {
    value.trim().parse::<i64>().ok()
}

pub fn settings_payload(scheme: &PaddingScheme) -> Bytes {
    Bytes::from(format!(
        "v=2\nclient=anovex/0.1.0\npadding-md5={}",
        scheme.md5_hex()
    ))
}

/// Shared padding state for one session: the negotiated scheme plus the packet counter.
pub struct PaddingState {
    scheme: PaddingScheme,
    packet_count: u32,
    enabled: bool,
}

impl PaddingState {
    pub fn new(scheme: PaddingScheme) -> Self {
        Self {
            scheme,
            packet_count: 0,
            enabled: true,
        }
    }

    pub fn shared(scheme: PaddingScheme) -> std::sync::Arc<parking_lot::Mutex<Self>> {
        std::sync::Arc::new(parking_lot::Mutex::new(Self::new(scheme)))
    }

    pub fn md5_hex(&self) -> String {
        self.scheme.md5_hex().to_string()
    }

    /// Replaces the scheme when the peer sends `commandUpdatePaddingScheme`.
    pub fn update_scheme(&mut self, raw: &str) -> bool {
        match PaddingScheme::parse(raw) {
            Some(scheme) => {
                self.scheme = scheme;
                self.enabled = true;
                true
            }
            None => false,
        }
    }

    pub fn handshake_padding(&self) -> usize {
        self.scheme.handshake_padding()
    }

    /// Advances the counter for one outgoing frame and returns the pad payload sizes to emit.
    fn next_padding(&mut self) -> Vec<usize> {
        if !self.enabled {
            return Vec::new();
        }
        self.packet_count = self.packet_count.wrapping_add(1);
        if self.packet_count >= self.scheme.stop {
            self.enabled = false;
            return Vec::new();
        }
        let mut sizes = Vec::new();
        for size in self.scheme.record_payload_sizes(self.packet_count) {
            match size {
                PaddingSize::CheckMark => {
                    self.enabled = false;
                    break;
                }
                PaddingSize::Size(size) => sizes.push(size),
            }
        }
        sizes
    }
}

type FrameSender = mpsc::Sender<Frame>;

pub async fn writer_task<W: tokio::io::AsyncWrite + Unpin>(
    mut writer: W,
    mut rx: mpsc::Receiver<Frame>,
    padding: std::sync::Arc<parking_lot::Mutex<PaddingState>>,
) {
    while let Some(frame) = rx.recv().await {
        // Advance the padding counter before writing so a scheme update from the peer applies to
        // the next frame. The lock is never held across an await point.
        let pad_sizes = padding.lock().next_padding();
        let bytes = frame.encode();
        if writer.write_all(&bytes).await.is_err() {
            break;
        }
        let mut write_failed = false;
        for size in pad_sizes {
            if write_waste_frames(&mut writer, size).await.is_err() {
                write_failed = true;
                break;
            }
        }
        if write_failed {
            break;
        }
        if writer.flush().await.is_err() {
            break;
        }
    }
    let _ = writer.shutdown().await;
}

/// Emits zero-filled `CMD_WASTE` frames totalling `size` payload bytes, splitting when a single
/// pad exceeds the 16-bit frame length.
async fn write_waste_frames<W: tokio::io::AsyncWrite + Unpin>(
    writer: &mut W,
    size: usize,
) -> io::Result<()> {
    let mut remaining = size.min(MAX_PADDING_SIZE);
    while remaining > 0 {
        let chunk = remaining.min(MAX_FRAME_SIZE);
        let frame = Frame {
            command: CMD_WASTE,
            stream_id: 0,
            data: Bytes::from(vec![0u8; chunk]),
        };
        writer.write_all(&frame.encode()).await?;
        remaining -= chunk;
    }
    Ok(())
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
        let padding = PaddingState::shared(PaddingScheme::default_scheme());
        // The authentication block carries the scheme's packet-0 padding so the very first
        // record already matches the advertised shape.
        let scheme_padding = padding.lock().handshake_padding();
        let padding_len = scheme_padding.min(u16::MAX as usize) as u16;
        let mut auth = password_hash(&self.password).to_vec();
        auth.extend_from_slice(&padding_len.to_be_bytes());
        let mut random_padding = vec![0u8; padding_len as usize];
        rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut random_padding);
        auth.extend_from_slice(&random_padding);
        tls.write_all(&auth).await.map_err(OutboundError::Io)?;

        let settings = Frame {
            command: CMD_SETTINGS,
            stream_id: 0,
            data: settings_payload(&padding.lock().scheme.clone()),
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
                CMD_UPDATE_PADDING => {
                    let raw = String::from_utf8_lossy(&frame.data).into_owned();
                    padding.lock().update_scheme(&raw);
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
        let writer_padding = std::sync::Arc::clone(&padding);
        tokio::spawn(async move {
            writer_task(&mut write_half, frame_rx, writer_padding).await;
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
        let reader_padding = std::sync::Arc::clone(&padding);
        tokio::spawn(async move {
            while let Ok(frame) = read_frame(&mut read_half).await {
                match frame.command {
                    CMD_UPDATE_PADDING => {
                        let raw = String::from_utf8_lossy(&frame.data).into_owned();
                        if !reader_padding.lock().update_scheme(&raw) {
                            tracing::debug!("anytls: server sent an unparsable padding scheme");
                        }
                    }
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
    fn default_padding_scheme_matches_upstream_md5() {
        // The MD5 is the wire-level `padding-md5` handshake value; it must equal the reference
        // scheme byte for byte, otherwise every peer negotiates a scheme update.
        let scheme = PaddingScheme::default_scheme();
        assert_eq!(scheme.md5_hex(), "75cff2ad89aadf5e257059ee571ebe11");
        assert_eq!(scheme.handshake_padding(), 30);
    }

    #[test]
    fn padding_scheme_stops_and_honours_check_marks() {
        let scheme = PaddingScheme::default_scheme();
        // Packet 1 = 100-400.
        let sizes = scheme.record_payload_sizes(1);
        assert_eq!(sizes.len(), 1);
        match sizes[0] {
            PaddingSize::Size(size) => assert!((100..400).contains(&size)),
            PaddingSize::CheckMark => panic!("packet 1 is not a check mark"),
        }
        // Packet 2 carries the first `c`, so padding must stop there.
        let sizes = scheme.record_payload_sizes(2);
        assert!(sizes.contains(&PaddingSize::CheckMark));
        // Packets past `stop` have no scheme entry at all.
        assert!(scheme.record_payload_sizes(8).is_empty());
    }

    #[test]
    fn padding_state_counts_packets_and_disables_after_stop() {
        let mut state = PaddingState::new(PaddingScheme::default_scheme());
        // Packets 1..=5 produce pads; packet 2 contains the check mark and disables padding.
        assert_eq!(state.next_padding().len(), 1); // packet 1
        assert!(!state.next_padding().is_empty()); // packet 2: mark ends padding
        assert!(state.next_padding().is_empty()); // disabled afterwards
        assert!(!state.enabled);
    }

    #[test]
    fn padding_scheme_rejects_invalid_text() {
        assert!(PaddingScheme::parse("0=30-30").is_none());
        assert!(PaddingScheme::parse("stop=abc").is_none());
        // Entries that do not round-trip through u32 are ignored, leaving no ranges behind.
        let scheme = PaddingScheme::parse("stop=4\n01=10-20").unwrap();
        assert!(scheme.record_payload_sizes(1).is_empty());
    }

    #[tokio::test]
    async fn writer_emits_waste_frames_for_padding() {
        let (mut client, server) = tokio::io::duplex(64 * 1024);
        let (tx, rx) = mpsc::channel::<Frame>(4);
        let padding = PaddingState::shared(PaddingScheme::default_scheme());
        let task = tokio::spawn(async move { writer_task(server, rx, padding).await });
        tx.send(Frame {
            command: CMD_PSH,
            stream_id: 1,
            data: Bytes::from_static(b"payload"),
        })
        .await
        .unwrap();
        drop(tx);
        task.await.unwrap();

        let first = read_frame(&mut client).await.unwrap();
        assert_eq!(first.command, CMD_PSH);
        // The next frame must be the packet-1 padding record (100-400 bytes of waste).
        let pad = read_frame(&mut client).await.unwrap();
        assert_eq!(pad.command, CMD_WASTE);
        assert!((100..400).contains(&pad.data.len()));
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
        let scheme = PaddingScheme::default_scheme();
        let payload = settings_payload(&scheme);
        let text = String::from_utf8(payload.to_vec()).unwrap();
        assert!(text.contains("v=2"));
        assert!(text.contains(&format!("padding-md5={}", scheme.md5_hex())));
    }

    #[test]
    fn syn_target_round_trips() {
        let target = SocksAddr::Domain("example.com".into(), 443);
        let encoded = crate::shadow::encode_target(&target);
        assert_eq!(syn_target(&encoded).unwrap(), target);
    }
}
