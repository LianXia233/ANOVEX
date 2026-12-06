//! AnyTLS: TLS + SHA-256 password authentication + multiplexed stream session.
//! Both directions multiplex: the client keeps one TLS session alive and carries every proxied
//! connection in its own stream, reusing the session from an idle pool once all streams finish.

use std::collections::HashMap;
use std::io;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};
use subtle::ConstantTimeEq;

use parking_lot::Mutex;
use tokio_util::sync::CancellationToken;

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

/// How long an unused session stays in the idle pool (sing-box `idle_session_timeout`).
const IDLE_SESSION_TIMEOUT: Duration = Duration::from_secs(30);
/// How often the idle pool is swept for dead or expired sessions.
const IDLE_SESSION_CHECK_INTERVAL: Duration = Duration::from_secs(30);
/// Upper bound on pooled sessions; idle extras beyond this are closed instead of hoarded.
const MAX_SESSIONS: usize = 8;
/// Per-stream receive budget. A stream whose consumer stops reading may buffer at most this much
/// before it is failed on its own — a stalled stream must never stall the whole session.
const MAX_STREAM_BUFFER: usize = 512 * 1024;
/// Total receive budget across all streams of one session.
const MAX_SESSION_BUFFER: usize = 8 * 1024 * 1024;
/// Hard cap on concurrently open streams. Enforced on the client (refuses to open more) and on the
/// inbound (rejects excess SYN), so a peer cannot spawn unbounded tasks.
pub const MAX_STREAMS: usize = 512;
/// Marker bits for a stream whose uplink (client → server) / downlink (server → client) ended.
const UP_DONE: u8 = 1;
const DOWN_DONE: u8 = 2;

/// Delivery state of one open stream.
struct PendingStream {
    tx: mpsc::UnboundedSender<StreamEvent>,
    /// Bytes queued for this stream but not yet written to its local end.
    buffered: AtomicUsize,
    /// Fires when the stream is failed locally (budget overflow, session close) and its writer must
    /// stop instead of parking on a consumer that never reads.
    cancel: CancellationToken,
}

/// Events the session reader delivers to one stream.
enum StreamEvent {
    SynAck(Result<(), String>),
    Data(Bytes),
    Fin,
    Closed,
}

/// One multiplexed AnyTLS session: a single TLS connection carrying many streams.
///
/// The session owns the frame writer channel and the stream table. The reader task demultiplexes
/// incoming frames by `stream_id`; writers from every stream share one ordered channel, so frames
/// never interleave inside a TLS record.
pub struct AnyTlsSession {
    /// `None` once the session has been closed (dropping the sender ends the writer task).
    frames: Mutex<Option<mpsc::Sender<Frame>>>,
    pending: Mutex<HashMap<u32, Arc<PendingStream>>>,
    /// Bytes queued across every stream, bounded by `MAX_SESSION_BUFFER`.
    buffered: AtomicUsize,
    next_id: AtomicU32,
    active: AtomicUsize,
    closed: AtomicBool,
    /// Last moment a stream started or finished; drives idle expiry.
    last_used: Mutex<Instant>,
    shutdown: CancellationToken,
    /// Set by the pool that owns this session (kept for diagnostics / future pool hints).
    pool: Mutex<Weak<SessionPool>>,
}

impl AnyTlsSession {
    /// Dials, performs the TLS handshake, authenticates and advertises the padding scheme.
    async fn open(
        tcp: tokio::net::TcpStream,
        password: &str,
        server_name: &str,
        insecure: bool,
        alpn: Vec<String>,
        timeout: Duration,
    ) -> io::Result<Arc<Self>> {
        let config = anovex_dns::tls_client::client_config(&TlsClientOptions {
            alpn,
            insecure,
            ..Default::default()
        })
        .map_err(|e| io::Error::other(format!("anytls TLS setup: {e}")))?;
        let connector = tokio_rustls::TlsConnector::from(config);
        let server_name = anovex_dns::tls_client::server_name(server_name)
            .map_err(|e| io::Error::other(format!("anytls SNI: {e}")))?;
        let mut tls = tokio::time::timeout(timeout, connector.connect(server_name, tcp))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "anytls TLS handshake timeout"))?
            .map_err(|e| io::Error::other(format!("anytls TLS: {e}")))?;

        // Authentication: sha256(password) | padding length | padding.
        let padding = PaddingState::shared(PaddingScheme::default_scheme());
        let padding_len = padding.lock().handshake_padding().min(u16::MAX as usize) as u16;
        let mut auth = password_hash(password).to_vec();
        auth.extend_from_slice(&padding_len.to_be_bytes());
        let mut random_padding = vec![0u8; padding_len as usize];
        rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut random_padding);
        auth.extend_from_slice(&random_padding);
        tls.write_all(&auth).await?;

        let settings = Frame {
            command: CMD_SETTINGS,
            stream_id: 0,
            data: settings_payload(&padding.lock().scheme.clone()),
        };
        tls.write_all(&settings.encode()).await?;
        tls.flush().await?;

        let (read_half, write_half) = tokio::io::split(tls);
        let (frame_tx, frame_rx) = mpsc::channel::<Frame>(256);
        let writer_padding = Arc::clone(&padding);
        tokio::spawn(async move {
            writer_task(write_half, frame_rx, writer_padding).await;
        });

        let session = Arc::new(Self {
            frames: Mutex::new(Some(frame_tx)),
            pending: Mutex::new(HashMap::new()),
            buffered: AtomicUsize::new(0),
            next_id: AtomicU32::new(1),
            active: AtomicUsize::new(0),
            closed: AtomicBool::new(false),
            last_used: Mutex::new(Instant::now()),
            shutdown: CancellationToken::new(),
            pool: Mutex::new(Weak::new()),
        });
        tokio::spawn(Self::read_loop(
            Arc::clone(&session),
            read_half,
            Arc::clone(&padding),
        ));
        Ok(session)
    }

    fn attach_pool(&self, pool: &Arc<SessionPool>) {
        *self.pool.lock() = Arc::downgrade(pool);
    }

    fn sender(&self) -> io::Result<mpsc::Sender<Frame>> {
        self.frames
            .lock()
            .clone()
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotConnected, "anytls session closed"))
    }

    fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    fn is_idle(&self) -> bool {
        self.active.load(Ordering::Acquire) == 0
    }

    fn touch(&self) {
        *self.last_used.lock() = Instant::now();
    }

    /// An idle session that has not been used for `timeout` is closed instead of kept forever.
    fn is_expired(&self, timeout: Duration) -> bool {
        self.is_idle() && self.last_used.lock().elapsed() > timeout
    }

    /// Closes the TLS connection: drops the writer channel (ending the writer task, which shuts the
    /// write half down) and cancels the reader.
    pub fn close(&self) {
        self.closed.store(true, Ordering::Release);
        let tx = self.frames.lock().take();
        drop(tx);
        self.shutdown.cancel();
    }

    async fn read_loop<R>(session: Arc<Self>, mut reader: R, padding: Arc<Mutex<PaddingState>>)
    where
        R: AsyncReadExt + Unpin,
    {
        loop {
            let frame = tokio::select! {
                _ = session.shutdown.cancelled() => break,
                frame = read_frame(&mut reader) => match frame {
                    Ok(frame) => frame,
                    Err(_) => break,
                },
            };
            let id = frame.stream_id;
            match frame.command {
                CMD_UPDATE_PADDING => {
                    let raw = String::from_utf8_lossy(&frame.data).into_owned();
                    if !padding.lock().update_scheme(&raw) {
                        tracing::debug!("anytls: server sent an unparsable padding scheme");
                    }
                }
                CMD_SYNACK => {
                    let entry = session.pending.lock().get(&id).cloned();
                    if let Some(entry) = entry {
                        let result = if frame.data.is_empty() {
                            Ok(())
                        } else {
                            Err(String::from_utf8_lossy(&frame.data).into_owned())
                        };
                        let _ = entry.tx.send(StreamEvent::SynAck(result));
                    }
                }
                CMD_PSH => {
                    let entry = session.pending.lock().get(&id).cloned();
                    if let Some(entry) = entry {
                        // Nothing here blocks: the frame is queued against the stream's own budget.
                        // An over-budget stream is failed alone, leaving other streams untouched.
                        if !session.reserve_buffer(&entry, frame.data.len()) {
                            tracing::debug!(%id, "anytls: stream over buffer budget, failing it");
                            session.fail_stream(id, &entry).await;
                            continue;
                        }
                        if entry.tx.send(StreamEvent::Data(frame.data)).is_err() {
                            session.fail_stream(id, &entry).await;
                        }
                    }
                }
                CMD_FIN => {
                    let entry = session.pending.lock().remove(&id);
                    if let Some(entry) = entry {
                        let _ = entry.tx.send(StreamEvent::Fin);
                    }
                }
                CMD_HEART_REQUEST => {
                    if let Ok(frames) = session.sender() {
                        let _ = frames.send(heart_response(id)).await;
                    }
                }
                CMD_ALERT => {
                    let reason = String::from_utf8_lossy(&frame.data).into_owned();
                    tracing::debug!(%reason, "anytls: server sent an alert");
                    break;
                }
                _ => {}
            }
        }

        session.closed.store(true, Ordering::Release);
        session.shutdown.cancel();
        let tx = session.frames.lock().take();
        drop(tx);
        let pending = std::mem::take(&mut *session.pending.lock());
        for (_, entry) in pending {
            entry.cancel.cancel();
            session.charge_back(&entry);
            let _ = entry.tx.send(StreamEvent::Closed);
        }
    }

    /// Reserves `len` bytes against the stream and session budgets. Returns `false` when the frame
    /// would overflow either budget.
    fn reserve_buffer(&self, entry: &Arc<PendingStream>, len: usize) -> bool {
        if entry.buffered.load(Ordering::Acquire) + len > MAX_STREAM_BUFFER {
            return false;
        }
        let total = self.buffered.fetch_add(len, Ordering::AcqRel) + len;
        if total > MAX_SESSION_BUFFER {
            self.buffered.fetch_sub(len, Ordering::AcqRel);
            return false;
        }
        entry.buffered.fetch_add(len, Ordering::AcqRel);
        true
    }

    /// Releases bytes that were actually written to the local end. Saturating because a failed
    /// stream may have been charged back already.
    fn release_buffer(&self, entry: &Arc<PendingStream>, len: usize) {
        let previous = entry.buffered.load(Ordering::Acquire);
        let released = previous.min(len);
        entry
            .buffered
            .try_update(Ordering::AcqRel, Ordering::Acquire, |value| {
                Some(value.saturating_sub(released))
            })
            .ok();
        if released > 0 {
            self.buffered
                .try_update(Ordering::AcqRel, Ordering::Acquire, |value| {
                    Some(value.saturating_sub(released))
                })
                .ok();
        }
    }

    /// Drops whatever this stream still had queued (stream failed, or session closing).
    fn charge_back(&self, entry: &Arc<PendingStream>) {
        let remaining = entry.buffered.swap(0, Ordering::AcqRel);
        if remaining > 0 {
            self.buffered
                .try_update(Ordering::AcqRel, Ordering::Acquire, |value| {
                    Some(value.saturating_sub(remaining))
                })
                .ok();
        }
    }

    /// Fails one stream locally: tells the server to stop sending, unblocks its writer and lets the
    /// caller observe an end-of-stream instead of a hang. The session stays usable.
    async fn fail_stream(&self, id: u32, entry: &Arc<PendingStream>) {
        self.pending.lock().remove(&id);
        if let Ok(frames) = self.sender() {
            let _ = frames.send(fin(id)).await;
        }
        entry.cancel.cancel();
        self.charge_back(entry);
        let _ = entry.tx.send(StreamEvent::Closed);
    }

    /// Opens one stream toward `target` and waits for the server's SYNACK.
    async fn connect_stream(
        self: &Arc<Self>,
        target: &SocksAddr,
        timeout: Duration,
    ) -> io::Result<tokio::io::DuplexStream> {
        if self.is_closed() {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "anytls session closed",
            ));
        }
        let frames = self.sender()?;
        let id = self.next_id.fetch_add(1, Ordering::Relaxed).max(1);
        let (tx, mut rx) = mpsc::unbounded_channel::<StreamEvent>();
        let entry = Arc::new(PendingStream {
            tx,
            buffered: AtomicUsize::new(0),
            cancel: CancellationToken::new(),
        });
        {
            let mut pending = self.pending.lock();
            if pending.len() >= MAX_STREAMS {
                return Err(io::Error::other(format!(
                    "anytls session already carries {MAX_STREAMS} streams"
                )));
            }
            pending.insert(id, Arc::clone(&entry));
        }
        self.active.fetch_add(1, Ordering::AcqRel);
        self.touch();

        let syn = Frame {
            command: CMD_SYN,
            stream_id: id,
            data: Bytes::from(crate::shadow::encode_target(target)),
        };
        if frames.send(syn).await.is_err() {
            self.pending.lock().remove(&id);
            self.active.fetch_sub(1, Ordering::AcqRel);
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "anytls session writer closed",
            ));
        }

        let ack = tokio::time::timeout(timeout, async {
            loop {
                match rx.recv().await {
                    Some(StreamEvent::SynAck(result)) => return result,
                    Some(StreamEvent::Data(_)) => continue,
                    Some(StreamEvent::Fin) | Some(StreamEvent::Closed) | None => {
                        return Err("anytls session closed before SYNACK".to_string())
                    }
                }
            }
        })
        .await;
        let failure = match ack {
            Ok(Ok(())) => None,
            Ok(Err(message)) => Some(io::Error::new(
                io::ErrorKind::ConnectionRefused,
                format!("anytls server rejected stream: {message}"),
            )),
            Err(_) => Some(io::Error::new(
                io::ErrorKind::TimedOut,
                "anytls SYNACK timeout",
            )),
        };
        if let Some(error) = failure {
            // Tell the server this stream is gone; the FIN also evicts our pending entry.
            let _ = frames.send(fin(id)).await;
            self.pending.lock().remove(&id);
            self.active.fetch_sub(1, Ordering::AcqRel);
            return Err(error);
        }

        let guard = Arc::new(StreamGuard::new(Arc::clone(self)));
        let (local, bridge) = tokio::io::duplex(64 * 1024);
        let (mut bridge_read, mut bridge_write) = tokio::io::split(bridge);

        let up_guard = Arc::clone(&guard);
        let uplink = frames.clone();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 16 * 1024];
            loop {
                match bridge_read.read(&mut buf).await {
                    Ok(0) => break,
                    Ok(n) => {
                        let frame = psh(id, Bytes::copy_from_slice(&buf[..n]));
                        if uplink.send(frame).await.is_err() {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
            let _ = uplink.send(fin(id)).await;
            up_guard.mark(UP_DONE);
        });

        let down_guard = Arc::clone(&guard);
        let down_entry = Arc::clone(&entry);
        let down_session = Arc::clone(self);
        tokio::spawn(async move {
            loop {
                let event = tokio::select! {
                    _ = down_entry.cancel.cancelled() => break,
                    event = rx.recv() => event,
                };
                match event {
                    Some(StreamEvent::Data(data)) => {
                        let len = data.len();
                        // A consumer that stops reading must not park this task forever: the
                        // stream's cancel token fires when its budget overflows.
                        let written = tokio::select! {
                            _ = down_entry.cancel.cancelled() => break,
                            written = bridge_write.write_all(&data) => written,
                        };
                        if written.is_err() {
                            break;
                        }
                        down_session.release_buffer(&down_entry, len);
                    }
                    Some(StreamEvent::Fin) | Some(StreamEvent::Closed) | None => break,
                    Some(StreamEvent::SynAck(_)) => {}
                }
            }
            down_session.pending.lock().remove(&id);
            down_session.charge_back(&down_entry);
            let _ = bridge_write.shutdown().await;
            down_guard.mark(DOWN_DONE);
        });

        Ok(local)
    }

    /// Accounts for one finished stream. Sessions stay pooled while they carry other streams, so
    /// this only refreshes the idle clock; the sweeper retires them once they are unused.
    fn finish_stream(self: &Arc<Self>) {
        let became_idle = self.active.fetch_sub(1, Ordering::AcqRel) == 1;
        if !became_idle {
            return;
        }
        self.touch();
    }
}

/// Tracks when both directions of one stream ended so the session is returned to the pool once.
struct StreamGuard {
    session: Arc<AnyTlsSession>,
    done: std::sync::atomic::AtomicU8,
}

impl StreamGuard {
    fn new(session: Arc<AnyTlsSession>) -> Self {
        Self {
            session,
            done: std::sync::atomic::AtomicU8::new(0),
        }
    }

    fn mark(&self, bit: u8) {
        let previous = self.done.fetch_or(bit, Ordering::AcqRel);
        if (previous | bit) == (UP_DONE | DOWN_DONE) && previous != (UP_DONE | DOWN_DONE) {
            self.session.finish_stream();
        }
    }
}

/// Session pool. One pool belongs to exactly one outbound (server + credentials + TLS settings),
/// so reuse can never cross configurations.
///
/// Sessions are pooled while they are still in use: a new stream joins the newest healthy session
/// (that is what makes the multiplexing pay off under concurrency), and the sweeper retires
/// sessions once they have been idle for `IDLE_SESSION_TIMEOUT`.
pub struct SessionPool {
    sessions: Mutex<Vec<Arc<AnyTlsSession>>>,
    /// Serialises first-session creation so a burst of connects shares one TLS handshake.
    creation: tokio::sync::Mutex<()>,
    reaper: AtomicBool,
}

impl SessionPool {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            sessions: Mutex::new(Vec::new()),
            creation: tokio::sync::Mutex::new(()),
            reaper: AtomicBool::new(false),
        })
    }

    /// Starts the idle sweeper once, on first use (a Tokio runtime is guaranteed by then).
    fn ensure_reaper(self: &Arc<Self>) {
        if self.reaper.swap(true, Ordering::AcqRel) {
            return;
        }
        let weak = Arc::downgrade(self);
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(IDLE_SESSION_CHECK_INTERVAL).await;
                let Some(pool) = weak.upgrade() else { break };
                pool.sweep();
            }
        });
    }

    fn sweep(&self) {
        let mut sessions = self.sessions.lock();
        sessions.retain(|session| {
            if session.is_closed() || session.is_expired(IDLE_SESSION_TIMEOUT) {
                session.close();
                false
            } else {
                true
            }
        });
        // Honour the cap by retiring idle sessions, never by killing one that still carries
        // streams.
        while sessions.len() > MAX_SESSIONS {
            match sessions.iter().position(|session| session.is_idle()) {
                Some(index) => {
                    let victim = sessions.remove(index);
                    victim.close();
                }
                None => break,
            }
        }
    }

    /// Newest healthy, non-expired session, or `None` when a handshake is needed.
    fn acquire(&self) -> Option<Arc<AnyTlsSession>> {
        let mut sessions = self.sessions.lock();
        sessions.retain(|session| !session.is_closed());
        sessions
            .iter()
            .rev()
            .find(|session| !session.is_expired(IDLE_SESSION_TIMEOUT))
            .cloned()
    }

    fn track(&self, session: Arc<AnyTlsSession>) {
        let mut sessions = self.sessions.lock();
        sessions.retain(|existing| !existing.is_closed());
        sessions.push(session);
        while sessions.len() > MAX_SESSIONS {
            match sessions.iter().position(|existing| existing.is_idle()) {
                Some(index) => {
                    let victim = sessions.remove(index);
                    victim.close();
                }
                None => break,
            }
        }
    }

    /// Removes a session that failed mid-handshake so the next connect does not retry it.
    fn forget(&self, session: &Arc<AnyTlsSession>) {
        self.sessions
            .lock()
            .retain(|existing| !Arc::ptr_eq(existing, session));
    }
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
    pool: Arc<SessionPool>,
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
            timeout,
            dialer: DirectDialer::new("anytls-out", timeout),
            pool: SessionPool::new(),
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

    async fn open_session(&self) -> Result<Arc<AnyTlsSession>, OutboundError> {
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
        let session = AnyTlsSession::open(
            stream,
            &self.password,
            &name,
            self.insecure,
            self.alpn.clone(),
            self.timeout,
        )
        .await
        .map_err(OutboundError::Io)?;
        session.attach_pool(&self.pool);
        Ok(session)
    }

    /// Returns a session to carry one more stream. Reuse prefers the newest healthy session even
    /// when it is busy (that is the multiplexing win); first-time creation is serialised so a
    /// burst of connects shares a single TLS handshake.
    async fn session_for(&self, allow_reuse: bool) -> Result<Arc<AnyTlsSession>, OutboundError> {
        if allow_reuse {
            if let Some(session) = self.pool.acquire() {
                return Ok(session);
            }
        }
        let _creating = self.pool.creation.lock().await;
        if allow_reuse {
            if let Some(session) = self.pool.acquire() {
                return Ok(session);
            }
        }
        let session = self.open_session().await?;
        self.pool.track(Arc::clone(&session));
        Ok(session)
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
        self.pool.ensure_reaper();

        // A pooled session can die between `acquire` and the SYN write (server restart, idle
        // timeout on the peer). Retry once with a fresh session instead of failing the request.
        let mut last_error: Option<OutboundError> = None;
        for attempt in 0..2 {
            let session = self.session_for(attempt == 0).await?;
            match session.connect_stream(&socks_target, self.timeout).await {
                Ok(stream) => return Ok(Box::new(stream)),
                Err(error) => {
                    self.pool.forget(&session);
                    session.close();
                    last_error = Some(OutboundError::Io(error));
                }
            }
        }
        Err(last_error
            .unwrap_or_else(|| OutboundError::Io(io::Error::other("anytls connect failed"))))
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
    // Knowledge of this hash *is* the credential, so the comparison must not leak how many
    // leading bytes matched; `!=` on arrays short-circuits.
    if !bool::from(hash.ct_eq(&expected)) {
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
