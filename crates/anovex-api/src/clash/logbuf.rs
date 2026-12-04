//! In-process log ring buffer backing the WebUI log page and WebSocket log stream.
//!
//! The runtime installs a tracing layer that forwards every event here; the Clash API turns the
//! buffer into the bare array the ANOVEX WebUI expects (`[{time, level, message}]`).

use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};

use serde_json::{json, Value};

pub const CAPACITY: usize = 4000;

#[derive(Debug, Clone)]
pub struct LogLine {
    pub seq: u64,
    pub time: u64,
    pub level: String,
    pub message: String,
    pub target: String,
}

static BUFFER: OnceLock<Mutex<VecDeque<LogLine>>> = OnceLock::new();
static SEQUENCE: AtomicU64 = AtomicU64::new(1);

fn buffer() -> &'static Mutex<VecDeque<LogLine>> {
    BUFFER.get_or_init(|| Mutex::new(VecDeque::with_capacity(CAPACITY)))
}

/// Appends one event. Called from the tracing layer on every emitted record.
pub fn record(level: &str, target: &str, message: String) {
    let time = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or_default();
    let level = match level.to_ascii_lowercase().as_str() {
        "warn" => "warning".to_string(),
        other => other.to_string(),
    };
    let seq = SEQUENCE.fetch_add(1, Ordering::Relaxed);
    let mut buf = buffer().lock().unwrap_or_else(|e| e.into_inner());
    if buf.len() >= CAPACITY {
        buf.pop_front();
    }
    buf.push_back(LogLine {
        seq,
        time,
        level,
        message,
        target: target.to_string(),
    });
}

fn line_json(line: &LogLine) -> Value {
    json!({
        "seq": line.seq,
        "time": line.time,
        "level": line.level,
        "message": line.message,
        "target": line.target,
    })
}

/// Latest `limit` lines in chronological order, as the WebUI expects.
pub fn snapshot(limit: usize) -> Value {
    let buf = buffer().lock().unwrap_or_else(|e| e.into_inner());
    let take = limit.min(buf.len());
    Value::Array(buf.iter().skip(buf.len() - take).map(line_json).collect())
}

/// Lines with `seq > after`, plus the highest seq observed (0 when nothing matched).
pub fn since_seq(after: u64, limit: usize) -> (Vec<Value>, u64) {
    let buf = buffer().lock().unwrap_or_else(|e| e.into_inner());
    let mut lines: Vec<&LogLine> = buf.iter().filter(|line| line.seq > after).collect();
    if lines.len() > limit {
        lines.drain(..lines.len() - limit);
    }
    let last = lines.last().map(|line| line.seq).unwrap_or(after);
    (lines.into_iter().map(line_json).collect(), last)
}

pub fn total() -> usize {
    buffer().lock().map(|b| b.len()).unwrap_or(0)
}

pub fn clear() {
    if let Ok(mut buf) = buffer().lock() {
        buf.clear();
    }
}

pub fn raw_text() -> String {
    let buf = buffer().lock().unwrap_or_else(|e| e.into_inner());
    let mut out = String::with_capacity(buf.len() * 96);
    for line in buf.iter() {
        out.push_str(&format!(
            "[{}] [{}] [{}] {}\n",
            line.time, line.level, line.target, line.message
        ));
    }
    out
}
