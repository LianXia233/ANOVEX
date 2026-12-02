//! Probe request/result data model.

use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::Serialize;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub enum Target {
    /// Domain name, resolved through the DNS engine before connecting.
    Host(String),
    /// Literal address, no DNS involved.
    Ip(IpAddr),
    /// Full socket address (host:port already resolved).
    Socket(SocketAddr),
}

impl Target {
    pub fn host(host: impl Into<String>) -> Self {
        Target::Host(host.into())
    }

    pub fn display(&self) -> String {
        match self {
            Target::Host(h) => h.clone(),
            Target::Ip(ip) => ip.to_string(),
            Target::Socket(s) => s.to_string(),
        }
    }
}

impl fmt::Display for Target {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.display())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Check {
    Dns,
    Tcp,
    Tls,
    Http,
    Icmp,
    /// HTTP download + upload throughput measurement (bytes/sec).
    Throughput,
}

impl Check {
    pub fn as_str(self) -> &'static str {
        match self {
            Check::Dns => "dns",
            Check::Tcp => "tcp",
            Check::Tls => "tls",
            Check::Http => "http",
            Check::Icmp => "icmp",
            Check::Throughput => "throughput",
        }
    }
}

#[derive(Debug, Clone)]
pub struct ProbeRequest {
    pub target: Target,
    /// Port to connect to. Defaults to 443 when TLS/HTTP checks are requested, 80 otherwise.
    pub port: Option<u16>,
    pub checks: Vec<Check>,
    pub timeout: Option<Duration>,
    /// Number of consecutive attempts. More than one enables packet loss/jitter statistics.
    pub samples: usize,
    /// Interval between samples.
    pub sample_interval: Duration,
    /// HTTP path, defaults to `/`.
    pub http_path: Option<String>,
    /// TLS server name override (SNI).
    pub sni: Option<String>,
    /// Skip certificate verification (lab use only).
    pub insecure: bool,
    /// Expected HTTP status code; defaults to any 2xx/3xx.
    pub expect_status: Option<u16>,
    /// Read at most this many body bytes (throughput measurement).
    pub payload_bytes: Option<usize>,
    /// Number of bytes to POST for upload throughput measurement.
    pub upload_bytes: Option<usize>,
    /// Lower value runs earlier in the priority queue.
    pub priority: u8,
}

impl ProbeRequest {
    pub fn new(target: Target) -> Self {
        Self {
            target,
            port: None,
            checks: vec![Check::Dns, Check::Tcp],
            timeout: None,
            samples: 1,
            sample_interval: Duration::from_millis(100),
            http_path: None,
            sni: None,
            insecure: false,
            expect_status: None,
            payload_bytes: None,
            upload_bytes: None,
            priority: 5,
        }
    }

    pub fn tls(mut self) -> Self {
        self.checks = vec![Check::Dns, Check::Tcp, Check::Tls];
        self.port = self.port.or(Some(443));
        self
    }

    pub fn https(mut self) -> Self {
        self.checks = vec![Check::Dns, Check::Tcp, Check::Tls, Check::Http];
        self.port = self.port.or(Some(443));
        self
    }

    pub fn http(mut self) -> Self {
        self.checks = vec![Check::Dns, Check::Tcp, Check::Http];
        self.port = self.port.or(Some(80));
        self
    }

    pub fn port(mut self, port: u16) -> Self {
        self.port = Some(port);
        self
    }

    pub fn with_checks(mut self, checks: Vec<Check>) -> Self {
        self.checks = checks;
        self
    }

    pub fn samples(mut self, samples: usize) -> Self {
        self.samples = samples.max(1);
        self
    }

    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout = Some(timeout);
        self
    }

    pub fn http_path(mut self, path: impl Into<String>) -> Self {
        self.http_path = Some(path.into());
        self
    }

    pub fn sni(mut self, sni: impl Into<String>) -> Self {
        self.sni = Some(sni.into());
        self
    }

    pub fn expected_status(mut self, status: u16) -> Self {
        self.expect_status = Some(status);
        self
    }

    pub fn payload_bytes(mut self, bytes: usize) -> Self {
        self.payload_bytes = Some(bytes);
        self
    }

    pub fn upload_bytes(mut self, bytes: usize) -> Self {
        self.upload_bytes = Some(bytes);
        self
    }

    /// Enables download + upload throughput measurement over HTTP(S). `download` is the number
    /// of body bytes to read; `upload` is the number of bytes to POST.
    pub fn throughput(mut self, download: usize, upload: usize) -> Self {
        self.checks = vec![Check::Dns, Check::Tcp, Check::Http, Check::Throughput];
        if !self.port.is_some() {
            self.port = Some(80);
        }
        self.payload_bytes = Some(download);
        self.upload_bytes = Some(upload);
        self
    }

    pub fn has(&self, check: Check) -> bool {
        self.checks.contains(&check)
    }

    pub fn effective_port(&self) -> u16 {
        self.port.unwrap_or_else(|| {
            if self.has(Check::Tls) || self.has(Check::Http) && !self.has(Check::Icmp) {
                443
            } else {
                80
            }
        })
    }

    pub fn protocol_label(&self) -> &'static str {
        if self.has(Check::Throughput) {
            "throughput"
        } else if self.has(Check::Tls) {
            "tls"
        } else if self.has(Check::Http) {
            "http"
        } else if self.has(Check::Tcp) {
            "tcp"
        } else if self.has(Check::Dns) {
            "dns"
        } else {
            "icmp"
        }
    }

    /// Stable key used to coalesce identical concurrent probes.
    pub fn dedupe_key(&self) -> String {
        format!(
            "{}|{}|{}|{}|{}|{}|{}|{}|{}|{}",
            self.target.display(),
            self.effective_port(),
            self.checks
                .iter()
                .map(|c| c.as_str())
                .collect::<Vec<_>>()
                .join(","),
            self.samples,
            self.insecure,
            self.sni.clone().unwrap_or_default(),
            self.http_path.clone().unwrap_or_default(),
            self.expect_status.unwrap_or(0),
            self.payload_bytes.unwrap_or(0),
            self.upload_bytes.unwrap_or(0),
        )
    }
}

#[derive(Debug, Clone, Copy, Default, Serialize)]
pub struct StageTimings {
    pub dns_ms: Option<f64>,
    pub tcp_ms: Option<f64>,
    pub tls_ms: Option<f64>,
    pub ttfb_ms: Option<f64>,
    /// Time spent transferring the HTTP body (after headers). Feeds throughput calculation.
    pub transfer_ms: Option<f64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SampleStatus {
    Success,
    Failure,
    Timeout,
}

#[derive(Debug, Clone, Serialize)]
pub struct Sample {
    pub total_ms: f64,
    pub status: SampleStatus,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ProbeReport {
    pub target: String,
    pub protocol: String,
    pub port: u16,
    pub resolved_ip: Option<IpAddr>,
    pub address_family: Option<&'static str>,
    /// Stage timings of the fastest successful sample.
    pub timings: StageTimings,
    pub total_ms: Option<f64>,
    pub status_code: Option<u16>,
    pub success: bool,
    pub packet_loss: f64,
    pub jitter_ms: Option<f64>,
    pub p50_ms: Option<f64>,
    pub p95_ms: Option<f64>,
    pub samples: Vec<Sample>,
    /// HTTP download throughput in bytes/sec (from the fastest successful attempt).
    pub download_bps: Option<f64>,
    /// HTTP upload throughput in bytes/sec (from the fastest successful attempt).
    pub upload_bps: Option<f64>,
    pub error: Option<String>,
    pub timestamp_ms: u64,
}

impl ProbeReport {
    pub fn new(req: &ProbeRequest) -> Self {
        Self {
            target: req.target.display(),
            protocol: req.protocol_label().to_string(),
            port: req.effective_port(),
            resolved_ip: None,
            address_family: None,
            timings: StageTimings::default(),
            total_ms: None,
            status_code: None,
            success: false,
            packet_loss: 0.0,
            jitter_ms: None,
            p50_ms: None,
            p95_ms: None,
            samples: Vec::new(),
            download_bps: None,
            upload_bps: None,
            error: None,
            timestamp_ms: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_millis() as u64)
                .unwrap_or_default(),
        }
    }

    /// Fills success rate, jitter, p50/p95 from the collected samples.
    pub fn finalize(&mut self) {
        let total = self.samples.len();
        if total == 0 {
            return;
        }
        let failures = self
            .samples
            .iter()
            .filter(|s| s.status != SampleStatus::Success)
            .count();
        self.packet_loss = failures as f64 / total as f64 * 100.0;
        self.success = failures < total;

        let mut rtts: Vec<f64> = self
            .samples
            .iter()
            .filter(|s| s.status == SampleStatus::Success)
            .map(|s| s.total_ms)
            .collect();
        if rtts.is_empty() {
            return;
        }
        rtts.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
        self.p50_ms = Some(percentile(&rtts, 50.0));
        self.p95_ms = Some(percentile(&rtts, 95.0));
        if rtts.len() > 1 {
            let diffs: Vec<f64> = rtts.windows(2).map(|w| (w[1] - w[0]).abs()).collect();
            self.jitter_ms = Some(diffs.iter().sum::<f64>() / diffs.len() as f64);
        } else {
            self.jitter_ms = Some(0.0);
        }
    }
}

fn percentile(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let rank = (p / 100.0) * (sorted.len() as f64 - 1.0);
    let low = rank.floor() as usize;
    let high = rank.ceil() as usize;
    if low == high {
        sorted[low]
    } else {
        let weight = rank - low as f64;
        sorted[low] * (1.0 - weight) + sorted[high] * weight
    }
}

#[derive(Debug, thiserror::Error)]
pub enum ProbeError {
    #[error("invalid target: {0}")]
    InvalidTarget(String),
    #[error("dns resolution failed: {0}")]
    Resolve(String),
    #[error("probe timed out after {0:?}")]
    Timeout(Duration),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("tls error: {0}")]
    Tls(String),
    #[error("http error: {0}")]
    Http(String),
    #[error("icmp unavailable: {0}")]
    Icmp(String),
    #[error("probe cancelled")]
    Cancelled,
}
