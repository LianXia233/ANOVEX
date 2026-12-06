//! Probe engine: bounded concurrency, single-flight coalescing, retries, history and a
//! priority scheduler that never blocks a Tokio worker.

use std::cmp::Ordering;
use std::collections::{BinaryHeap, HashMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};
use std::sync::Arc;
use std::time::Duration;

use anovex_dns::engine::DnsEngine;
use futures::stream::{self, StreamExt};
use parking_lot::Mutex;
use serde::Serialize;
use tokio::sync::{broadcast, oneshot, Notify, Semaphore};
use tokio_util::sync::CancellationToken;

use crate::runner;
use crate::task::{ProbeError, ProbeReport, ProbeRequest, Sample, SampleStatus};
use crate::tls::TlsProbe;

#[derive(Debug, Clone)]
pub struct ProbeConfig {
    /// Maximum concurrently executing probes.
    pub concurrency: usize,
    /// Default per-attempt timeout.
    pub timeout: Duration,
    /// Default sample count when the request does not specify one.
    pub samples: usize,
    /// Interval between samples.
    pub sample_interval: Duration,
    /// How many reports to retain for statistics.
    pub history_capacity: usize,
    /// Maximum number of body bytes read during HTTP checks.
    pub max_body_bytes: usize,
    /// Retries for a failed attempt (sample-level, not address-level).
    pub retries: usize,
}

impl Default for ProbeConfig {
    fn default() -> Self {
        Self {
            concurrency: 16,
            timeout: Duration::from_secs(5),
            samples: 1,
            sample_interval: Duration::from_millis(100),
            history_capacity: 512,
            max_body_bytes: 64 * 1024,
            retries: 0,
        }
    }
}

#[derive(Debug, Default)]
pub struct ProbeCounters {
    pub started: AtomicU64,
    pub completed: AtomicU64,
    pub failed: AtomicU64,
    pub coalesced: AtomicU64,
    pub timed_out: AtomicU64,
}

#[derive(Debug, Clone, Serialize)]
pub struct ProbeStats {
    pub started: u64,
    pub completed: u64,
    pub failed: u64,
    pub coalesced: u64,
    pub timed_out: u64,
    pub success_rate: f64,
    pub avg_p50_ms: Option<f64>,
    pub avg_jitter_ms: Option<f64>,
    pub targets: usize,
}

/// Removes the single-flight entry a cancelled leader would otherwise leave behind, dropping
/// the last `broadcast::Sender` so parked followers resolve instead of hanging forever.
struct InflightGuard<'a> {
    engine: &'a ProbeEngine,
    key: String,
    armed: bool,
}

impl Drop for InflightGuard<'_> {
    fn drop(&mut self) {
        if self.armed {
            self.engine.inflight.lock().remove(&self.key);
        }
    }
}

pub struct ProbeEngine {
    config: ProbeConfig,
    sem: Arc<Semaphore>,
    dns: Mutex<Option<Arc<DnsEngine>>>,
    inflight: Mutex<HashMap<String, broadcast::Sender<Arc<ProbeReport>>>>,
    history: Mutex<VecDeque<Arc<ProbeReport>>>,
    tls: TlsProbe,
    counters: ProbeCounters,
}

impl std::fmt::Debug for ProbeEngine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProbeEngine")
            .field("config", &self.config)
            .field("dns_attached", &self.dns.lock().is_some())
            .finish_non_exhaustive()
    }
}

impl ProbeEngine {
    pub fn new(config: ProbeConfig) -> Result<Arc<Self>, ProbeError> {
        let tls = TlsProbe::new()?;
        Ok(Arc::new(Self {
            sem: Arc::new(Semaphore::new(config.concurrency.max(1))),
            config,
            dns: Mutex::new(None),
            inflight: Mutex::new(HashMap::new()),
            history: Mutex::new(VecDeque::new()),
            tls,
            counters: ProbeCounters::default(),
        }))
    }

    pub fn config(&self) -> &ProbeConfig {
        &self.config
    }

    pub fn tls(&self) -> &TlsProbe {
        &self.tls
    }

    pub fn dns_engine(&self) -> Option<Arc<DnsEngine>> {
        self.dns.lock().clone()
    }

    pub fn set_dns_engine(&self, dns: Arc<DnsEngine>) {
        *self.dns.lock() = Some(dns);
    }

    pub fn counters(&self) -> &ProbeCounters {
        &self.counters
    }

    /// Runs one probe request, coalescing identical concurrent requests.
    pub async fn run(&self, req: ProbeRequest) -> Result<Arc<ProbeReport>, ProbeError> {
        self.counters.started.fetch_add(1, AtomicOrdering::Relaxed);
        let key = req.dedupe_key();

        let wait = {
            let mut inflight = self.inflight.lock();
            if let Some(tx) = inflight.get(&key) {
                self.counters
                    .coalesced
                    .fetch_add(1, AtomicOrdering::Relaxed);
                Some(tx.subscribe())
            } else {
                let (tx, _rx) = broadcast::channel(8);
                inflight.insert(key.clone(), tx);
                None
            }
        };

        if let Some(mut rx) = wait {
            return match rx.recv().await {
                Ok(report) => Ok(report),
                Err(_) => Err(ProbeError::Cancelled),
            };
        }

        // We are the leader for `key`. The entry must not outlive this future: if it is dropped
        // at either await below (endpoint shutdown, a hot-reload `select!`, a client aborting a
        // WebUI probe) the stored Sender keeps every follower parked on `rx.recv()` forever,
        // and all later probes with the same dedupe key join that dead channel.
        let mut leader = InflightGuard {
            engine: self,
            key: key.clone(),
            armed: true,
        };

        let permit = self
            .sem
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| ProbeError::Cancelled)?;
        let result = self.execute(&req).await;
        drop(permit);

        let report = match result {
            Ok(report) => Arc::new(report),
            Err(e) => {
                // `leader`'s Drop removes the entry and drops the Sender, which wakes the
                // followers with `Cancelled`.
                self.counters.failed.fetch_add(1, AtomicOrdering::Relaxed);
                return Err(e);
            }
        };

        if let Some(tx) = self.inflight.lock().remove(&key) {
            let _ = tx.send(report.clone());
        }
        leader.armed = false;
        self.record(report.clone());
        Ok(report)
    }

    async fn execute(&self, req: &ProbeRequest) -> Result<ProbeReport, ProbeError> {
        let samples = if req.samples == 1 && self.config.samples > 1 {
            self.config.samples
        } else {
            req.samples.max(1)
        };
        let interval = if req.sample_interval.is_zero() {
            self.config.sample_interval
        } else {
            req.sample_interval
        };

        let mut report = ProbeReport::new(req);
        let mut best: Option<runner::Attempt> = None;
        let mut last_error: Option<String> = None;
        let mut timed_out = false;

        let mut attempts = 0usize;
        let max_attempts = samples + self.config.retries;

        while attempts < max_attempts {
            if attempts > 0 && !interval.is_zero() {
                tokio::time::sleep(interval).await;
            }
            attempts += 1;
            let attempt = runner::run_once(self, req, attempts as u16).await;
            let status = if attempt.success {
                SampleStatus::Success
            } else if attempt
                .error
                .as_deref()
                .map(|e| e.contains("timed out"))
                .unwrap_or(false)
            {
                timed_out = true;
                SampleStatus::Timeout
            } else {
                SampleStatus::Failure
            };
            report.samples.push(Sample {
                total_ms: attempt.total.as_secs_f64() * 1000.0,
                status,
                error: attempt.error.clone(),
            });
            if attempt.success {
                let better = best
                    .as_ref()
                    .map(|b| attempt.total < b.total)
                    .unwrap_or(true);
                if better {
                    best = Some(attempt);
                }
            } else {
                last_error = attempt.error.clone();
            }
        }

        match best {
            Some(attempt) => {
                report.timings = attempt.timings;
                report.status_code = attempt.status_code;
                report.resolved_ip = attempt.resolved_ip;
                report.address_family = attempt.family;
                report.total_ms = Some(attempt.total.as_secs_f64() * 1000.0);
                report.download_bps = attempt.download_bps;
                report.upload_bps = attempt.upload_bps;
                report.success = true;
            }
            None => {
                report.success = false;
                report.error = last_error;
                report.total_ms = report.samples.last().map(|s| s.total_ms);
            }
        }
        report.finalize();
        if timed_out {
            self.counters
                .timed_out
                .fetch_add(1, AtomicOrdering::Relaxed);
        }
        self.counters
            .completed
            .fetch_add(1, AtomicOrdering::Relaxed);
        if !report.success {
            self.counters.failed.fetch_add(1, AtomicOrdering::Relaxed);
        }
        Ok(report)
    }

    fn record(&self, report: Arc<ProbeReport>) {
        let mut history = self.history.lock();
        history.push_back(report);
        while history.len() > self.config.history_capacity.max(1) {
            history.pop_front();
        }
    }

    /// Runs many requests in parallel, bounded by the configured concurrency.
    ///
    /// Results are returned **in the same order as `requests`**. Callers pair reports back to
    /// their targets positionally (`UrlTestGroup::refresh` zips them), so `buffer_unordered`
    /// would attribute each latency sample to an arbitrary member and make urltest select the
    /// wrong proxy. `buffered` keeps the concurrency bound while preserving order.
    pub async fn run_many(
        &self,
        requests: Vec<ProbeRequest>,
    ) -> Vec<Result<Arc<ProbeReport>, ProbeError>> {
        let concurrency = self.config.concurrency.max(1);
        stream::iter(requests)
            .map(|req| async move { self.run(req).await })
            .buffered(concurrency)
            .collect()
            .await
    }

    pub fn history(&self, limit: usize) -> Vec<Arc<ProbeReport>> {
        let history = self.history.lock();
        let take = limit.min(history.len());
        history.iter().skip(history.len() - take).cloned().collect()
    }

    pub fn last_report(&self) -> Option<Arc<ProbeReport>> {
        self.history.lock().back().cloned()
    }

    pub fn stats(&self) -> ProbeStats {
        let started = self.counters.started.load(AtomicOrdering::Relaxed);
        let completed = self.counters.completed.load(AtomicOrdering::Relaxed);
        let failed = self.counters.failed.load(AtomicOrdering::Relaxed);
        let coalesced = self.counters.coalesced.load(AtomicOrdering::Relaxed);
        let timed_out = self.counters.timed_out.load(AtomicOrdering::Relaxed);
        let history = self.history.lock();
        let mut p50 = Vec::new();
        let mut jitter = Vec::new();
        let mut targets = std::collections::HashSet::new();
        for report in history.iter() {
            targets.insert(report.target.clone());
            if let Some(v) = report.p50_ms {
                p50.push(v);
            }
            if let Some(v) = report.jitter_ms {
                jitter.push(v);
            }
        }
        let avg = |v: &[f64]| {
            if v.is_empty() {
                None
            } else {
                Some(v.iter().sum::<f64>() / v.len() as f64)
            }
        };
        ProbeStats {
            started,
            completed,
            failed,
            coalesced,
            timed_out,
            success_rate: if completed == 0 {
                0.0
            } else {
                (completed - failed.min(completed)) as f64 / completed as f64
            },
            avg_p50_ms: avg(&p50),
            avg_jitter_ms: avg(&jitter),
            targets: targets.len(),
        }
    }

    /// Periodically runs a fixed set of probes until `cancel` fires.
    pub fn spawn_periodic(
        self: &Arc<Self>,
        requests: Vec<ProbeRequest>,
        period: Duration,
        cancel: CancellationToken,
    ) -> tokio::task::JoinHandle<()> {
        let engine = Arc::clone(self);
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(period);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                tokio::select! {
                    _ = cancel.cancelled() => break,
                    _ = ticker.tick() => {
                        let results = engine.run_many(requests.clone()).await;
                        for result in results {
                            match result {
                                Ok(report) => tracing::debug!(target = %report.target, success = report.success, total_ms = ?report.total_ms, "periodic probe"),
                                Err(e) => tracing::debug!(error = %e, "periodic probe failed"),
                            }
                        }
                    }
                }
            }
        })
    }
}

struct Job {
    priority: u8,
    seq: u64,
    req: ProbeRequest,
    tx: oneshot::Sender<Result<Arc<ProbeReport>, ProbeError>>,
}

impl PartialEq for Job {
    fn eq(&self, other: &Self) -> bool {
        self.priority == other.priority && self.seq == other.seq
    }
}
impl Eq for Job {}
impl PartialOrd for Job {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}
impl Ord for Job {
    fn cmp(&self, other: &Self) -> Ordering {
        // BinaryHeap is a max-heap: invert so lower priority values run first.
        other
            .priority
            .cmp(&self.priority)
            .then_with(|| other.seq.cmp(&self.seq))
    }
}

struct QueueInner {
    heap: Mutex<BinaryHeap<Job>>,
    notify: Notify,
    seq: AtomicU64,
}

/// Priority queue with a fixed worker pool. Lower `priority` values run first; queued
/// requests survive bursts instead of spawning unbounded tasks.
pub struct ProbeQueue {
    engine: Arc<ProbeEngine>,
    inner: Arc<QueueInner>,
}

impl ProbeQueue {
    pub fn start(engine: Arc<ProbeEngine>, workers: usize) -> Arc<Self> {
        let inner = Arc::new(QueueInner {
            heap: Mutex::new(BinaryHeap::new()),
            notify: Notify::new(),
            seq: AtomicU64::new(0),
        });
        for idx in 0..workers.max(1) {
            let inner = Arc::clone(&inner);
            let engine = Arc::clone(&engine);
            tokio::spawn(async move {
                loop {
                    let job = {
                        let mut heap = inner.heap.lock();
                        it_pop(&mut heap)
                    };
                    let job = match job {
                        Some(job) => job,
                        None => {
                            inner.notify.notified().await;
                            continue;
                        }
                    };
                    let report = engine.run(job.req).await;
                    let _ = job.tx.send(report);
                    tracing::trace!(worker = idx, "probe worker finished a job");
                }
            });
        }
        Arc::new(Self { engine, inner })
    }

    pub fn engine(&self) -> &Arc<ProbeEngine> {
        &self.engine
    }

    pub fn pending(&self) -> usize {
        self.inner.heap.lock().len()
    }

    pub async fn submit(&self, req: ProbeRequest) -> Result<Arc<ProbeReport>, ProbeError> {
        let (tx, rx) = oneshot::channel();
        let seq = self.inner.seq.fetch_add(1, AtomicOrdering::Relaxed);
        {
            let mut heap = self.inner.heap.lock();
            heap.push(Job {
                priority: req.priority,
                seq,
                req,
                tx,
            });
        }
        self.inner.notify.notify_one();
        rx.await.map_err(|_| ProbeError::Cancelled)?
    }
}

// Split out so the lock guard is always dropped before awaiting.
fn it_pop(heap: &mut BinaryHeap<Job>) -> Option<Job> {
    heap.pop()
}
