//! One probe attempt: resolve → connect → handshake → request, with per-stage timing.

use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use anovex_common::net::dial_tcp;
use anovex_dns::router::{DnsQueryMeta, Strategy};

use crate::task::{Check, ProbeError, ProbeRequest, StageTimings, Target};
use crate::ProbeEngine;

#[derive(Debug, Clone)]
pub struct Attempt {
    pub timings: StageTimings,
    pub status_code: Option<u16>,
    pub success: bool,
    pub error: Option<String>,
    pub resolved_ip: Option<IpAddr>,
    pub family: Option<&'static str>,
    pub total: Duration,
    pub download_bps: Option<f64>,
    pub upload_bps: Option<f64>,
}

impl Attempt {
    fn failure(err: impl ToString, elapsed: Duration) -> Self {
        Self {
            timings: StageTimings::default(),
            status_code: None,
            success: false,
            error: Some(err.to_string()),
            resolved_ip: None,
            family: None,
            total: elapsed,
            download_bps: None,
            upload_bps: None,
        }
    }
}

/// Runs a single attempt of `req`. Never panics: every error becomes a failed attempt.
pub async fn run_once(engine: &ProbeEngine, req: &ProbeRequest, seq: u16) -> Attempt {
    let started = Instant::now();
    let timeout = req.timeout.unwrap_or(engine.config().timeout);
    let deadline = tokio::time::Instant::now() + timeout;

    if req.checks.contains(&Check::Icmp) {
        return run_icmp(engine, req, seq, started, timeout).await;
    }

    let (ips, dns_ms) = match resolve(engine, req).await {
        Ok(v) => v,
        Err(e) => return Attempt::failure(e, started.elapsed()),
    };
    if ips.is_empty() {
        return Attempt::failure("no address resolved", started.elapsed());
    }

    let port = req.effective_port();
    let mut last_error = None;
    for ip in ips {
        let addr = SocketAddr::new(ip, port);
        let family = if ip.is_ipv4() { "ipv4" } else { "ipv6" };

        let tcp_started = Instant::now();
        let connect = tokio::time::timeout_at(deadline, dial_tcp(addr, timeout, None)).await;
        let mut stream = match connect {
            Err(_) => {
                last_error = Some(ProbeError::Timeout(timeout));
                continue;
            }
            Ok(Err(e)) => {
                last_error = Some(ProbeError::Io(e));
                continue;
            }
            Ok(Ok(stream)) => stream,
        };
        let tcp_elapsed = tcp_started.elapsed();

        let mut timings = StageTimings {
            dns_ms,
            tcp_ms: Some(ms(tcp_elapsed)),
            ..Default::default()
        };
        if !req.has(Check::Tls) && !req.has(Check::Http) {
            return Attempt {
                timings,
                status_code: None,
                success: true,
                error: None,
                resolved_ip: Some(ip),
                family: Some(family),
                total: started.elapsed(),
                download_bps: None,
                upload_bps: None,
            };
        }

        if !req.has(Check::Tls) {
            if req.has(Check::Throughput) {
                match download_check(req, &mut stream, deadline).await {
                    Ok((outcome, download_bps)) => {
                        let upload_bps =
                            match upload_check(engine, req, addr, deadline, timeout, None).await {
                                Ok(v) => v,
                                Err(e) => {
                                    last_error = Some(e);
                                    continue;
                                }
                            };
                        let elapsed = started.elapsed();
                        timings.ttfb_ms = Some(ms(outcome.ttfb));
                        timings.transfer_ms = Some(ms(outcome.body_read));
                        return Attempt {
                            timings,
                            status_code: Some(outcome.status),
                            success: true,
                            error: None,
                            resolved_ip: Some(ip),
                            family: Some(family),
                            total: elapsed,
                            download_bps: Some(download_bps),
                            upload_bps: Some(upload_bps),
                        };
                    }
                    Err(e) => {
                        last_error = Some(e);
                        continue;
                    }
                }
            }
            match http_check(req, &mut stream, deadline).await {
                Ok(outcome) => {
                    let elapsed = started.elapsed();
                    timings.ttfb_ms = Some(ms(outcome.ttfb));
                    timings.transfer_ms = Some(ms(outcome.body_read));
                    return Attempt {
                        timings,
                        status_code: Some(outcome.status),
                        success: true,
                        error: None,
                        resolved_ip: Some(ip),
                        family: Some(family),
                        total: elapsed,
                        download_bps: None,
                        upload_bps: None,
                    };
                }
                Err(e) => {
                    last_error = Some(e);
                    continue;
                }
            }
        }

        {
            let server_name = req.sni.clone().unwrap_or_else(|| match &req.target {
                Target::Host(host) => host.clone(),
                _ => ip.to_string(),
            });
            let tls_started = Instant::now();
            let handshake = tokio::time::timeout_at(
                deadline,
                engine.tls().handshake(stream, &server_name, req.insecure),
            )
            .await;
            match handshake {
                Err(_) => {
                    last_error = Some(ProbeError::Timeout(timeout));
                    continue;
                }
                Ok(Err(e)) => {
                    last_error = Some(e);
                    continue;
                }
                Ok(Ok(mut tls_stream)) => {
                    timings.tls_ms = Some(ms(tls_started.elapsed()));
                    if req.has(Check::Throughput) {
                        match download_check(req, &mut tls_stream, deadline).await {
                            Ok((outcome, download_bps)) => {
                                let upload_bps = match upload_check(
                                    engine,
                                    req,
                                    addr,
                                    deadline,
                                    timeout,
                                    Some(&server_name),
                                )
                                .await
                                {
                                    Ok(v) => v,
                                    Err(e) => {
                                        last_error = Some(e);
                                        continue;
                                    }
                                };
                                timings.ttfb_ms = Some(ms(outcome.ttfb));
                                timings.transfer_ms = Some(ms(outcome.body_read));
                                let elapsed = started.elapsed();
                                return Attempt {
                                    timings,
                                    status_code: Some(outcome.status),
                                    success: true,
                                    error: None,
                                    resolved_ip: Some(ip),
                                    family: Some(family),
                                    total: elapsed.max(outcome.total),
                                    download_bps: Some(download_bps),
                                    upload_bps: Some(upload_bps),
                                };
                            }
                            Err(e) => {
                                last_error = Some(e);
                                continue;
                            }
                        }
                    }
                    match http_check(req, &mut tls_stream, deadline).await {
                        Ok(outcome) => {
                            timings.ttfb_ms = Some(ms(outcome.ttfb));
                            timings.transfer_ms = Some(ms(outcome.body_read));
                            let elapsed = started.elapsed();
                            return Attempt {
                                timings,
                                status_code: Some(outcome.status),
                                success: true,
                                error: None,
                                resolved_ip: Some(ip),
                                family: Some(family),
                                total: elapsed.max(outcome.total),
                                download_bps: None,
                                upload_bps: None,
                            };
                        }
                        Err(e) => {
                            if req.has(Check::Http) {
                                last_error = Some(e);
                                continue;
                            }
                            // A successful TLS handshake without an HTTP response is still a
                            // useful TLS probe result.
                            let elapsed = started.elapsed();
                            return Attempt {
                                timings,
                                status_code: None,
                                success: true,
                                error: None,
                                resolved_ip: Some(ip),
                                family: Some(family),
                                total: elapsed,
                                download_bps: None,
                                upload_bps: None,
                            };
                        }
                    }
                }
            }
        }
    }

    let mut attempt = Attempt::failure(
        last_error
            .map(|e| e.to_string())
            .unwrap_or_else(|| "all addresses failed".into()),
        started.elapsed(),
    );
    attempt.timings.dns_ms = dns_ms;
    attempt
}

async fn http_check<S>(
    req: &ProbeRequest,
    stream: &mut S,
    deadline: tokio::time::Instant,
) -> Result<crate::http::HttpOutcome, ProbeError>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    if !req.has(Check::Http) {
        return Err(ProbeError::Http("http check not requested".into()));
    }
    let path = req.http_path.clone().unwrap_or_else(|| "/".to_string());
    let host = match &req.target {
        Target::Host(h) => h.clone(),
        Target::Ip(ip) => ip.to_string(),
        Target::Socket(s) => s.ip().to_string(),
    };
    let max_body = req.payload_bytes.unwrap_or(16 * 1024);
    match tokio::time::timeout_at(
        deadline,
        crate::http::get(stream, &host, req.effective_port(), &path, max_body),
    )
    .await
    {
        Err(_) => Err(ProbeError::Http("http request timed out".into())),
        Ok(Ok(outcome)) => {
            if let Some(expected) = req.expect_status {
                if outcome.status != expected {
                    return Err(ProbeError::Http(format!(
                        "unexpected status {}, expected {expected}",
                        outcome.status
                    )));
                }
            } else if !(200..400).contains(&outcome.status) {
                return Err(ProbeError::Http(format!(
                    "unexpected status {}",
                    outcome.status
                )));
            }
            Ok(outcome)
        }
        Ok(Err(e)) => Err(e),
    }
}

/// Runs a throughput probe: GET download on `stream`, then POST upload on a fresh connection.
/// A separate connection is required because HTTP/1.1 servers typically close after the GET's
/// `Connection: close`; reusing the socket would fail with a broken pipe. Throughput is
/// bytes / transfer-seconds so connect and header latency are excluded.
async fn download_check<S>(
    req: &ProbeRequest,
    stream: &mut S,
    deadline: tokio::time::Instant,
) -> Result<(crate::http::HttpOutcome, f64), ProbeError>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let path = req.http_path.clone().unwrap_or_else(|| "/".to_string());
    let host = match &req.target {
        Target::Host(h) => h.clone(),
        Target::Ip(ip) => ip.to_string(),
        Target::Socket(s) => s.ip().to_string(),
    };
    let download = req.payload_bytes.unwrap_or(64 * 1024);
    let outcome = tokio::time::timeout_at(
        deadline,
        crate::http::get(stream, &host, req.effective_port(), &path, download),
    )
    .await
    .map_err(|_| ProbeError::Http("download timed out".into()))??;
    let bps = if outcome.body_read.as_secs_f64() > 0.0 {
        outcome.body_bytes as f64 / outcome.body_read.as_secs_f64()
    } else {
        0.0
    };
    Ok((outcome, bps))
}

/// POSTs `upload` bytes on a fresh connection (optionally TLS) and returns bytes/sec of payload
/// write time. `tls_name = Some(_)` triggers a TLS handshake with that SNI.
async fn upload_check(
    engine: &ProbeEngine,
    req: &ProbeRequest,
    addr: SocketAddr,
    deadline: tokio::time::Instant,
    timeout: Duration,
    tls_name: Option<&str>,
) -> Result<f64, ProbeError> {
    let upload = req.upload_bytes.unwrap_or(0);
    if upload == 0 {
        return Ok(0.0);
    }
    let path = req.http_path.clone().unwrap_or_else(|| "/".to_string());
    let host = match &req.target {
        Target::Host(h) => h.clone(),
        Target::Ip(ip) => ip.to_string(),
        Target::Socket(s) => s.ip().to_string(),
    };
    let tcp = tokio::time::timeout_at(deadline, dial_tcp(addr, timeout, None))
        .await
        .map_err(|_| ProbeError::Timeout(timeout))?
        .map_err(ProbeError::Io)?;
    let payload = vec![0x5Au8; upload];
    let outcome = if let Some(name) = tls_name {
        let tls =
            tokio::time::timeout_at(deadline, engine.tls().handshake(tcp, name, req.insecure))
                .await
                .map_err(|_| ProbeError::Timeout(timeout))??;
        let mut tls = tls;
        tokio::time::timeout_at(
            deadline,
            crate::http::post(&mut tls, &host, req.effective_port(), &path, &payload, 512),
        )
        .await
        .map_err(|_| ProbeError::Http("upload timed out".into()))??
    } else {
        let mut tcp = tcp;
        tokio::time::timeout_at(
            deadline,
            crate::http::post(&mut tcp, &host, req.effective_port(), &path, &payload, 512),
        )
        .await
        .map_err(|_| ProbeError::Http("upload timed out".into()))??
    };
    if outcome.upload_write.as_secs_f64() > 0.0 {
        Ok(upload as f64 / outcome.upload_write.as_secs_f64())
    } else {
        Ok(0.0)
    }
}

async fn run_icmp(
    engine: &ProbeEngine,
    req: &ProbeRequest,
    seq: u16,
    started: Instant,
    timeout: Duration,
) -> Attempt {
    let target_ip = match &req.target {
        Target::Ip(ip) => *ip,
        Target::Socket(s) => s.ip(),
        Target::Host(_host) => match resolve(engine, req).await {
            Ok((ips, _)) => match ips.first() {
                Some(ip) => *ip,
                None => return Attempt::failure("no address resolved", started.elapsed()),
            },
            Err(e) => return Attempt::failure(e, started.elapsed()),
        },
    };
    let ping = tokio::time::timeout(timeout, crate::icmp::ping(target_ip, timeout, seq)).await;
    match ping {
        Err(_) => Attempt::failure(ProbeError::Timeout(timeout), started.elapsed()),
        Ok(Err(e)) => Attempt::failure(e, started.elapsed()),
        Ok(Ok(outcome)) => Attempt {
            timings: StageTimings {
                dns_ms: None,
                tcp_ms: None,
                tls_ms: None,
                ttfb_ms: None,
                transfer_ms: None,
            },
            status_code: None,
            success: true,
            error: None,
            resolved_ip: Some(target_ip),
            family: Some(if target_ip.is_ipv4() { "ipv4" } else { "ipv6" }),
            download_bps: None,
            upload_bps: None,
            total: outcome.rtt,
        },
    }
}

/// Resolves the target. When a DNS engine is attached the resolution is routed through the
/// native engine (rules, cache, failover); otherwise the system resolver of the OS is used and
/// the resulting timing is flagged as a fallback by the caller's docs.
async fn resolve(
    engine: &ProbeEngine,
    req: &ProbeRequest,
) -> Result<(Vec<IpAddr>, Option<f64>), ProbeError> {
    match &req.target {
        Target::Ip(ip) => Ok((vec![*ip], None)),
        Target::Socket(addr) => Ok((vec![addr.ip()], None)),
        Target::Host(host) => {
            // A literal address is already resolved; asking the engine for "1.1.1.1" returns
            // NXDOMAIN and made every IP-literal TCP/ICMP probe look broken.
            if let Ok(ip) = host.parse::<IpAddr>() {
                return Ok((vec![ip], None));
            }
            if let Some(dns) = engine.dns_engine() {
                let started = Instant::now();
                let meta = DnsQueryMeta {
                    domain: Some(host),
                    ..Default::default()
                };
                let ips = dns
                    .resolve(host, Strategy::PreferIpv4, &meta)
                    .await
                    .map_err(|e| ProbeError::Resolve(e.to_string()))?;
                return Ok((ips, Some(ms(started.elapsed()))));
            }
            let started = Instant::now();
            let lookup = tokio::net::lookup_host(format!("{host}:{}", req.effective_port())).await;
            match lookup {
                Ok(iter) => {
                    let ips: Vec<IpAddr> = iter.map(|s| s.ip()).collect();
                    Ok((ips, Some(ms(started.elapsed()))))
                }
                Err(e) => Err(ProbeError::Resolve(e.to_string())),
            }
        }
    }
}

fn ms(d: Duration) -> f64 {
    d.as_secs_f64() * 1000.0
}
