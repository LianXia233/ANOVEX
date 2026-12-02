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
            };
        }

        if !req.has(Check::Tls) {
            match http_check(req, &mut stream, deadline).await {
                Ok((status, ttfb, _total, _body)) => {
                    let elapsed = started.elapsed();
                    timings.ttfb_ms = Some(ms(ttfb));
                    return Attempt {
                        timings,
                        status_code: Some(status),
                        success: true,
                        error: None,
                        resolved_ip: Some(ip),
                        family: Some(family),
                        total: elapsed,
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
                    match http_check(req, &mut tls_stream, deadline).await {
                        Ok((status, ttfb, total, _body)) => {
                            timings.ttfb_ms = Some(ms(ttfb));
                            let elapsed = started.elapsed();
                            return Attempt {
                                timings,
                                status_code: Some(status),
                                success: true,
                                error: None,
                                resolved_ip: Some(ip),
                                family: Some(family),
                                total: elapsed.max(total),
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
) -> Result<(u16, Duration, Duration, usize), ProbeError>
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
            Ok((
                outcome.status,
                outcome.ttfb,
                outcome.total,
                outcome.body_bytes,
            ))
        }
        Ok(Err(e)) => Err(e),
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
            },
            status_code: None,
            success: true,
            error: None,
            resolved_ip: Some(target_ip),
            family: Some(if target_ip.is_ipv4() { "ipv4" } else { "ipv6" }),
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
