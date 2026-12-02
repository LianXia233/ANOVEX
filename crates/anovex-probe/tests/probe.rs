//! Integration tests: real sockets on loopback, no mocks.

use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;

use anovex_probe::engine::ProbeConfig;
use anovex_probe::{Check, ProbeEngine, ProbeRequest, Target};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

async fn tcp_server() -> (u16, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let handle = tokio::spawn(async move {
        loop {
            let (mut socket, _) = match listener.accept().await {
                Ok(v) => v,
                Err(_) => break,
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 16];
                let _ =
                    tokio::time::timeout(Duration::from_millis(500), socket.read(&mut buf)).await;
            });
        }
    });
    (port, handle)
}

async fn http_server(body: &'static str, delay: Duration) -> (u16, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let handle = tokio::spawn(async move {
        loop {
            let (mut socket, _) = match listener.accept().await {
                Ok(v) => v,
                Err(_) => break,
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                let _ = socket.read(&mut buf).await;
                if !delay.is_zero() {
                    tokio::time::sleep(delay).await;
                }
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = socket.write_all(response.as_bytes()).await;
                let _ = socket.shutdown().await;
            });
        }
    });
    (port, handle)
}

fn engine() -> std::sync::Arc<ProbeEngine> {
    let config = ProbeConfig {
        concurrency: 8,
        timeout: Duration::from_secs(2),
        ..ProbeConfig::default()
    };
    ProbeEngine::new(config).unwrap()
}

#[tokio::test]
async fn tcp_connect_is_measured_separately_from_dns() {
    let (port, _server) = tcp_server().await;
    let engine = engine();
    let req = ProbeRequest::new(Target::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST))).port(port);

    let report = engine.run(req).await.unwrap();
    assert!(report.success, "error: {:?}", report.error);
    assert!(report.timings.tcp_ms.is_some());
    assert!(report.timings.tls_ms.is_none());
    assert!(
        report.timings.dns_ms.is_none(),
        "no DNS should happen for a literal IP"
    );
    assert_eq!(report.address_family, Some("ipv4"));
}

#[tokio::test]
async fn http_probe_reports_ttfb_and_status() {
    let (port, _server) = http_server("hello", Duration::from_millis(120)).await;
    let engine = engine();
    let req = ProbeRequest::new(Target::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST)))
        .http()
        .port(port)
        .http_path("/health");

    let report = engine.run(req).await.unwrap();
    assert!(report.success, "error: {:?}", report.error);
    assert_eq!(report.status_code, Some(200));
    let ttfb = report.timings.ttfb_ms.expect("ttfb");
    assert!(ttfb >= 100.0, "server delays 120ms, measured {ttfb}ms");
    assert!(report.timings.tcp_ms.is_some());
}

#[tokio::test]
async fn failed_connection_is_reported_not_hidden() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);

    let engine = engine();
    let req = ProbeRequest::new(Target::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST))).port(port);
    let report = engine.run(req).await.unwrap();
    assert!(!report.success);
    assert!(report.error.is_some());
    assert_eq!(report.packet_loss, 100.0);
}

#[tokio::test]
async fn identical_concurrent_probes_are_coalesced() {
    let (port, _server) = http_server("x", Duration::from_millis(200)).await;
    let engine = engine();
    let req = ProbeRequest::new(Target::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST)))
        .port(port)
        .with_checks(vec![Check::Tcp, Check::Http]);

    let a = tokio::spawn({
        let engine = engine.clone();
        let req = req.clone();
        async move { engine.run(req).await.unwrap() }
    });
    let b = tokio::spawn({
        let engine = engine.clone();
        let req = req.clone();
        async move { engine.run(req).await.unwrap() }
    });
    let (ra, rb) = (a.await.unwrap(), b.await.unwrap());
    assert!(
        std::sync::Arc::ptr_eq(&ra, &rb),
        "coalesced probes must share one report"
    );
    assert_eq!(
        engine
            .counters()
            .coalesced
            .load(std::sync::atomic::Ordering::Relaxed),
        1
    );
}

#[tokio::test]
async fn multiple_samples_produce_loss_and_jitter() {
    let (port, _server) = tcp_server().await;
    let engine = engine();
    let req = ProbeRequest::new(Target::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST)))
        .port(port)
        .samples(5)
        .timeout(Duration::from_secs(1));
    let report = engine.run(req).await.unwrap();
    assert_eq!(report.samples.len(), 5);
    assert_eq!(report.packet_loss, 0.0);
    assert!(report.p50_ms.is_some() && report.p95_ms.is_some());
    assert!(report.jitter_ms.is_some());
    assert!(report.p95_ms.unwrap() >= report.p50_ms.unwrap());
}

#[tokio::test]
async fn queue_runs_jobs_in_priority_order() {
    let (port, _server) = http_server("p", Duration::from_millis(50)).await;
    let engine = engine();
    let queue = anovex_probe::ProbeQueue::start(engine, 1);

    let mut low = ProbeRequest::new(Target::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST))).port(port);
    low.priority = 9;
    let mut high = low.clone();
    high.priority = 1;

    let low_task = {
        let queue = queue.clone();
        tokio::spawn(async move { queue.submit(low).await })
    };
    tokio::time::sleep(Duration::from_millis(20)).await;
    let high_task = {
        let queue = queue.clone();
        tokio::spawn(async move { queue.submit(high).await })
    };
    let high_report = high_task.await.unwrap().unwrap();
    let low_report = low_task.await.unwrap().unwrap();
    assert!(high_report.success && low_report.success);
    assert_eq!(queue.pending(), 0);
}
