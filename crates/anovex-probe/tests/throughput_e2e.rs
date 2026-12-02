//! End-to-end: HTTP download + upload throughput probe (PROBE-003). A minimal local HTTP/1.1
//! server serves a large body on GET and echoes a short response on POST; the probe measures
//! bytes/sec from the body-transfer window, excluding connect/header latency.

use std::net::{IpAddr, Ipv4Addr};

use anovex_probe::{ProbeConfig, ProbeEngine, ProbeRequest, Target};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

const DOWNLOAD_BYTES: usize = 256 * 1024;

/// Starts a local HTTP/1.1 server: GET returns a large fixed body, POST drains the request and
/// replies with `OK`. Returns the bound port.
async fn http_server() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                let n = socket.read(&mut buf).await.unwrap_or(0);
                if n == 0 {
                    return;
                }
                let request = String::from_utf8_lossy(&buf[..n]).to_string();
                if request.starts_with("POST ") {
                    let content_len = request
                        .lines()
                        .find(|l| l.to_ascii_lowercase().starts_with("content-length:"))
                        .and_then(|l| l.split(':').nth(1))
                        .and_then(|v| v.trim().parse::<usize>().ok())
                        .unwrap_or(0);
                    let header_end = find_header_end(&buf[..n]).unwrap_or(n);
                    let mut already = n.saturating_sub(header_end);
                    let mut discard = [0u8; 8192];
                    while already < content_len {
                        let m = socket.read(&mut discard).await.unwrap_or(0);
                        if m == 0 {
                            break;
                        }
                        already += m;
                    }
                    let response =
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK";
                    let _ = socket.write_all(response).await;
                } else {
                    let body = vec![b'x'; DOWNLOAD_BYTES];
                    let header = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = socket.write_all(header.as_bytes()).await;
                    let _ = socket.write_all(&body).await;
                }
                let _ = socket.shutdown().await;
            });
        }
    });
    port
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n").map(|p| p + 4)
}

#[tokio::test]
async fn throughput_probe_measures_download_and_upload() {
    let port = http_server().await;
    let engine = ProbeEngine::new(ProbeConfig {
        timeout: std::time::Duration::from_secs(5),
        samples: 1,
        ..Default::default()
    })
    .unwrap();
    let req = ProbeRequest::new(Target::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST)))
        .port(port)
        .throughput(DOWNLOAD_BYTES, 64 * 1024);
    let report = engine.run(req).await.expect("throughput probe succeeds");
    assert!(report.success, "probe must succeed: {:?}", report.error);
    assert_eq!(report.protocol, "throughput");
    let down = report.download_bps.expect("download bps present");
    let up = report.upload_bps.expect("upload bps present");
    assert!(
        down > 0.0,
        "download throughput must be positive, got {down}"
    );
    assert!(up > 0.0, "upload throughput must be positive, got {up}");
    assert!(
        report.timings.transfer_ms.is_some(),
        "body transfer timing must be recorded"
    );
}

#[tokio::test]
async fn throughput_probe_zero_upload_skips_post() {
    let port = http_server().await;
    let engine = ProbeEngine::new(ProbeConfig::default()).unwrap();
    let req = ProbeRequest::new(Target::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST)))
        .port(port)
        .throughput(4096, 0);
    let report = engine.run(req).await.expect("download-only probe succeeds");
    assert!(report.success);
    assert!(report.download_bps.unwrap() > 0.0);
    assert_eq!(report.upload_bps, Some(0.0));
}
