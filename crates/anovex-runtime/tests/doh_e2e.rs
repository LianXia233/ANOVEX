//! DNS over HTTPS: POST and GET (RFC 8484) against the built-in server.

use std::time::Duration;

use anovex_option::Config;
use anovex_runtime::Runtime;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};

static DOH_TEST_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

async fn mock_upstream() -> (u16, tokio::task::JoinHandle<()>) {
    mock_upstream_answer("127.0.0.1").await
}

async fn mock_upstream_answer(answer_ip: &'static str) -> (u16, tokio::task::JoinHandle<()>) {
    let answer_octets: [u8; 4] = answer_ip
        .parse::<std::net::Ipv4Addr>()
        .expect("answer ip")
        .octets();
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = socket.local_addr().unwrap().port();
    let handle = tokio::spawn(async move {
        let mut buf = vec![0u8; 4096];
        loop {
            let Ok((len, peer)) = socket.recv_from(&mut buf).await else {
                break;
            };
            let mut query = buf[..len].to_vec();
            if query.len() < 12 {
                continue;
            }
            query[2] = 0x81;
            query[3] = 0x80;
            query[7] = 1;
            let answer = [
                0xC0,
                0x0C,
                0x00,
                0x01,
                0x00,
                0x01,
                0,
                0,
                0,
                60,
                0,
                4,
                answer_octets[0],
                answer_octets[1],
                answer_octets[2],
                answer_octets[3],
            ];
            query.extend_from_slice(&answer);
            let _ = socket.send_to(&query, peer).await;
        }
    });
    (port, handle)
}

async fn http(port: u16, request: Vec<u8>) -> Vec<u8> {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    stream.write_all(&request).await.unwrap();
    let mut out = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut out)).await;
    out
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn doh_post_and_get() {
    let _serial = DOH_TEST_LOCK.lock().await;
    let (upstream_port, upstream) = mock_upstream().await;
    let doh_port = free_port();
    let text = format!(
        r#"
[[dns.servers]]
tag = "up"
type = "udp"
server = "127.0.0.1"
server_port = {upstream_port}

[dns]
doh_listen = "127.0.0.1"
doh_listen_port = {doh_port}

[[outbounds]]
tag = "direct"
type = "direct"

[route]
final = "direct"
"#
    );
    let cfg = Config::parse_str(&text).expect("config parses");
    let runtime = Runtime::start(&cfg).await.expect("runtime starts");

    let query = anovex_dns::Message::new_query(
        9,
        anovex_dns::Name::parse("example.com").unwrap(),
        anovex_dns::RecordType::A,
    );
    let body = query.to_bytes();

    let post = http(
        doh_port,
        format!(
            "POST /dns-query HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/dns-message\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        )
        .into_bytes()
        .into_iter()
        .chain(body.clone())
        .collect(),
    )
    .await;
    assert!(
        post.starts_with(b"HTTP/1.1 200"),
        "response: {}",
        String::from_utf8_lossy(&post)
    );
    let payload = http_body(&post);
    let parsed = anovex_dns::Message::parse(&payload).expect("dns response");
    assert!(parsed.answer_ips().contains(&"127.0.0.1".parse().unwrap()));

    use base64::Engine;
    let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&body);
    let get = http(
        doh_port,
        format!(
            "GET /dns-query?dns={encoded} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
        )
        .into_bytes(),
    )
    .await;
    assert!(
        get.starts_with(b"HTTP/1.1 200"),
        "get response: {}",
        String::from_utf8_lossy(&get)
    );
    let parsed = anovex_dns::Message::parse(&http_body(&get)).expect("dns get response");
    assert!(parsed.answer_ips().contains(&"127.0.0.1".parse().unwrap()));

    runtime.shutdown();
    runtime.wait().await;
    upstream.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn doh_source_ip_metadata_reaches_dns_rules() {
    let _serial = DOH_TEST_LOCK.lock().await;
    let (up1_port, up1) = mock_upstream_answer("127.0.0.1").await;
    let (up2_port, up2) = mock_upstream_answer("127.0.0.2").await;
    let doh_port = free_port();
    let text = format!(
        r#"
[[dns.servers]]
tag = "up1"
type = "udp"
server = "127.0.0.1"
server_port = {up1_port}

[[dns.servers]]
tag = "up2"
type = "udp"
server = "127.0.0.1"
server_port = {up2_port}

[[dns.rules]]
source_ip_cidr = ["127.0.0.1/32"]
server = "up2"

[dns]
doh_listen = "127.0.0.1"
doh_listen_port = {doh_port}
final = "up1"

[[outbounds]]
tag = "direct"
type = "direct"

[route]
final = "direct"
"#
    );
    let cfg = Config::parse_str(&text).expect("config parses");
    let runtime = Runtime::start(&cfg).await.expect("runtime starts");

    let query = anovex_dns::Message::new_query(
        11,
        anovex_dns::Name::parse("example.com").unwrap(),
        anovex_dns::RecordType::A,
    );
    let body = query.to_bytes();
    let post = http(
        doh_port,
        format!(
            "POST /dns-query HTTP/1.1
Host: localhost
Content-Type: application/dns-message
Content-Length: {}
Connection: close

",
            body.len()
        )
        .into_bytes()
        .into_iter()
        .chain(body)
        .collect(),
    )
    .await;
    assert!(post.starts_with(b"HTTP/1.1 200"));
    let parsed = anovex_dns::Message::parse(&http_body(&post)).expect("dns response");
    assert!(
        parsed.answer_ips().contains(&"127.0.0.2".parse().unwrap()),
        "DoH client IP must be visible to source_ip_cidr rules"
    );

    runtime.shutdown();
    runtime.wait().await;
    up1.abort();
    up2.abort();
}

#[allow(clippy::while_let_loop)]
fn http_body(resp: &[u8]) -> Vec<u8> {
    let split = resp
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|p| p + 4)
        .unwrap_or(0);
    let headers = String::from_utf8_lossy(&resp[..split]).to_ascii_lowercase();
    let mut rest = &resp[split..];
    if !headers.contains("transfer-encoding: chunked") {
        return rest.to_vec();
    }
    let mut out = Vec::new();
    loop {
        let Some(pos) = rest.windows(2).position(|w| w == b"\r\n") else {
            break;
        };
        let Ok(size) = usize::from_str_radix(String::from_utf8_lossy(&rest[..pos]).trim(), 16)
        else {
            break;
        };
        rest = &rest[pos + 2..];
        if size == 0 {
            break;
        }
        out.extend_from_slice(rest.get(..size).unwrap_or(&[]));
        rest = rest.get(size + 2..).unwrap_or(b"");
    }
    out
}

#[test]
fn doh_port_must_be_positive() {
    let text = r#"
[dns]
doh_listen_port = 0

[[outbounds]]
tag = "direct"
type = "direct"
"#;
    assert!(Config::parse_str(text).is_err());
}
