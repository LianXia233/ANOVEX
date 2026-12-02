//! DNS over TLS server: real TLS listener, length-framed DNS exchange.

use std::time::Duration;

use anovex_option::Config;
use anovex_runtime::Runtime;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket;

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

async fn mock_upstream() -> (u16, tokio::task::JoinHandle<()>) {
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
            // Answer: pointer to question name, A IN 127.0.0.1
            let answer = [
                0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0, 0, 0, 60, 0, 4, 127, 0, 0, 1,
            ];
            query.extend_from_slice(&answer);
            let _ = socket.send_to(&query, peer).await;
        }
    });
    (port, handle)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dot_server_answers_over_tls() {
    let (upstream_port, upstream) = mock_upstream().await;
    let dot_port = free_port();
    let text = format!(
        r#"
[[dns.servers]]
tag = "up"
type = "udp"
server = "127.0.0.1"
server_port = {upstream_port}

[dns]
listen = "127.0.0.1"
listen_port = {dot_port}
udp = false
tcp = true
[dns.tls]
enabled = true
certificate_path = "tests/data/cert.pem"
key_path = "tests/data/key.pem"

[[outbounds]]
tag = "direct"
type = "direct"

[route]
final = "direct"
"#
    );
    let cfg = Config::parse_str(&text).expect("config parses");
    let runtime = Runtime::start(&cfg).await.expect("runtime starts");

    tokio::time::sleep(Duration::from_millis(50)).await;
    let tls_config =
        anovex_dns::tls_client::client_config(&anovex_dns::tls_client::TlsClientOptions {
            insecure: true,
            ..Default::default()
        })
        .unwrap();
    let connector = tokio_rustls::TlsConnector::from(tls_config);
    let tcp = tokio::net::TcpStream::connect(("127.0.0.1", dot_port))
        .await
        .unwrap();
    let name = anovex_dns::tls_client::server_name("trojan.test").unwrap();
    let mut tls = connector.connect(name, tcp).await.unwrap();

    let query = anovex_dns::Message::new_query(
        7,
        anovex_dns::Name::parse("example.com").unwrap(),
        anovex_dns::RecordType::A,
    );
    let bytes = query.to_bytes();
    tls.write_all(&(bytes.len() as u16).to_be_bytes())
        .await
        .unwrap();
    tls.write_all(&bytes).await.unwrap();
    let mut len_buf = [0u8; 2];
    tls.read_exact(&mut len_buf).await.unwrap();
    let mut body = vec![0u8; u16::from_be_bytes(len_buf) as usize];
    tls.read_exact(&mut body).await.unwrap();
    let response = anovex_dns::Message::parse(&body).expect("response parses");
    assert_eq!(response.header.id, 7);
    assert!(response
        .answer_ips()
        .contains(&"127.0.0.1".parse().unwrap()));

    runtime.shutdown();
    runtime.wait().await;
    upstream.abort();
}

#[test]
fn dot_without_tcp_is_rejected() {
    let text = r#"
[dns]
listen_port = 8853
tcp = false
[dns.tls]
enabled = true
certificate_path = "tests/data/cert.pem"
key_path = "tests/data/key.pem"

[[outbounds]]
tag = "direct"
type = "direct"
"#;
    assert!(Config::parse_str(text).is_err());
}
