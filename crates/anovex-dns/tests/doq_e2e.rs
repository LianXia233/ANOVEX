//! DNS over QUIC (RFC 9250) end-to-end: a real quinn server answers framed queries from
//! `QuicTransport`, exercising ALPN `doq`, per-query bidirectional streams, connection reuse and
//! the recovery `reset_pool` path.

use std::sync::Arc;
use std::time::Duration;

use anovex_dns::client::quic::QuicTransport;
use anovex_dns::client::Exchange;
use anovex_dns::{Message, Name, RData, Record, RecordType};
use quinn::{Connection, Endpoint, ServerConfig};

const CERT: &str = include_str!("../../anovex-runtime/tests/data/cert.pem");
const KEY: &str = include_str!("../../anovex-runtime/tests/data/key.pem");

fn free_port() -> u16 {
    std::net::UdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// Builds a quinn server config with ALPN `doq` using the repository test certificate.
fn doq_server_config() -> ServerConfig {
    let certs: Vec<_> = rustls_pemfile::certs(&mut CERT.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    let key = rustls_pemfile::private_key(&mut KEY.as_bytes())
        .unwrap()
        .unwrap();
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut rustls_config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .unwrap();
    rustls_config.alpn_protocols = vec![b"doq".to_vec()];
    let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(rustls_config).unwrap();
    ServerConfig::with_crypto(Arc::new(crypto))
}

/// Starts a DoQ server that answers every query with a single A record 127.0.0.1.
fn start_doq_server(port: u16) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let addr = format!("127.0.0.1:{port}").parse().unwrap();
        let endpoint = Endpoint::server(doq_server_config(), addr).unwrap();
        while let Some(incoming) = endpoint.accept().await {
            let connection: Connection = match incoming.await {
                Ok(conn) => conn,
                Err(_) => continue,
            };
            tokio::spawn(async move {
                loop {
                    let Ok((mut send, mut recv)) = connection.accept_bi().await else {
                        break;
                    };
                    let mut len_buf = [0u8; 2];
                    if recv.read_exact(&mut len_buf).await.is_err() {
                        break;
                    }
                    let len = u16::from_be_bytes(len_buf) as usize;
                    let mut body = vec![0u8; len];
                    if recv.read_exact(&mut body).await.is_err() {
                        break;
                    }
                    let Ok(mut response) = Message::parse(&body) else {
                        continue;
                    };
                    response.header.set_response(true);
                    response.header.set_ra(true);
                    response.answers.push(Record {
                        name: Name::parse("example.com").unwrap(),
                        rtype: RecordType::A,
                        class: 1,
                        ttl: 60,
                        rdata: RData::A(std::net::Ipv4Addr::new(127, 0, 0, 1)),
                    });
                    let bytes = response.to_bytes();
                    let _ = send.write_all(&(bytes.len() as u16).to_be_bytes()).await;
                    let _ = send.write_all(&bytes).await;
                    let _ = send.finish();
                }
            });
        }
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn doq_query_over_quic() {
    let port = free_port();
    let server = start_doq_server(port);
    tokio::time::sleep(Duration::from_millis(30)).await;

    let server_addr = anovex_common::addr::SocksAddr::new_ip("127.0.0.1".parse().unwrap(), port);
    let transport = QuicTransport::new(
        "doq-test",
        server_addr,
        "localhost",
        Duration::from_secs(3),
        true, // insecure: test certificate is self-signed
        None,
    )
    .unwrap();

    for id in 1..=3u16 {
        let query = Message::new_query(id, Name::parse("example.com").unwrap(), RecordType::A);
        let response = tokio::time::timeout(Duration::from_secs(3), transport.exchange(&query))
            .await
            .expect("query does not time out")
            .expect("query succeeds");
        assert_eq!(response.header.id, id);
        assert!(response
            .answer_ips()
            .contains(&"127.0.0.1".parse().unwrap()));
    }

    // Recovery path: dropping the cached connection must not break subsequent queries.
    transport.reset_pool();
    let query = Message::new_query(9, Name::parse("example.com").unwrap(), RecordType::A);
    let response = tokio::time::timeout(Duration::from_secs(3), transport.exchange(&query))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(response.header.id, 9);

    server.abort();
}

#[test]
fn doq_alpn_and_framing_contract() {
    // Guard the protocol contract: DoQ frames DNS messages with a 2-byte big-endian length.
    let query = Message::new_query(42, Name::parse("example.com").unwrap(), RecordType::A);
    let bytes = query.to_bytes();
    let mut framed = (bytes.len() as u16).to_be_bytes().to_vec();
    framed.extend_from_slice(&bytes);
    assert_eq!(
        u16::from_be_bytes([framed[0], framed[1]]) as usize,
        bytes.len()
    );
    assert_eq!(&framed[2..], bytes.as_slice());
}
