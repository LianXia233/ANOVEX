//! End-to-end: `dns.servers[].detour` with `type = "https"` tunnels DoH queries through the
//! configured outbound's TCP stream. A real TLS h2 DoH server (RFC 8484) answers; the query
//! travels through `DirectOutbound` via `OutboundConnector` -> rustls (ALPN h2) -> h2 client,
//! exercising config validation, registry lookup and the DoH-over-detour exchange path.

use std::net::{IpAddr, Ipv4Addr};

use anovex_dns::message::{Message, Record};
use anovex_dns::record::{RData, RecordType};
use anovex_option::Config;
use anovex_runtime::Runtime;
use bytes::Bytes;
use h2::server::{handshake, SendResponse};
use h2::RecvStream;
use http::{Request, Response, StatusCode};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn tls_acceptor() -> TlsAcceptor {
    let cert = std::fs::read_to_string("tests/data/cert.pem").expect("cert.pem");
    let key = std::fs::read_to_string("tests/data/key.pem").expect("key.pem");
    let alpn = vec!["h2".to_string()];
    let config =
        anovex_protocol::tls_server::server_config(&cert, &key, &alpn).expect("tls config");
    TlsAcceptor::from(config)
}

/// Starts a TLS + h2 DoH server that answers POST /dns-query with 198.51.100.44.
async fn doh_h2_upstream() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let acceptor = tls_acceptor();
    tokio::spawn(async move {
        loop {
            let Ok((socket, _)) = listener.accept().await else {
                break;
            };
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(socket).await else {
                    return;
                };
                let mut conn = match handshake(tls).await {
                    Ok(c) => c,
                    Err(_) => return,
                };
                while let Some(Ok((request, respond))) = conn.accept().await {
                    // Each stream must be handled in its own task so the accept loop keeps
                    // driving the connection's I/O (h2 otherwise deadlocks on body reads).
                    tokio::spawn(async move {
                        handle_doh(request, respond).await;
                    });
                }
            });
        }
    });
    port
}

async fn handle_doh(request: Request<RecvStream>, mut respond: SendResponse<Bytes>) {
    let mut body = request.into_body();
    let mut payload = Vec::new();
    while let Some(Ok(chunk)) = body.data().await {
        payload.extend_from_slice(&chunk);
    }
    let Ok(query) = Message::parse(&payload) else {
        let _ = respond.send_response(Response::builder().status(400).body(()).unwrap(), true);
        return;
    };
    let mut response = Message::response_for(&query, anovex_dns::ResponseCode::NOERROR);
    if let Some(q) = query.question() {
        response.answers.push(Record {
            name: q.name.clone(),
            rtype: RecordType::A,
            class: 1,
            ttl: 300,
            rdata: RData::A(Ipv4Addr::new(198, 51, 100, 44)),
        });
    }
    let resp = Response::builder()
        .status(StatusCode::OK)
        .header("content-type", "application/dns-message")
        .body(())
        .unwrap();
    let mut send = respond.send_response(resp, false).expect("send response");
    let bytes = Bytes::from(response.to_bytes());
    let _ = send.send_data(bytes, true);
}

fn config(dns_port: u16, upstream_port: u16, transport: &str, detour: &str) -> String {
    format!(
        r#"
[log]
level = "warn"

[dns]
listen = "127.0.0.1"
listen_port = {dns_port}

[[dns.servers]]
tag = "detoured"
type = "{transport}"
address = "127.0.0.1"
server_port = {upstream_port}
detour = "{detour}"
tls.insecure = true

[[dns.rules]]
domain_suffix = ["detour.example"]
server = "detoured"

[[outbounds]]
tag = "direct"
type = "direct"

[route]
final = "direct"
"#
    )
}

#[tokio::test]
async fn doh_query_tunnels_through_detour_https() {
    let upstream_port = doh_h2_upstream().await;
    let cfg = Config::parse_str(&config(free_port(), upstream_port, "https", "direct"))
        .expect("https detour config parses");
    let runtime = Runtime::start(&cfg).await.expect("runtime starts");
    let engine = runtime.dns_engine().expect("dns engine");
    let ips = engine
        .resolve(
            "detour.example",
            anovex_dns::router::Strategy::PreferIpv4,
            &anovex_dns::router::DnsQueryMeta::default(),
        )
        .await
        .expect("resolve via https detour succeeds");
    assert!(ips
        .iter()
        .any(|ip| *ip == "198.51.100.44".parse::<IpAddr>().unwrap()));
    runtime.shutdown();
    runtime.wait().await;
}

#[tokio::test]
async fn https_detour_rejects_unknown_outbound() {
    let bad_ref = config(free_port(), 443, "https", "missing-outbound");
    assert!(
        Config::parse_str(&bad_ref).is_err(),
        "unknown detour outbound must be rejected at validation"
    );
}

#[tokio::test]
async fn detour_still_rejects_quic_and_h3() {
    for transport in ["quic", "h3"] {
        let cfg = config(free_port(), 853, transport, "direct");
        let result = Runtime::start(&Config::parse_str(&cfg).unwrap()).await;
        assert!(
            result.is_err(),
            "detour for `{transport}` transport must be rejected"
        );
    }
}
