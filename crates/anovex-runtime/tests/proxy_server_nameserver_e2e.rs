//! Proxy-server nameserver (`dns.proxy_server_nameserver`, Mihomo semantics): node-server
//! domains resolve through subscription/config-delivered DoH/DoT upstreams only — never for
//! other traffic classes, never through a proxy (no loop), with per-config isolation.

use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::Duration;

use anovex_dns::message::{Message, Record};
use anovex_dns::record::{RData, RecordType};
use anovex_option::Config;
use anovex_runtime::Runtime;
use bytes::Bytes;
use h2::server::{handshake, SendResponse};
use h2::RecvStream;
use http::{Request, Response, StatusCode};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::Mutex;
use tokio_rustls::TlsAcceptor;

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// Real TLS + h2 DoH server (RFC 8484) that answers every A query with 127.0.0.1 while
/// recording the queried domain names.
async fn recording_doh_server(queries: Arc<Mutex<Vec<String>>>) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let cert = std::fs::read_to_string("tests/data/cert.pem").expect("cert.pem");
    let key = std::fs::read_to_string("tests/data/key.pem").expect("key.pem");
    let config = anovex_protocol::tls_server::server_config(&cert, &key, &["h2".to_string()])
        .expect("tls config");
    let acceptor = TlsAcceptor::from(config);
    tokio::spawn(async move {
        loop {
            let Ok((socket, _)) = listener.accept().await else {
                break;
            };
            let acceptor = acceptor.clone();
            let queries_conn = Arc::clone(&queries);
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(socket).await else {
                    return;
                };
                let mut conn = match handshake(tls).await {
                    Ok(c) => c,
                    Err(_) => return,
                };
                while let Some(Ok((request, respond))) = conn.accept().await {
                    let queries = Arc::clone(&queries_conn);
                    tokio::spawn(async move {
                        handle_doh(request, respond, queries).await;
                    });
                }
            });
        }
    });
    port
}

async fn handle_doh(
    request: Request<RecvStream>,
    mut respond: SendResponse<Bytes>,
    queries: Arc<Mutex<Vec<String>>>,
) {
    let mut body = request.into_body();
    let mut payload = Vec::new();
    while let Some(Ok(chunk)) = body.data().await {
        payload.extend_from_slice(&chunk);
    }
    let Ok(query) = Message::parse(&payload) else {
        let _ = respond.send_response(Response::builder().status(400).body(()).unwrap(), true);
        return;
    };
    if let Some(q) = query.question() {
        queries
            .lock()
            .await
            .push(q.name.to_string().trim_end_matches('.').to_string());
    }
    let mut response = Message::response_for(&query, anovex_dns::ResponseCode::NOERROR);
    if let Some(q) = query.question() {
        response.answers.push(Record {
            name: q.name.clone(),
            rtype: RecordType::A,
            class: 1,
            ttl: 300,
            rdata: RData::A(Ipv4Addr::LOCALHOST),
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

/// Mock UDP DNS upstream answering every A query with 127.0.0.1 while recording query names.
/// Responses are built with `Message::response_for` so the answer precedes any EDNS OPT the
/// query carried (a raw patched reply would put the OPT in the answer section).
async fn recording_udp_upstream(queries: Arc<Mutex<Vec<String>>>) -> u16 {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = socket.local_addr().unwrap().port();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 4096];
        loop {
            let Ok((len, peer)) = socket.recv_from(&mut buf).await else {
                break;
            };
            let Ok(query) = Message::parse(&buf[..len]) else {
                continue;
            };
            if let Some(question) = query.questions.first() {
                queries
                    .lock()
                    .await
                    .push(question.name.to_string().trim_end_matches('.').to_string());
            }
            let mut response = Message::response_for(&query, anovex_dns::ResponseCode::NOERROR);
            if let Some(q) = query.question() {
                response.answers.push(Record {
                    name: q.name.clone(),
                    rtype: RecordType::A,
                    class: 1,
                    ttl: 300,
                    rdata: RData::A(std::net::Ipv4Addr::LOCALHOST),
                });
            }
            let _ = socket.send_to(&response.to_bytes(), peer).await;
        }
    });
    port
}

/// Raw origin server: sends a fixed banner then closes.
async fn origin_server() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let _ = stream.write_all(b"psn-origin-ok").await;
            let _ = stream.shutdown().await;
        }
    });
    port
}

/// SOCKS5 inbound hop standing in for the proxy node: accepts the tunnelled connection and
/// forwards it to the origin through a direct outbound. Its own server address is an IP, so
/// the proxy-server nameserver is never involved on this side.
async fn start_relay_hop(proxy_port: u16) -> Arc<Runtime> {
    let text = format!(
        r#"
[[inbounds]]
tag = "socks-in"
type = "socks"
listen = "127.0.0.1"
listen_port = {proxy_port}

[[outbounds]]
tag = "direct"
type = "direct"

[route]
final = "direct"
"#
    );
    let cfg = Config::parse_str(&text).expect("hop config parses");
    Runtime::start(&cfg).await.expect("hop runtime starts")
}

/// SOCKS5 CONNECT client driving traffic through an inbound. The target is always the
/// IPv4 origin literal, so nothing but the node domain can reach the dedicated resolver.
async fn socks_connect(port: u16, target_port: u16) -> tokio::net::TcpStream {
    let mut stream = tokio::time::timeout(
        Duration::from_secs(5),
        TcpStream::connect(("127.0.0.1", port)),
    )
    .await
    .expect("connect inbound")
    .expect("inbound stream");

    stream.write_all(&[5u8, 1, 0]).await.unwrap();
    let mut reply = [0u8; 2];
    stream.read_exact(&mut reply).await.unwrap();
    assert_eq!(reply, [5, 0], "socks greeting");

    let mut request = vec![5u8, 1, 0, 1];
    request.extend_from_slice(&[127, 0, 0, 1]);
    request.extend_from_slice(&target_port.to_be_bytes());
    stream.write_all(&request).await.unwrap();
    let mut head = [0u8; 4];
    tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut head))
        .await
        .expect("socks reply timeout")
        .expect("socks reply");
    assert_eq!(head[1], 0, "socks connect succeeded (code {})", head[1]);
    let rest_len = match head[3] {
        1 => 6,
        4 => 18,
        other => panic!("unexpected atyp {other}"),
    };
    let mut rest = vec![0u8; rest_len];
    stream.read_exact(&mut rest).await.unwrap();
    stream
}

/// Shared tunnel scenario:
/// 1. a recording DNS upstream (DoH-over-TLS or UDP per case) answers `node.example.test` with
///    127.0.0.1 and logs every queried name;
/// 2. the node runtime uses the node as a DOMAIN (`node.example.test`) resolved ONLY through
///    the dedicated proxy-server nameserver — no main `dns.servers` is configured at all;
/// 3. traffic must flow, and the upstream log must contain exactly the node domain: the origin
///    target is an IP, so anything else means the resolver leaked beyond node domains.
async fn run_tunnel_case(psn_entries: &str) {
    let queries = Arc::new(Mutex::new(Vec::new()));
    let origin_port = origin_server().await;
    let proxy_port = free_port();
    let inbound_port = free_port();
    let doh_port = recording_doh_server(Arc::clone(&queries)).await;
    let udp_port = recording_udp_upstream(Arc::clone(&queries)).await;

    let hop = start_relay_hop(proxy_port).await;

    let node = format!(
        r#"
[[inbounds]]
tag = "socks-in"
type = "socks"
listen = "127.0.0.1"
listen_port = {inbound_port}

[[outbounds]]
tag = "node"
type = "socks"
server = "node.example.test"
server_port = {proxy_port}

[[outbounds]]
tag = "direct"
type = "direct"

[route]
final = "node"

[dns]
proxy_server_nameserver_fallback = false

{psn_entries}
"#,
        psn_entries = psn_entries
            .replace("__DOH_PORT__", &doh_port.to_string())
            .replace("__UPSTREAM_PORT__", &udp_port.to_string())
    );
    let cfg = Config::parse_str(&node).expect("node config parses");
    let runtime = Runtime::start(&cfg).await.expect("node runtime starts");

    let mut stream = socks_connect(inbound_port, origin_port).await;
    let mut banner = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut banner))
        .await
        .expect("banner timeout")
        .expect("banner read");
    assert_eq!(
        banner, b"psn-origin-ok",
        "traffic reached the origin through the domain-named node"
    );

    let seen = queries.lock().await.clone();
    assert!(
        !seen.is_empty(),
        "the node domain must be resolved through the proxy-server nameserver"
    );
    assert!(
        seen.iter().all(|q| q == "node.example.test"),
        "proxy-server nameserver must resolve ONLY the node domain (direct-only), got {seen:?}"
    );

    runtime.shutdown();
    runtime.wait().await;
    hop.shutdown();
    hop.wait().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn doh_table_form_resolves_node_domain_only() {
    run_tunnel_case(
        r#"
[[dns.proxy_server_nameserver]]
tag = "sub-doh"
type = "https"
server = "127.0.0.1"
server_port = __DOH_PORT__
path = "/dns-query"

[dns.proxy_server_nameserver.tls]
insecure = true
"#,
    )
    .await;
}

/// Mihomo URL-string form: operators paste subscription-delivered `proxy-server-nameserver`
/// values verbatim.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mihomo_url_string_form_resolves_node_domain_only() {
    run_tunnel_case(r#"proxy_server_nameserver = ["udp://127.0.0.1:__UPSTREAM_PORT__"]"#).await;
}

#[test]
fn detour_on_proxy_server_nameserver_is_rejected() {
    let text = r#"
[[outbounds]]
tag = "proxy"
type = "socks"
server = "127.0.0.1"
server_port = 1080

[[dns.proxy_server_nameserver]]
tag = "looped"
type = "udp"
server = "127.0.0.1"
server_port = 53
detour = "proxy"
"#;
    let err = Config::parse_str(text).expect_err("detour must be rejected");
    assert!(
        err.to_string().contains("resolution loop"),
        "unexpected error: {err}"
    );
}

#[test]
fn unsupported_nameserver_scheme_is_rejected() {
    let text = r#"
[[outbounds]]
tag = "direct"
type = "direct"

[dns]
proxy_server_nameserver = ["fakeip://127.0.0.1"]
"#;
    assert!(Config::parse_str(text).is_err());
}

/// `proxy_server_nameserver_fallback = false` with no entries keeps the legacy system-resolver
/// behaviour: the runtime builds cleanly with no dedicated resolver attached.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fallback_disabled_and_no_entries_builds_cleanly() {
    let port = free_port();
    let text = format!(
        r#"
[[inbounds]]
tag = "socks-in"
type = "socks"
listen = "127.0.0.1"
listen_port = {port}

[[outbounds]]
tag = "direct"
type = "direct"

[route]
final = "direct"

[dns]
proxy_server_nameserver_fallback = false
"#
    );
    let cfg = Config::parse_str(&text).expect("config parses");
    let runtime = Runtime::start(&cfg).await.expect("runtime starts");
    runtime.shutdown();
    runtime.wait().await;
}

/// The built-in fallback list is the two public domestic DoH endpoints in bootstrap-free
/// IP form (Mihomo URL syntax), used when neither config nor subscription delivers resolvers.
#[test]
fn default_fallback_list_is_domestic_doh() {
    let defaults = anovex_option::dns::default_proxy_server_nameserver();
    assert_eq!(defaults.len(), 2);
    assert_eq!(defaults[0].upstream(), Some("https://223.5.5.5/dns-query"));
    assert_eq!(
        defaults[1].upstream(),
        Some("https://120.53.53.53/dns-query")
    );
    for server in &defaults {
        assert!(server.detour.is_none());
        assert_eq!(server.resolve_type().unwrap(), "https");
    }
}
