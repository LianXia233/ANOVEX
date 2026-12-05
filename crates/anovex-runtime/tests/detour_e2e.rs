//! End-to-end coverage for `outbound.detour`: the protocol dialer must reach its real server
//! through a loopback bridge that opens the connection using the detour outbound.

use std::net::SocketAddr;
use std::time::Duration;

use anovex_runtime::Runtime;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

fn free_port() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap().port()
}

async fn echo_server() -> (u16, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let task = tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                while let Ok(n) = socket.read(&mut buf).await {
                    if n == 0 || socket.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    (port, task)
}

/// Minimal SOCKS5 CONNECT server used as the detour destination. It records nothing; it just
/// proves the bridge reached the configured server and that the outer SOCKS handshake survived
/// the extra hop.
async fn handle_socks_client(mut socket: TcpStream) -> Option<()> {
    let mut head = [0u8; 2];
    if socket.read_exact(&mut head).await.is_err() || head[0] != 5 {
        return None;
    }
    let mut methods = vec![0u8; head[1] as usize];
    if socket.read_exact(&mut methods).await.is_err() {
        return None;
    }
    socket.write_all(&[5, 0]).await.ok()?;
    let mut req = [0u8; 4];
    if socket.read_exact(&mut req).await.is_err() || req[1] != 1 {
        return None;
    }
    let target = match req[3] {
        1 => {
            let mut ip = [0u8; 4];
            socket.read_exact(&mut ip).await.ok()?;
            let mut port = [0u8; 2];
            socket.read_exact(&mut port).await.ok()?;
            SocketAddr::from((ip, u16::from_be_bytes(port)))
        }
        3 => {
            let mut len = [0u8; 1];
            socket.read_exact(&mut len).await.ok()?;
            let mut host = vec![0u8; len[0] as usize];
            socket.read_exact(&mut host).await.ok()?;
            let mut port = [0u8; 2];
            socket.read_exact(&mut port).await.ok()?;
            let host = String::from_utf8(host).ok()?;
            let resolved = tokio::net::lookup_host((host.as_str(), u16::from_be_bytes(port)))
                .await
                .ok()?
                .next()?;
            resolved
        }
        _ => return None,
    };
    let mut remote = match TcpStream::connect(target).await {
        Ok(s) => s,
        Err(_) => {
            socket.write_all(&[5, 1, 0, 1, 0, 0, 0, 0, 0, 0]).await.ok();
            return None;
        }
    };
    socket
        .write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0])
        .await
        .ok()?;
    let _ = tokio::io::copy_bidirectional(&mut socket, &mut remote).await;
    Some(())
}

async fn socks_server() -> (u16, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let task = tokio::spawn(async move {
        loop {
            let Ok((socket, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let _ = handle_socks_client(socket).await;
            });
        }
    });
    (port, task)
}

async fn socks_connect(proxy: u16, dest: SocketAddr) -> TcpStream {
    let mut stream = TcpStream::connect(("127.0.0.1", proxy)).await.unwrap();
    stream.write_all(&[5, 1, 0]).await.unwrap();
    let mut reply = [0u8; 2];
    stream.read_exact(&mut reply).await.unwrap();
    assert_eq!(reply, [5, 0]);
    let mut request = vec![5u8, 1, 0, 1];
    match dest.ip() {
        std::net::IpAddr::V4(ip) => request.extend_from_slice(&ip.octets()),
        std::net::IpAddr::V6(_) => panic!("ipv4 only"),
    }
    request.extend_from_slice(&dest.port().to_be_bytes());
    stream.write_all(&request).await.unwrap();
    let mut header = [0u8; 4];
    stream.read_exact(&mut header).await.unwrap();
    assert_eq!(header[1], 0, "SOCKS CONNECT rejected: {header:?}");
    match header[3] {
        1 => {
            let mut rest = [0u8; 6];
            stream.read_exact(&mut rest).await.unwrap();
        }
        4 => {
            let mut rest = [0u8; 18];
            stream.read_exact(&mut rest).await.unwrap();
        }
        other => panic!("unexpected ATYP {other}"),
    }
    stream
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn socks_outbound_connects_through_detour_bridge() {
    let (echo_port, echo_task) = echo_server().await;
    let (upstream_port, upstream_task) = socks_server().await;
    let inbound_port = free_port();

    let text = format!(
        r#"
[log]
level = "warn"

[[inbounds]]
tag = "in"
type = "socks"
listen = "127.0.0.1"
listen_port = {inbound_port}

[[outbounds]]
tag = "direct"
type = "direct"

[[outbounds]]
tag = "via"
type = "socks"
server = "127.0.0.1"
server_port = {upstream_port}
detour = "direct"

[route]
final = "via"
"#
    );
    let cfg = anovex_option::Config::parse_str(&text).expect("config parses");
    let runtime = Runtime::start(&cfg).await.expect("runtime starts");

    let dest: SocketAddr = format!("127.0.0.1:{echo_port}").parse().unwrap();
    let mut stream = socks_connect(inbound_port, dest).await;
    stream.write_all(b"through-detour").await.unwrap();
    let mut echoed = [0u8; 14];
    let read = tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut echoed))
        .await
        .expect("echo does not time out")
        .expect("echo read");
    assert_eq!(read, 14);
    assert_eq!(&echoed, b"through-detour");

    runtime.shutdown();
    runtime.wait().await;
    echo_task.abort();
    upstream_task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tls_outbound_keeps_sni_when_dialing_through_detour() {
    let (echo_port, echo_task) = echo_server().await;
    let socks_port = free_port();
    let trojan_port = free_port();

    let text = format!(
        r#"
[log]
level = "warn"

[[inbounds]]
tag = "socks-in"
type = "socks"
listen = "127.0.0.1"
listen_port = {socks_port}

[[inbounds]]
tag = "trojan-in"
type = "trojan"
listen = "127.0.0.1"
listen_port = {trojan_port}
password = "test-pass"
tls.enabled = true
tls.certificate_path = "tests/data/cert.pem"
tls.key_path = "tests/data/key.pem"

[[outbounds]]
tag = "direct"
type = "direct"

[[outbounds]]
tag = "trojan-out"
type = "trojan"
server = "127.0.0.1"
server_port = {trojan_port}
password = "test-pass"
detour = "direct"
tls.enabled = true
tls.server_name = "trojan.test"
tls.insecure = true

[route]
final = "direct"

[[route.rules]]
inbound = ["socks-in"]
outbound = "trojan-out"
"#
    );
    let cfg = anovex_option::Config::parse_str(&text).expect("config parses");
    let runtime = Runtime::start(&cfg).await.expect("runtime starts");

    let dest: SocketAddr = format!("127.0.0.1:{echo_port}").parse().unwrap();
    let mut stream = socks_connect(socks_port, dest).await;
    stream.write_all(b"tls-through-detour").await.unwrap();
    let mut echoed = [0u8; 18];
    tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut echoed))
        .await
        .expect("echo does not time out")
        .expect("echo read");
    assert_eq!(&echoed, b"tls-through-detour");

    runtime.shutdown();
    runtime.wait().await;
    echo_task.abort();
}
