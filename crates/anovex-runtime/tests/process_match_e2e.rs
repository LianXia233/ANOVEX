//! End-to-end process/user matching: `route.find_process = true` enables the read-only `/proc`
//! resolver, so a `user_id` rule matches the local client process and routes it to `block`.
//! The same rule with `find_process = false` must not match, proving the data source is really
//! wired into the routing decision rather than silently ignored.
#![cfg(target_os = "linux")]

use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use anovex_option::Config;
use anovex_runtime::Runtime;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn config(inbound_port: u16, find_process: bool, uid: u32) -> String {
    format!(
        r#"
[log]
level = "warn"

[route]
final = "direct"
find_process = {find_process}

[[route.rules]]
user_id = [{uid}]
outbound = "block"

[[inbounds]]
tag = "socks-in"
type = "socks"
listen = "127.0.0.1"
listen_port = {inbound_port}

[[outbounds]]
tag = "direct"
type = "direct"

[[outbounds]]
tag = "block"
type = "block"
"#
    )
}

async fn origin_server() -> (u16, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 128];
                let _ = socket.read(&mut buf).await;
                let _ = socket.write_all(b"OK").await;
            });
        }
    });
    (port, handle)
}

/// Performs a SOCKS5 CONNECT and returns the reply code's second byte (0x00 = success).
async fn socks_connect_reply(proxy: u16, dest: SocketAddr) -> Result<u8, ()> {
    let mut stream = TcpStream::connect(("127.0.0.1", proxy))
        .await
        .map_err(|_| ())?;
    stream.write_all(&[5, 1, 0]).await.map_err(|_| ())?;
    let mut reply = [0u8; 2];
    stream.read_exact(&mut reply).await.map_err(|_| ())?;
    if reply != [5, 0] {
        return Err(());
    }
    let mut request = vec![5u8, 1, 0, 1];
    match dest.ip() {
        IpAddr::V4(ip) => request.extend_from_slice(&ip.octets()),
        IpAddr::V6(_) => return Err(()),
    }
    request.extend_from_slice(&dest.port().to_be_bytes());
    stream.write_all(&request).await.map_err(|_| ())?;
    let mut head = [0u8; 4];
    stream.read_exact(&mut head).await.map_err(|_| ())?;
    Ok(head[1])
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn find_process_routes_local_client_by_uid() {
    let uid = effective_uid();
    let (origin_port, origin) = origin_server().await;
    let dest: SocketAddr = format!("127.0.0.1:{origin_port}").parse().unwrap();

    // With process lookup enabled, the local client's uid matches the block rule.
    let port_on = free_port();
    let cfg_on = Config::parse_str(&config(port_on, true, uid)).expect("config parses");
    cfg_on.validate().expect("config validates");
    let runtime_on = Runtime::start(&cfg_on).await.expect("runtime starts");
    tokio::time::sleep(Duration::from_millis(20)).await;
    let reply_on = socks_connect_reply(port_on, dest).await;
    assert!(
        reply_on.is_err() || reply_on != Ok(0),
        "local client should be blocked by user_id rule when find_process=true, got {reply_on:?}"
    );
    runtime_on.shutdown();
    runtime_on.wait().await;

    // Without process lookup, no user_id is attached, so the rule does not match.
    let port_off = free_port();
    let cfg_off = Config::parse_str(&config(port_off, false, uid)).expect("config parses");
    cfg_off.validate().expect("config validates");
    let runtime_off = Runtime::start(&cfg_off).await.expect("runtime starts");
    tokio::time::sleep(Duration::from_millis(20)).await;
    let reply_off = socks_connect_reply(port_off, dest).await;
    assert_eq!(
        reply_off,
        Ok(0),
        "client should pass when find_process=false"
    );
    runtime_off.shutdown();
    runtime_off.wait().await;

    origin.abort();
}

#[cfg(target_os = "linux")]
fn effective_uid() -> u32 {
    // Avoid adding libc as a direct dev-dependency: read the effective uid from /proc.
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| {
            s.lines()
                .find(|l| l.starts_with("Uid:"))
                .and_then(|l| l.split_whitespace().nth(2)?.parse().ok())
        })
        .unwrap_or(0)
}

#[cfg(not(target_os = "linux"))]
fn effective_uid() -> u32 {
    0
}
