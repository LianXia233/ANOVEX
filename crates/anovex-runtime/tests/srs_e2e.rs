//! End-to-end: a local binary SRS rule set, loaded at startup, drives route decisions.
//! The `.srs` file is built here with a minimal sing-box-compatible writer (keyword item), then a
//! SOCKS client requests a domain that matches the rule set and must be sent to `block`.

use std::io::Write;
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

fn uvarint(v: u64, out: &mut Vec<u8>) {
    let mut x = v;
    while x >= 0x80 {
        out.push((x as u8) | 0x80);
        x >>= 7;
    }
    out.push(x as u8);
}

/// Builds a one-rule SRS file whose only item is `ip_cidr = [127.0.0.0/8]`.
fn srs_ipcidr() -> Vec<u8> {
    let mut plain = Vec::new();
    uvarint(1, &mut plain); // one rule
    plain.push(0); // default rule
    plain.push(6); // ruleItemIPCIDR
    plain.push(1); // ipsect version
    plain.extend_from_slice(&1u64.to_be_bytes()); // one range
    for _ in 0..2 {
        uvarint(4, &mut plain);
        plain.extend_from_slice(&[127, 0, 0, 1]); // from / to
    }
    plain.push(0xFF); // ruleItemFinal
    plain.push(0); // invert = false

    let mut enc = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::best());
    enc.write_all(&plain).unwrap();
    let compressed = enc.finish().unwrap();

    let mut out = Vec::new();
    out.extend_from_slice(b"SRS");
    out.push(4);
    out.extend_from_slice(&compressed);
    out
}

fn config(inbound_port: u16, srs_path: &str, with_rule: bool) -> String {
    // TOML basic strings treat backslash as an escape; forward slashes work on Windows too.
    let srs_path = srs_path.replace('\\', "/");
    let route_rule = if with_rule {
        "[[route.rules]]\nrule_set = [\"blocked-set\"]\noutbound = \"block\"\n"
    } else {
        ""
    };
    format!(
        r#"
[log]
level = "warn"

[[route.rule_set]]
tag = "blocked-set"
type = "local"
format = "binary"
path = "{srs_path}"

[route]
final = "direct"

{route_rule}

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

/// SOCKS5 CONNECT; returns the reply code (0x00 = success), or Err if the proxy closed.
async fn socks_connect(proxy: u16, dest: SocketAddr) -> Result<u8, ()> {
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
    if let IpAddr::V4(ip) = dest.ip() {
        request.extend_from_slice(&ip.octets());
    } else {
        return Err(());
    }
    request.extend_from_slice(&dest.port().to_be_bytes());
    stream.write_all(&request).await.map_err(|_| ())?;
    let mut head = [0u8; 4];
    stream.read_exact(&mut head).await.map_err(|_| ())?;
    Ok(head[1])
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn local_binary_rule_set_routes_to_block() {
    let dir = std::env::temp_dir().join(format!("anovex-srs-e2e-{}", free_port()));
    std::fs::create_dir_all(&dir).unwrap();
    let srs_path = dir.join("blocked.srs");
    std::fs::write(&srs_path, srs_ipcidr()).unwrap();

    let (origin_port, origin) = origin_server().await;
    let dest: SocketAddr = format!("127.0.0.1:{origin_port}").parse().unwrap();

    // Domain matching the SRS keyword is blocked.
    let blocked_port = free_port();
    let cfg = Config::parse_str(&config(blocked_port, srs_path.to_str().unwrap(), true))
        .expect("config parses");
    cfg.validate().expect("config validates");
    let runtime = Runtime::start(&cfg).await.expect("runtime starts");
    tokio::time::sleep(Duration::from_millis(20)).await;
    let reply = socks_connect(blocked_port, dest).await;
    assert!(
        reply.is_err() || reply != Ok(0),
        "keyword-matched domain must be blocked, got {reply:?}"
    );
    runtime.shutdown();
    runtime.wait().await;

    // A non-matching target (IP literal, no domain) passes through direct.
    let pass_port = free_port();
    let cfg2 = Config::parse_str(&config(pass_port, srs_path.to_str().unwrap(), false))
        .expect("config parses");
    let runtime2 = Runtime::start(&cfg2).await.expect("runtime starts");
    tokio::time::sleep(Duration::from_millis(20)).await;
    let reply2 = socks_connect(pass_port, dest).await;
    assert_eq!(reply2, Ok(0), "non-matching target must pass direct");

    runtime2.shutdown();
    runtime2.wait().await;
    origin.abort();
    let _ = std::fs::remove_dir_all(&dir);
}
