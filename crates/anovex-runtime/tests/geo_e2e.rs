//! End-to-end: legacy geoip.dat / geosite.dat databases loaded at startup drive route
//! decisions through `geoip` / `geosite` rule fields. Real protobuf `.dat` files are built
//! here with a minimal writer; SOCKS CONNECT to a matching target must be sent to `block`,
//! a non-matching target passes `direct`.

use std::net::IpAddr;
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

fn varint(mut v: u64, out: &mut Vec<u8>) {
    while v >= 0x80 {
        out.push((v as u8) | 0x80);
        v >>= 7;
    }
    out.push(v as u8);
}
fn field_varint(field: u32, value: u64, out: &mut Vec<u8>) {
    varint((field as u64) << 3, out);
    varint(value, out);
}
fn field_bytes(field: u32, value: &[u8], out: &mut Vec<u8>) {
    varint(((field as u64) << 3) | 2, out);
    varint(value.len() as u64, out);
    out.extend_from_slice(value);
}
fn cidr_msg(ip: &[u8], prefix: u32) -> Vec<u8> {
    let mut b = Vec::new();
    field_bytes(1, ip, &mut b);
    field_varint(2, prefix as u64, &mut b);
    b
}
fn geoip_dat(country: &str, cidrs: &[Vec<u8>]) -> Vec<u8> {
    let mut entry = Vec::new();
    field_bytes(1, country.as_bytes(), &mut entry);
    for c in cidrs {
        field_bytes(2, c, &mut entry);
    }
    let mut out = Vec::new();
    field_bytes(1, &entry, &mut out);
    out
}
fn geosite_dat(category: &str, domains: &[(u64, &str)]) -> Vec<u8> {
    let mut entry = Vec::new();
    field_bytes(1, category.as_bytes(), &mut entry);
    for (dtype, value) in domains {
        let mut d = Vec::new();
        field_varint(1, *dtype, &mut d);
        field_bytes(2, value.as_bytes(), &mut d);
        field_bytes(2, &d, &mut entry);
    }
    let mut out = Vec::new();
    field_bytes(1, &entry, &mut out);
    out
}

fn config(inbound_port: u16, geoip_path: &str, geosite_path: &str, rule: &str) -> String {
    // TOML basic strings treat backslash as an escape; forward slashes work on Windows too.
    let geoip_path = geoip_path.replace('\\', "/");
    let geosite_path = geosite_path.replace('\\', "/");
    format!(
        r#"
[log]
level = "warn"

[route.geoip]
path = "{geoip_path}"
[route.geosite]
path = "{geosite_path}"

[route]
final = "direct"

{rule}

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

async fn socks_handshake(stream: &mut TcpStream) -> Result<(), ()> {
    stream.write_all(&[5, 1, 0]).await.map_err(|_| ())?;
    let mut reply = [0u8; 2];
    stream.read_exact(&mut reply).await.map_err(|_| ())?;
    if reply != [5, 0] {
        return Err(());
    }
    Ok(())
}

async fn socks_connect_domain(proxy: u16, host: &str, port: u16) -> Result<u8, ()> {
    let mut stream = TcpStream::connect(("127.0.0.1", proxy))
        .await
        .map_err(|_| ())?;
    socks_handshake(&mut stream).await?;
    let mut request = vec![5u8, 1, 0, 3, host.len() as u8];
    request.extend_from_slice(host.as_bytes());
    request.extend_from_slice(&port.to_be_bytes());
    stream.write_all(&request).await.map_err(|_| ())?;
    let mut head = [0u8; 4];
    stream.read_exact(&mut head).await.map_err(|_| ())?;
    Ok(head[1])
}

async fn socks_connect_ip(proxy: u16, ip: IpAddr, port: u16) -> Result<u8, ()> {
    let mut stream = TcpStream::connect(("127.0.0.1", proxy))
        .await
        .map_err(|_| ())?;
    socks_handshake(&mut stream).await?;
    let mut request = vec![5u8, 1, 0, 1];
    if let IpAddr::V4(v4) = ip {
        request.extend_from_slice(&v4.octets());
    } else {
        return Err(());
    }
    request.extend_from_slice(&port.to_be_bytes());
    stream.write_all(&request).await.map_err(|_| ())?;
    let mut head = [0u8; 4];
    stream.read_exact(&mut head).await.map_err(|_| ())?;
    Ok(head[1])
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn legacy_geo_databases_route_by_geoip_and_geosite() {
    let dir = std::env::temp_dir().join(format!("anovex-geo-e2e-{}", free_port()));
    std::fs::create_dir_all(&dir).unwrap();
    let geoip_path = dir.join("geoip.dat");
    let geosite_path = dir.join("geosite.dat");
    // geoip:TEST-CIDR -> 203.0.113.0/24 (documentation range)
    std::fs::write(
        &geoip_path,
        geoip_dat("TEST-CIDR", &[cidr_msg(&[203, 0, 113, 0], 24)]),
    )
    .unwrap();
    // geosite:blocked-site -> Full "blocked.example.com"
    std::fs::write(
        &geosite_path,
        geosite_dat("blocked-site", &[(3, "blocked.example.com")]),
    )
    .unwrap();

    let (origin_port, origin) = origin_server().await;

    // --- geosite rule: matching domain blocked, other domain passes direct ---
    let geo_rule = "[[route.rules]]\ngeosite = [\"geosite:blocked-site\"]\noutbound = \"block\"\n";
    let g_port = free_port();
    let cfg = Config::parse_str(&config(
        g_port,
        geoip_path.to_str().unwrap(),
        geosite_path.to_str().unwrap(),
        geo_rule,
    ))
    .expect("config parses");
    cfg.validate().expect("config validates");
    let runtime = Runtime::start(&cfg).await.expect("runtime starts");
    tokio::time::sleep(Duration::from_millis(20)).await;
    let blocked = socks_connect_domain(g_port, "blocked.example.com", 80).await;
    assert!(
        blocked.is_err() || blocked != Ok(0),
        "geosite-matching domain must be blocked, got {blocked:?}"
    );
    // Use an IPv4 literal as the SOCKS domain so the direct outbound never picks IPv6 `::1`
    // (where the origin is not listening); this keeps the test deterministic across resolvers.
    let passed = socks_connect_domain(g_port, "127.0.0.1", origin_port).await;
    assert_eq!(passed, Ok(0), "non-geosite domain must pass direct");
    runtime.shutdown();
    runtime.wait().await;

    // --- geoip rule: matching destination IP blocked ---
    let ip_rule = "[[route.rules]]\ngeoip = [\"geoip:test-cidr\"]\noutbound = \"block\"\n";
    let ip_port = free_port();
    let cfg2 = Config::parse_str(&config(
        ip_port,
        geoip_path.to_str().unwrap(),
        geosite_path.to_str().unwrap(),
        ip_rule,
    ))
    .expect("config parses");
    cfg2.validate().expect("config validates");
    let runtime2 = Runtime::start(&cfg2).await.expect("runtime starts");
    tokio::time::sleep(Duration::from_millis(20)).await;

    let blocked_ip: IpAddr = "203.0.113.10".parse().unwrap();
    let r = socks_connect_ip(ip_port, blocked_ip, 80).await;
    assert!(
        r.is_err() || r != Ok(0),
        "geoip-matching destination must be blocked, got {r:?}"
    );
    let passed_ip: IpAddr = "127.0.0.1".parse().unwrap();
    let r2 = socks_connect_ip(ip_port, passed_ip, origin_port).await;
    assert_eq!(r2, Ok(0), "non-geoip destination must pass direct");

    runtime2.shutdown();
    runtime2.wait().await;
    origin.abort();
    let _ = std::fs::remove_dir_all(&dir);
}
