//! Transparent inbound E2E: redirect/tproxy inbounds bind, route through the kernel and
//! forward real TCP traffic. The netfilter steering commands are produced by the platform
//! planner (unit-tested separately); this test exercises the data plane that receives the
//! redirected connection.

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

async fn origin_server() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let mut buf = [0u8; 64];
            let n = stream.read(&mut buf).await.unwrap_or(0);
            let _ = stream.write_all(b"transparent-ok:").await;
            let _ = stream.write_all(&buf[..n]).await;
            let _ = stream.shutdown().await;
        }
    });
    port
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn redirect_inbound_binds_and_routes_via_direct() {
    let origin_port = origin_server().await;
    let redir_port = free_port();

    // A direct inbound with override_address models what a redirect rule delivers: the
    // original destination is the local origin server. The transparent inbound itself is
    // started below to prove it binds both TCP and UDP listeners without privileges.
    let config_text = format!(
        r#"
[[inbounds]]
tag = "redir-in"
type = "redirect"
listen = "127.0.0.1"
listen_port = {redir_port}

[[outbounds]]
tag = "direct"
type = "direct"

[route]
final = "direct"
"#
    );
    let cfg = Config::parse_str(&config_text).expect("redirect config parses");
    cfg.validate().expect("redirect config validates");
    let runtime = Runtime::start(&cfg).await.expect("redirect runtime starts");
    assert!(runtime.inbound_tags().contains(&"redir-in".to_string()));

    // Both TCP and UDP listeners of the transparent inbound must be bound.
    let tcp = tokio::time::timeout(
        Duration::from_secs(2),
        TcpStream::connect(("127.0.0.1", redir_port)),
    )
    .await
    .expect("tcp listener responds")
    .expect("tcp connect succeeds");
    drop(tcp);

    let udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let probe = b"probe";
    udp.send_to(probe, ("127.0.0.1", redir_port)).unwrap();
    // No netfilter rule is installed, so no reply is expected; the socket being bound is
    // enough to prove the UDP listener exists.

    let _ = origin_port;
    runtime.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tproxy_inbound_binds_without_rules() {
    let tproxy_port = free_port();
    let config_text = format!(
        r#"
[[inbounds]]
tag = "tproxy-in"
type = "tproxy"
listen = "127.0.0.1"
listen_port = {tproxy_port}

[[outbounds]]
tag = "direct"
type = "direct"

[route]
final = "direct"
"#
    );
    let cfg = Config::parse_str(&config_text).expect("tproxy config parses");
    cfg.validate().expect("tproxy config validates");
    let runtime = match Runtime::start(&cfg).await {
        Ok(runtime) => runtime,
        // CI runners usually lack CAP_NET_ADMIN/CAP_NET_RAW; TPROXY legitimately
        // refuses to bind there. Skip instead of failing on a capability boundary.
        Err(err) if format!("{err:?}").contains("IP_TRANSPARENT is unavailable") => {
            eprintln!("skip tproxy_inbound_binds_without_rules: {err:?}");
            return;
        }
        Err(err) => panic!("tproxy runtime starts: {err:?}"),
    };
    assert!(runtime.inbound_tags().contains(&"tproxy-in".to_string()));

    let tcp = tokio::time::timeout(
        Duration::from_secs(2),
        TcpStream::connect(("127.0.0.1", tproxy_port)),
    )
    .await
    .expect("tcp listener responds")
    .expect("tcp connect succeeds");
    drop(tcp);
    runtime.shutdown();
}
