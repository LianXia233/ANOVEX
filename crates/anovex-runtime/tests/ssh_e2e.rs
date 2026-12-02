//! End-to-end SSH outbound (`type = "ssh"`): SOCKS → ssh-out → SSH server (direct-tcpip) → origin.
//!
//! Starts an in-process SSH server (russh, password auth, fixed Ed25519 host key) that accepts
//! `direct-tcpip` channels and bridges them to the origin TCP socket. Verifies real proxied
//! traffic through an SSH tunnel and that the option layer enforces auth material.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream as StdStream};
use std::sync::Arc;
use std::time::Duration;

use anovex_option::Config;
use anovex_runtime::Runtime;
use russh::server::{Auth, ChannelOpenHandle, Msg, Server as _, Session};
use russh::{Channel, Preferred, SshId};
use tokio::io::{copy_bidirectional, AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const SSH_USER: &str = "testuser";
const SSH_PASS: &str = "test-pass";

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

async fn origin() -> (u16, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                let _ = socket.read(&mut buf).await;
                let body = b"ssh-out-ok";
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    String::from_utf8_lossy(body)
                );
                let _ = socket.write_all(response.as_bytes()).await;
                let _ = socket.shutdown().await;
            });
        }
    });
    (port, handle)
}

#[derive(Clone)]
struct SshTestServer;

impl russh::server::Server for SshTestServer {
    type Handler = Self;

    fn new_client(&mut self, _: Option<SocketAddr>) -> Self {
        self.clone()
    }

    fn handle_session_error(&mut self, error: <Self::Handler as russh::server::Handler>::Error) {
        tracing::debug!(?error, "ssh test server session error");
    }
}

impl russh::server::Handler for SshTestServer {
    type Error = russh::Error;

    async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth, Self::Error> {
        if user == SSH_USER && password == SSH_PASS {
            Ok(Auth::Accept)
        } else {
            Ok(Auth::reject())
        }
    }

    async fn channel_open_direct_tcpip(
        &mut self,
        channel: Channel<Msg>,
        host_to_connect: &str,
        port_to_connect: u32,
        _originator_address: &str,
        _originator_port: u32,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        reply.accept().await;
        let host = host_to_connect.to_string();
        let port = port_to_connect;
        tokio::spawn(async move {
            let target = format!("{host}:{port}");
            let Ok(mut upstream) = TcpStream::connect(&target).await else {
                return;
            };
            let mut channel_stream = channel.into_stream();
            let _ = copy_bidirectional(&mut channel_stream, &mut upstream).await;
        });
        Ok(())
    }
}

async fn start_ssh_server(port: u16) -> tokio::task::JoinHandle<()> {
    let key = russh::keys::PrivateKey::random(
        &mut russh::keys::key::safe_rng(),
        russh::keys::Algorithm::Ed25519,
    )
    .unwrap();
    let config = Arc::new(russh::server::Config {
        inactivity_timeout: Some(Duration::from_secs(300)),
        auth_rejection_time: Duration::from_millis(10),
        auth_rejection_time_initial: Some(Duration::from_millis(0)),
        keys: vec![key],
        preferred: Preferred::default(),
        server_id: SshId::Standard("SSH-2.0-TestServer".into()),
        ..Default::default()
    });
    let mut server = SshTestServer;
    let listener = TcpListener::bind(("127.0.0.1", port)).await.unwrap();
    tokio::spawn(async move {
        let _ = server.run_on_socket(config, &listener).await;
    })
}

fn ssh_config(socks_port: u16, ssh_port: u16) -> String {
    format!(
        r#"
[log]
level = "warn"

[[inbounds]]
tag = "socks-in"
type = "socks"
listen = "127.0.0.1"
listen_port = {socks_port}

[[outbounds]]
tag = "direct"
type = "direct"

[[outbounds]]
tag = "ssh-out"
type = "ssh"
server = "127.0.0.1"
server_port = {ssh_port}
user = "{SSH_USER}"
password = "{SSH_PASS}"

[route]
final = "direct"

[[route.rules]]
inbound = ["socks-in"]
outbound = "ssh-out"
"#
    )
}

fn socks_tunnel(socks_port: u16, origin_port: u16) -> Result<String, String> {
    let mut stream = StdStream::connect(("127.0.0.1", socks_port)).map_err(|e| e.to_string())?;
    stream.set_read_timeout(Some(Duration::from_secs(10))).ok();
    stream.write_all(&[5, 1, 0]).map_err(|e| e.to_string())?;
    let mut reply = [0u8; 2];
    stream.read_exact(&mut reply).map_err(|e| e.to_string())?;
    let mut req = vec![5u8, 1, 0, 1];
    req.extend_from_slice(&[127, 0, 0, 1]);
    req.extend_from_slice(&origin_port.to_be_bytes());
    stream.write_all(&req).map_err(|e| e.to_string())?;
    let mut head = [0u8; 4];
    stream.read_exact(&mut head).map_err(|e| e.to_string())?;
    if head[1] != 0 {
        return Err(format!("socks connect failed: {head:?}"));
    }
    let mut rest = [0u8; 6];
    stream.read_exact(&mut rest).map_err(|e| e.to_string())?;
    stream
        .write_all(b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
        .map_err(|e| e.to_string())?;
    let mut body = Vec::new();
    stream.read_to_end(&mut body).map_err(|e| e.to_string())?;
    Ok(String::from_utf8_lossy(&body).to_string())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ssh_outbound_carries_real_traffic_over_direct_tcpip() {
    let (origin_port, origin_task) = origin().await;
    let ssh_port = free_port();
    let ssh_task = start_ssh_server(ssh_port).await;
    tokio::time::sleep(Duration::from_millis(100)).await;

    let socks_port = free_port();
    let cfg_text = ssh_config(socks_port, ssh_port);
    let cfg = Config::parse_str(&cfg_text).expect("ssh config parses");
    let runtime = Runtime::start(&cfg).await.expect("runtime starts");

    let result = tokio::task::spawn_blocking(move || socks_tunnel(socks_port, origin_port))
        .await
        .expect("task joins")
        .expect("ssh tunnel succeeds");
    assert!(
        result.contains("ssh-out-ok"),
        "unexpected response: {result}"
    );

    runtime.shutdown();
    runtime.wait().await;
    origin_task.abort();
    ssh_task.abort();
}

#[tokio::test]
async fn ssh_config_requires_auth_material() {
    let bad = format!(
        r#"
[[inbounds]]
tag = "socks-in"
type = "socks"
listen = "127.0.0.1"
listen_port = {p}

[[outbounds]]
tag = "direct"
type = "direct"

[[outbounds]]
tag = "ssh-out"
type = "ssh"
server = "127.0.0.1"
server_port = 22

[route]
final = "direct"
"#,
        p = free_port()
    );
    let err = Config::parse_str(&bad).expect_err("ssh without auth is rejected");
    assert!(err.to_string().contains("password") || err.to_string().contains("private_key"));
}

#[tokio::test]
async fn ssh_config_parses_and_validates() {
    Config::parse_str(&ssh_config(free_port(), free_port())).expect("ssh config validates");
}
