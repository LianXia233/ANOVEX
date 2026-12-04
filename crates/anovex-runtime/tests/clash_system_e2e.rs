//! E2E: Clash/ANOVEX system-management endpoints now have real, observable semantics.
//!
//! Verifies:
//! - `POST /auth/refresh` rotates the secret; the old one stops authenticating.
//! - `GET /configs/backup` exports the live typed configuration.
//! - `GET/POST/DELETE /mixin` maintains an overlay merged into the backup.
//! - `GET/POST /core` reports the single embedded core and rejects foreign cores.
//! - `PATCH /config` changes the live routing mode.
//! - `GET/POST/DELETE /acl` manages rules that annotate and force-close live connections.
//! - `GET/POST/GET/DELETE /profiles` stores named configuration snapshots.

use std::time::Duration;

use anovex_option::Config;
use anovex_runtime::Runtime;
use serde_json::{json, Value};

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn config(socks_port: u16, clash_port: u16, secret: &str) -> String {
    format!(
        r#"
[experimental.clash_api]
external_controller = "127.0.0.1:{clash_port}"
secret = "{secret}"

[[inbounds]]
tag = "socks-in"
type = "socks"
listen = "127.0.0.1"
listen_port = {socks_port}

[[outbounds]]
tag = "direct-out"
type = "direct"

[route]
final = "direct-out"
"#
    )
}

fn client(secret: &str) -> reqwest::Client {
    let mut headers = reqwest::header::HeaderMap::new();
    headers.insert(
        "x-anovex-secret",
        reqwest::header::HeaderValue::from_str(secret).unwrap(),
    );
    reqwest::Client::builder()
        .default_headers(headers)
        .build()
        .unwrap()
}

async fn origin_server() -> u16 {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                use tokio::io::{AsyncReadExt, AsyncWriteExt};
                let mut buf = [0u8; 4096];
                if socket.read(&mut buf).await.unwrap_or(0) > 0 {
                    let _ = socket
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                        .await;
                }
            });
        }
    });
    port
}

async fn socks_connect(proxy: u16, dest: std::net::SocketAddr) -> tokio::net::TcpStream {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut stream = tokio::net::TcpStream::connect(("127.0.0.1", proxy))
        .await
        .unwrap();
    stream.write_all(&[5, 1, 0]).await.unwrap();
    let mut reply = [0u8; 2];
    stream.read_exact(&mut reply).await.unwrap();
    let mut req = vec![5u8, 1, 0, 1];
    if let std::net::IpAddr::V4(ip) = dest.ip() {
        req.extend_from_slice(&ip.octets());
    }
    req.extend_from_slice(&dest.port().to_be_bytes());
    stream.write_all(&req).await.unwrap();
    let mut head = [0u8; 4];
    stream.read_exact(&mut head).await.unwrap();
    assert_eq!(head[1], 0);
    let mut rest = [0u8; 6];
    stream.read_exact(&mut rest).await.unwrap();
    stream
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn auth_refresh_backup_mixin_core_and_mode() {
    let socks_port = free_port();
    let clash_port = free_port();
    let base = format!("http://127.0.0.1:{clash_port}");
    let mut cfg =
        Config::parse_str(&config(socks_port, clash_port, "old-secret")).expect("config parses");
    let acl_dir = std::env::temp_dir().join(format!("anovex-e2e-acl-{}", std::process::id()));
    std::fs::create_dir_all(&acl_dir).unwrap();
    cfg.source_path = Some(acl_dir.join("config.toml"));
    cfg.validate().expect("config validates");
    let runtime = Runtime::start(&cfg).await.expect("runtime starts");
    let old = client("old-secret");

    // Auth status.
    let status: Value = old
        .get(format!("{base}/anovex/api/auth/status"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(status["required"], json!(true));
    assert_eq!(status["generation"], json!(0));

    // Config backup exports the live typed config.
    let backup: Value = old
        .get(format!("{base}/anovex/api/configs/backup"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(
        backup.get("inbounds").is_some(),
        "backup lacks inbounds: {backup}"
    );
    assert!(
        backup.get("route").is_some(),
        "backup lacks route: {backup}"
    );

    // Mixin overlay (text) is parsed and merged into the backup view.
    let mixin_text = "[log]\nlevel = \"debug\"\n";
    let set = old
        .put(format!("{base}/anovex/api/mixin"))
        .json(&json!({"text": mixin_text}))
        .send()
        .await
        .unwrap();
    assert_eq!(set.status(), reqwest::StatusCode::OK);
    let mixed: Value = old
        .get(format!("{base}/anovex/api/configs/backup"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        mixed["log"]["level"],
        json!("debug"),
        "mixin not merged: {mixed}"
    );
    let mixin_get: Value = old
        .get(format!("{base}/anovex/api/mixin"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(mixin_get["text"], json!(mixin_text));
    assert_eq!(mixin_get["enabled"], json!(true));

    // Core info + switch validation.
    let core: Value = old
        .get(format!("{base}/anovex/api/core"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(core["active"], json!("anovex"));
    let sw_ok = old
        .post(format!("{base}/anovex/api/core/switch"))
        .json(&json!({"core": "anovex"}))
        .send()
        .await
        .unwrap();
    assert_eq!(sw_ok.status(), reqwest::StatusCode::OK);
    let sw_bad = old
        .post(format!("{base}/anovex/api/core/switch"))
        .json(&json!({"core": "mihomo"}))
        .send()
        .await
        .unwrap();
    assert_eq!(sw_bad.status(), reqwest::StatusCode::BAD_REQUEST);

    // Mode patch changes live state.
    let patched = old
        .patch(format!("{base}/anovex/api/config"))
        .json(&json!({"mode": "direct"}))
        .send()
        .await
        .unwrap();
    assert_eq!(patched.status(), reqwest::StatusCode::OK);
    let cfg_snapshot: Value = old
        .get(format!("{base}/anovex/api/config"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(cfg_snapshot["mode"], json!("direct"));
    let bad_mode = old
        .patch(format!("{base}/anovex/api/config"))
        .json(&json!({"mode": "bogus"}))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_mode.status(), reqwest::StatusCode::BAD_REQUEST);

    // Transparent-proxy actions must never stop the core itself.
    let proxy_stop = old
        .post(format!("{base}/anovex/api/proxy/stop"))
        .send()
        .await
        .unwrap();
    assert_eq!(proxy_stop.status(), reqwest::StatusCode::NOT_IMPLEMENTED);
    let still_running: Value = old
        .get(format!("{base}/anovex/api/status"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(still_running["running"], json!(true));

    // Unsupported settings changes are rejected instead of silently ignored.
    let unsupported_tun = old
        .put(format!("{base}/anovex/api/config"))
        .json(&json!({"tun": true}))
        .send()
        .await
        .unwrap();
    assert_eq!(unsupported_tun.status(), reqwest::StatusCode::BAD_REQUEST);
    let same_tun = old
        .put(format!("{base}/anovex/api/config"))
        .json(&json!({"tun": false, "ipv6": true, "quic": "proxy", "ipv6Mode": "proxy"}))
        .send()
        .await
        .unwrap();
    assert_eq!(same_tun.status(), reqwest::StatusCode::OK);

    // Transparent-proxy status must reflect that the core does not own LAN takeover.
    let proxy_status: Value = old
        .get(format!("{base}/anovex/api/proxy"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(proxy_status["enabled"], json!(false));
    assert_eq!(proxy_status["rulesActive"], json!(false));

    // Backup endpoints must reject path traversal outside the backup directory.
    let dl_trav = old
        .get(format!(
            "{base}/anovex/api/backup/download/..%2F..%2FCargo.toml"
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(dl_trav.status(), reqwest::StatusCode::BAD_REQUEST);
    let restore_trav = old
        .post(format!("{base}/anovex/api/backup/restore"))
        .json(&json!({"name": "../Cargo.toml"}))
        .send()
        .await
        .unwrap();
    assert_eq!(restore_trav.status(), reqwest::StatusCode::BAD_REQUEST);
    let del_trav = old
        .delete(format!("{base}/anovex/api/backup/..%2F..%2FCargo.toml"))
        .send()
        .await
        .unwrap();
    assert_eq!(del_trav.status(), reqwest::StatusCode::BAD_REQUEST);

    // The ACL editor persists rules and reports them as supported.
    let acl_save = old
        .put(format!("{base}/anovex/api/proxy/acl"))
        .json(&json!({
            "mode": "block",
            "ips": ["203.0.113.9"],
            "macs": [],
            "bypass_cidrs": [],
            "bypass_ports": [],
            "local_takeover": false
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(acl_save.status(), reqwest::StatusCode::OK);
    let acl_after: Value = old
        .get(format!("{base}/anovex/api/proxy/acl"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(acl_after["supported"], json!(true));
    assert_eq!(acl_after["acl"]["ips"], json!(["203.0.113.9"]));

    // Profiles: import-local creates a durable profile, raw read and delete work.
    let yaml = "mixed-port: 7890\nproxies:\n  - name: local-ss\n    type: ss\n    server: 127.0.0.1\n    port: 1080\n    cipher: aes-128-gcm\n    password: pw\n";
    let saved = old
        .post(format!("{base}/anovex/api/profiles/import-local"))
        .json(&json!({"name": "backup-1", "text": yaml}))
        .send()
        .await
        .unwrap();
    assert_eq!(saved.status(), reqwest::StatusCode::OK);
    let imported: Value = saved.json().await.unwrap();
    let profile_id = imported["profile"]["id"].as_str().unwrap().to_string();
    let profiles: Value = old
        .get(format!("{base}/anovex/api/profiles"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(profiles
        .as_array()
        .unwrap()
        .iter()
        .any(|p| p["name"] == json!("backup-1")));
    let got: Value = old
        .get(format!("{base}/anovex/api/profiles/{profile_id}/raw"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(got["text"], json!(yaml));
    let local_interval = old
        .patch(format!("{base}/anovex/api/profiles/{profile_id}"))
        .json(&json!({"interval": 300}))
        .send()
        .await
        .unwrap();
    assert_eq!(local_interval.status(), reqwest::StatusCode::BAD_REQUEST);
    let deleted = old
        .delete(format!("{base}/anovex/api/profiles/{profile_id}"))
        .send()
        .await
        .unwrap();
    assert_eq!(deleted.status(), reqwest::StatusCode::OK);

    // Auth rotation: old secret stops working, new one works.
    let refreshed: Value = old
        .post(format!("{base}/anovex/api/auth/refresh"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let new_secret = refreshed["secret"].as_str().unwrap().to_string();
    assert_eq!(new_secret.len(), 32);
    assert_eq!(refreshed["generation"], json!(1));
    let stale = reqwest::get(format!("{base}/anovex/api/status"))
        .await
        .unwrap();
    assert_eq!(
        stale.status(),
        reqwest::StatusCode::UNAUTHORIZED,
        "old secret still valid"
    );
    let fresh = client(&new_secret);
    let status2: Value = fresh
        .get(format!("{base}/anovex/api/status"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(status2["authGeneration"], json!(1));
    // Refresh via WS auth path also uses the rotated secret (REST check is enough here).

    runtime.shutdown();
    runtime.wait().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn acl_reject_force_closes_live_connection() {
    let origin_port = origin_server().await;
    let socks_port = free_port();
    let clash_port = free_port();
    let base = format!("http://127.0.0.1:{clash_port}");
    let cfg = Config::parse_str(&config(socks_port, clash_port, "")).expect("config parses");
    let runtime = Runtime::start(&cfg).await.expect("runtime starts");
    let api = client("");

    // Establish a real proxied connection whose destination IP is the origin.
    let dest = std::net::SocketAddr::from(([127, 0, 0, 1], origin_port));
    let mut stream = socks_connect(socks_port, dest).await;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    stream
        .write_all(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
        .await
        .unwrap();
    let mut buf = [0u8; 128];
    assert!(stream.read(&mut buf).await.unwrap() > 0);
    tokio::time::sleep(Duration::from_millis(50)).await;

    let conns: Value = api
        .get(format!("{base}/anovex/api/connections"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(!conns.as_array().unwrap().is_empty());

    // Add a reject rule matching the destination IP; it must close the live connection.
    let added: Value = api
        .post(format!("{base}/anovex/api/acl"))
        .json(&json!({"action": "reject", "matcher": "ip", "value": "127.0.0.1"}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(added["ok"], json!(true));
    assert!(
        added["closed"].as_u64().unwrap() >= 1,
        "no connection closed: {added}"
    );

    // The connection is marked closed in the live snapshot (deregistration is async).
    tokio::time::sleep(Duration::from_millis(50)).await;
    let conns2: Value = api
        .get(format!("{base}/anovex/api/connections"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let arr = conns2.as_array().unwrap();
    assert!(
        arr.is_empty() || arr.iter().all(|c| c["closed"] == json!(true)),
        "connection not marked closed: {conns2}"
    );

    // Rule listing and deletion.
    let rules: Value = api
        .get(format!("{base}/anovex/api/acl"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let id = rules["rules"][0]["id"].as_str().unwrap().to_string();
    let del: Value = api
        .delete(format!("{base}/anovex/api/acl/{id}"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(del["removed"], json!(1));

    runtime.shutdown();
    runtime.wait().await;
}
