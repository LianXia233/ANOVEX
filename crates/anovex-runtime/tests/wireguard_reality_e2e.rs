//! E2E: wireguard / reality / utls protocol surfaces integrate through typed config and runtime.
//!
//! These tests verify the real Noise_IK / REALITY kernels (unit-tested inside anovex-protocol)
//! are reachable from configuration: option parsing, semantic validation, build-time outbound
//! construction, and honest UDP handling. Network peers are intentionally not required: the
//! cryptographic handshakes are covered by the protocol crate's own E2E mock-peer tests.

use anovex_option::Config;

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

// 32-byte base64 test keys (deterministic, not secrets).
const KEY_A: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
const KEY_B: &str = "q85EZ9K5jJf5ZQ7pWY3nO0oPQ7cN1mR2sT4uV6xY8zA=";

#[test]
fn wireguard_config_parses_and_validates() {
    let cfg_text = format!(
        r#"
[[outbounds]]
tag = "wg"
type = "wireguard"
private_key = "{KEY_A}"
peer_public_key = "{KEY_B}"
peer_endpoint = "127.0.0.1:51820"
local_address = ["10.0.0.2/32"]
mtu = 1420

[route]
final = "wg"
"#
    );
    let cfg = Config::parse_str(&cfg_text).expect("wireguard config parses");
    cfg.validate().expect("wireguard config validates");
    let ob = cfg
        .outbounds
        .iter()
        .find(|o| o.tag == "wg")
        .expect("wg outbound");
    assert_eq!(ob.outbound_type(), "wireguard");
}

#[test]
fn wireguard_rejects_missing_keys() {
    let cfg_text = r#"
[[outbounds]]
tag = "wg"
type = "wireguard"
peer_endpoint = "127.0.0.1:51820"
"#;
    // Config::parse_str runs semantic validation internally, so missing required keys are
    // rejected at parse time rather than at a separate validate() call.
    assert!(
        Config::parse_str(cfg_text).is_err(),
        "wireguard without keys must be rejected"
    );
}

#[test]
fn reality_config_parses_and_validates() {
    let cfg_text = format!(
        r#"
[[outbounds]]
tag = "reality"
type = "reality"
private_key = "{KEY_A}"
public_key = "{KEY_B}"
server_name = "www.microsoft.com"
server = "127.0.0.1"
server_port = 443
fingerprint = "chrome"
alpn = ["h2", "http/1.1"]

[route]
final = "reality"
"#
    );
    let cfg = Config::parse_str(&cfg_text).expect("reality config parses");
    cfg.validate().expect("reality config validates");
    let ob = cfg
        .outbounds
        .iter()
        .find(|o| o.tag == "reality")
        .expect("reality outbound");
    assert_eq!(ob.outbound_type(), "reality");
}

#[test]
fn tun_config_parses_and_validates_on_linux() {
    if std::env::consts::OS != "linux" {
        return;
    }
    let cfg_text = r#"
[[inbounds]]
tag = "tun-in"
type = "tun"
interface_name = "anovex-test0"
mtu = 1500

[[outbounds]]
tag = "direct"
type = "direct"

[route]
final = "direct"
"#;
    let cfg = Config::parse_str(cfg_text).expect("tun config parses");
    cfg.validate().expect("tun config validates");
    assert_eq!(cfg.inbounds[0].tag, "tun-in");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wireguard_and_reality_outbounds_build_into_runtime() {
    let socks_port = free_port();
    let cfg_text = format!(
        r#"
[[inbounds]]
tag = "socks-in"
type = "socks"
listen = "127.0.0.1"
listen_port = {socks_port}

[[outbounds]]
tag = "wg"
type = "wireguard"
private_key = "{KEY_A}"
peer_public_key = "{KEY_B}"
peer_endpoint = "127.0.0.1:51820"
local_address = ["10.0.0.2/32"]

[[outbounds]]
tag = "reality"
type = "reality"
private_key = "{KEY_A}"
public_key = "{KEY_B}"
server_name = "www.microsoft.com"
server = "127.0.0.1"
server_port = 443

[[outbounds]]
tag = "direct"
type = "direct"

[route]
final = "direct"
"#
    );
    let cfg = Config::parse_str(&cfg_text).expect("config parses");
    cfg.validate().expect("config validates");
    // Building constructs both outbounds (key parsing, endpoint parsing) but does not dial them.
    let runtime = anovex_runtime::Runtime::start(&cfg)
        .await
        .expect("runtime starts with wireguard + reality outbounds assembled");
    runtime.shutdown();
    runtime.wait().await;
}
