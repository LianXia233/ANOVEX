//! Tests use a real temporary resolv.conf and the simulate path, so they work without root.
#![cfg(target_os = "linux")]

use std::net::SocketAddr;

use anovex_platform::dns_takeover::{DnsTakeover, FirewallBackend, PlatformError, TakeoverConfig};

fn temp_resolv(name: &str) -> std::path::PathBuf {
    let path = std::env::temp_dir().join(format!("anovex-{}-{}.conf", name, std::process::id()));
    std::fs::write(&path, "nameserver 8.8.8.8\nsearch example.com\n").unwrap();
    path
}

fn config(path: &std::path::Path) -> TakeoverConfig {
    let mut cfg = TakeoverConfig::new(SocketAddr::from(([127, 0, 0, 1], 5353)));
    cfg.resolv_conf = path.to_path_buf();
    cfg.simulate = true;
    cfg
}

#[tokio::test]
async fn plan_generates_nft_and_iptables_rules() {
    let path = temp_resolv("plan");
    let takeover = DnsTakeover::new(config(&path));
    let nft = takeover.plan(FirewallBackend::Nftables);
    assert_eq!(nft.len(), 1);
    let script = &nft[0].args[2];
    assert!(script.contains("dport 53 redirect to :5353"));
    assert!(script.contains("mark 0x1a2b accept"));
    assert!(script.contains("l4proto udp") && script.contains("l4proto tcp"));

    let ipt = takeover.plan(FirewallBackend::Iptables);
    assert_eq!(ipt.len(), 3, "mark bypass + udp + tcp rules");
    assert!(ipt[0].args.iter().any(|a| a == "ACCEPT"));
    assert!(ipt[1].args.iter().any(|a| a == "REDIRECT"));
    assert!(ipt[1].args.iter().any(|a| a == "5353"));
    let _ = std::fs::remove_file(&path);
}

#[tokio::test]
async fn simulated_takeover_and_rollback_restore_resolv_conf() {
    let path = temp_resolv("roundtrip");
    let original = std::fs::read_to_string(&path).unwrap();
    let takeover = DnsTakeover::new(config(&path));

    let report = takeover.apply().await.unwrap();
    assert!(report.simulated);
    let current = std::fs::read_to_string(&path).unwrap();
    assert!(current.contains("nameserver 127.0.0.1"));
    assert!(current.contains("managed by anovex"));
    assert!(takeover.status().active);

    takeover.rollback().await.unwrap();
    assert_eq!(std::fs::read_to_string(&path).unwrap(), original);
    assert!(!takeover.status().active);
    let _ = std::fs::remove_file(&path);
}

#[tokio::test]
async fn takeover_is_idempotent_and_rejects_double_apply() {
    let path = temp_resolv("double");
    let takeover = DnsTakeover::new(config(&path));
    takeover.apply().await.unwrap();
    let second = takeover.apply().await;
    assert!(
        matches!(second, Err(PlatformError::AlreadyActive)),
        "got {second:?}"
    );
    takeover.rollback().await.unwrap();
    let _ = std::fs::remove_file(&path);
}

#[tokio::test]
async fn rollback_without_apply_is_an_error() {
    let path = temp_resolv("noapply");
    let takeover = DnsTakeover::new(config(&path));
    let result = takeover.rollback().await;
    assert!(matches!(result, Err(PlatformError::NotActive)));
    let _ = std::fs::remove_file(&path);
}

#[tokio::test]
async fn real_apply_requires_root() {
    if unsafe { libc::geteuid() } == 0 {
        return; // can't assert the permission path as root
    }
    let path = temp_resolv("perm");
    let mut cfg = config(&path);
    cfg.simulate = false;
    cfg.resolv_conf = path.clone();
    let takeover = DnsTakeover::new(cfg);
    let result = takeover.apply().await;
    assert!(
        matches!(result, Err(PlatformError::Permission(_))),
        "got {result:?}"
    );
    let _ = std::fs::remove_file(&path);
}
