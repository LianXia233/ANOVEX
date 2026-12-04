//! LAN DNS wiring for OpenWrt.
//!
//! The built-in DNS engine only sees queries the core itself issues unless the router's
//! resolver forwards to it. On OpenWrt that resolver is dnsmasq, so this module points
//! dnsmasq's upstream at the engine's listener (`127.0.0.1#1053` by default) while keeping
//! the previous upstreams as an ordered fallback:
//!
//! * `server=127.0.0.1#<port>` is prepended, so the engine answers first;
//! * `strictorder=1` makes dnsmasq try servers one by one instead of racing them, so a
//!   domestic upstream can never win the race and bypass the split rules;
//! * the old `resolvfile` servers stay in place, so if the core is down (connection
//!   refused) dnsmasq fails over immediately instead of blackholing the LAN.
//!
//! Every change is transactional: `/etc/config/dhcp` is backed up first, the result is
//! verified by an actual query through dnsmasq, and any failure restores the backup.

use serde_json::{json, Value};
use std::time::Duration;
use tokio::process::Command as TokioCommand;

const DHCP_CONFIG: &str = "/etc/config/dhcp";
const BACKUP_CONFIG: &str = "/etc/anovex/dhcp.uci.bak";
const STATE_FILE: &str = "/etc/anovex/lan_dns.json";

/// Runs a shell snippet and returns stdout, or a readable error with stderr attached.
async fn sh(script: &str) -> Result<String, String> {
    let output = TokioCommand::new("sh")
        .arg("-c")
        .arg(script)
        .output()
        .await
        .map_err(|e| format!("spawn `{script}`: {e}"))?;
    let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
    if output.status.success() {
        Ok(stdout)
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        Err(format!(
            "`{script}` failed ({}): {}",
            output.status,
            if stderr.is_empty() { stdout } else { stderr }
        ))
    }
}

fn supported() -> bool {
    std::path::Path::new(DHCP_CONFIG).exists()
        && std::path::Path::new("/etc/init.d/dnsmasq").exists()
}

/// The listener the engine actually bound, as `127.0.0.1#1053`.
fn engine_upstream(listen: Option<&str>) -> Option<String> {
    let addr = listen?;
    let (host, port) = addr.rsplit_once(':')?;
    Some(format!("{host}#{port}"))
}

async fn dnsmasq_servers() -> Vec<String> {
    match sh("uci -q get dhcp.@dnsmasq[0].server").await {
        Ok(out) => out
            .lines()
            .map(|l| l.trim().to_string())
            .filter(|l| !l.is_empty())
            .collect(),
        Err(_) => Vec::new(),
    }
}

async fn strict_order() -> bool {
    matches!(
        sh("uci -q get dhcp.@dnsmasq[0].strictorder").await,
        Ok(v) if v == "1"
    )
}

fn we_own_strict_order() -> bool {
    std::fs::read_to_string(STATE_FILE)
        .ok()
        .and_then(|text| serde_json::from_str::<Value>(&text).ok())
        .and_then(|v| v.get("setStrictOrder").and_then(|b| b.as_bool()))
        .unwrap_or(false)
}

/// Query through dnsmasq itself: the only proof the LAN path is intact.
async fn verify_resolution(host: &str) -> Result<(), String> {
    let mut last = String::new();
    for _ in 0..6 {
        match super::webui_ext::dns_probe_once(host, "example.com", "A", Duration::from_secs(3))
            .await
        {
            Ok(reply) => {
                let records = reply
                    .get("records")
                    .and_then(|r| r.as_array())
                    .map(|a| a.len())
                    .unwrap_or(0);
                if records > 0 {
                    return Ok(());
                }
                last = "no answer records".into();
            }
            Err(e) => last = e,
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    Err(format!("dnsmasq did not resolve example.com: {last}"))
}

async fn reload_dnsmasq() -> Result<(), String> {
    sh("/etc/init.d/dnsmasq reload").await.map(|_| ())
}

async fn restore_backup() {
    let _ = sh(&format!(
        "cp -f {BACKUP_CONFIG} {DHCP_CONFIG} 2>/dev/null; uci -q commit dhcp"
    ))
    .await;
    let _ = reload_dnsmasq().await;
}

/// Current wiring state, as the WebUI reports it.
pub async fn status(listen: Option<&str>) -> Value {
    if !supported() {
        return json!({
            "supported": false,
            "enabled": false,
            "engineListen": listen,
            "note": "只有 OpenWrt / dnsmasq 环境支持局域网 DNS 接管",
        });
    }
    let upstream = engine_upstream(listen);
    let servers = dnsmasq_servers().await;
    let enabled = upstream
        .as_deref()
        .map(|u| servers.iter().any(|s| s == u))
        .unwrap_or(false);
    json!({
        "supported": true,
        "enabled": enabled,
        "engineListen": listen,
        "engineUpstream": upstream,
        "strictOrder": strict_order().await,
        "server": servers,
        "note": if enabled {
            "内网查询已进入 DNS 引擎"
        } else if listen.is_none() {
            "DNS 引擎未监听，无法接管"
        } else {
            "内网 DNS 仍走原来的上游，查询不会出现在「DNS 查询」页"
        },
    })
}

/// Enables or disables the takeover. Returns the fresh status on success.
pub async fn apply(listen: Option<&str>, enable: bool) -> Result<Value, String> {
    if !supported() {
        return Err("only OpenWrt dnsmasq hosts support LAN DNS takeover".into());
    }
    let upstream = engine_upstream(listen).ok_or_else(|| {
        "DNS engine is not listening; enable dns.auto_listen or set dns.listen_port".to_string()
    })?;

    // Backup before touching anything, so a failed reload can always be reverted.
    let _ = std::fs::create_dir_all("/etc/anovex");
    sh(&format!("cp -f {DHCP_CONFIG} {BACKUP_CONFIG}")).await?;

    let already_strict = strict_order().await;

    let script = if enable {
        format!(
            "set -e; \
             uci -q del_list dhcp.@dnsmasq[0].server='{upstream}' 2>/dev/null || true; \
             uci add_list dhcp.@dnsmasq[0].server='{upstream}' >/dev/null; \
             uci -q set dhcp.@dnsmasq[0].strictorder='1'; \
             uci -q commit dhcp"
        )
    } else {
        format!(
            "set -e; \
             uci -q del_list dhcp.@dnsmasq[0].server='{upstream}' 2>/dev/null || true; \
             uci -q commit dhcp"
        )
    };
    if let Err(e) = sh(&script).await {
        restore_backup().await;
        return Err(e);
    }
    // Only drop strictorder when this module is the one that added it.
    if !enable && !already_strict && we_own_strict_order() {
        let _ = sh("uci -q delete dhcp.@dnsmasq[0].strictorder; uci -q commit dhcp").await;
    }

    if let Err(e) = reload_dnsmasq().await {
        restore_backup().await;
        return Err(format!("dnsmasq reload failed: {e}"));
    }
    // dnsmasq regenerates its runtime config asynchronously; give it a moment before probing.
    tokio::time::sleep(Duration::from_millis(400)).await;
    if let Err(e) = verify_resolution("127.0.0.1:53").await {
        restore_backup().await;
        return Err(format!(
            "verification failed, previous upstream restored: {e}"
        ));
    }

    let marker = json!({
        "enabled": enable,
        "upstream": upstream,
        "setStrictOrder": if enable { true } else { already_strict || we_own_strict_order() },
        "updatedAt": std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0),
    });
    let _ = std::fs::write(
        STATE_FILE,
        serde_json::to_string_pretty(&marker).unwrap_or_default(),
    );

    Ok(status(listen).await)
}
