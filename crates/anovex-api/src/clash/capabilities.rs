//! Core identity and capability matrix — the single source of truth for what
//! this kernel is and what it can do.
//!
//! The WebUI must describe the *real* kernel. ANOVEX is one built-in Rust core:
//! there is no mihomo/sing-box to install or switch, and no feature may be
//! advertised unless the core actually implements it. Every REST endpoint and
//! WebSocket snapshot derives its core/capability fields from here, so the UI
//! can never show a stale or hard-coded kernel identity.

use serde_json::{json, Value};

use super::VERSION;

/// Stable machine name of the kernel. This is the only core this build ships.
pub const CORE_NAME: &str = "anovex";

/// Human-facing product label used by the WebUI.
pub const DISPLAY_NAME: &str = "ANOVEX";

/// Transparent-proxy modes the host-side hook actually supports.
pub const TRANSPARENT_MODES: [&str; 5] = ["off", "redirect", "tproxy", "tun", "both"];

/// Kernel identity object returned by `/core` and embedded in `/status`.
/// Only real fields — deliberately no `mihomo_installed` / `singbox_installed`.
pub fn identity() -> Value {
    json!({
        "core": CORE_NAME,
        "coreType": CORE_NAME,
        "coreVersion": VERSION,
        "displayName": DISPLAY_NAME,
        "active": CORE_NAME,
        "available": [CORE_NAME],
        "version": VERSION,
    })
}

/// Capability matrix. Every `true` maps to a feature implemented by this core;
/// features that only exist in other cores are omitted rather than faked.
pub fn capabilities(running: bool) -> Value {
    json!({
        "core": CORE_NAME,
        "coreType": CORE_NAME,
        "coreVersion": VERSION,
        "displayName": DISPLAY_NAME,
        "configured": true,
        "running": running,
        "clashApi": true,
        "proxies": true,
        "proxyProviders": false,
        "ruleProviders": false,
        "rules": true,
        "connections": true,
        "logStream": true,
        "trafficStream": true,
        "runtimeMode": true,
        "runtimeTun": true,
        "dnsQuery": true,
        "dnsUpstreams": true,
        "fakeIpFlush": true,
        "transparentModes": TRANSPARENT_MODES,
        "kernelManager": false,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identity_names_only_anovex() {
        let id = identity();
        assert_eq!(id["core"], "anovex");
        assert_eq!(id["coreType"], "anovex");
        assert_eq!(id["displayName"], "ANOVEX");
        assert!(id.get("mihomo_installed").is_none());
        assert!(id.get("singbox_installed").is_none());
        assert_eq!(id["available"].as_array().unwrap().len(), 1);
    }

    #[test]
    fn capabilities_claim_only_real_features() {
        let cap = capabilities(true);
        assert_eq!(cap["trafficStream"], true);
        assert_eq!(cap["runtimeMode"], true);
        assert_eq!(cap["transparentModes"].as_array().unwrap().len(), 5);
        // No binary swapping: the UI must not offer a kernel manager.
        assert_eq!(cap["kernelManager"], false);
    }
}
