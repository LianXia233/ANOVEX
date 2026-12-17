//! Semantic validation: references, ranges, and explicit rejection of unimplemented features.

use std::collections::{HashMap, HashSet};

use crate::config::{Config, BACKOFF_MODES, LOG_FORMATS, LOG_LEVELS};
use crate::dns::{DnsServer, SUPPORTED_DNS_TYPES};
use crate::inbound::InboundKind;
use crate::outbound::{Outbound, OutboundKind};
use crate::route::{
    RuleSetOptions, BEHAVIOR_CLASSICAL, BEHAVIOR_DOMAIN, BEHAVIOR_IPCIDR, FORMAT_BINARY,
    FORMAT_SOURCE, FORMAT_TEXT, FORMAT_YAML, RULESET_INLINE, RULESET_LOCAL, RULESET_REMOTE,
};
use crate::rule::Rule;
use crate::tls::OutboundTlsOptions;
use crate::transport::{
    TransportOptions, TRANSPORT_GRPC, TRANSPORT_HTTP, TRANSPORT_HTTP2, TRANSPORT_HTTPUPGRADE,
    TRANSPORT_QUIC, TRANSPORT_TCP, TRANSPORT_WS,
};
use crate::ConfigError;

const SS_METHODS: &[&str] = &[
    "aes-128-gcm",
    "aes-256-gcm",
    "chacha20-ietf-poly1305",
    "2022-blake3-aes-128-gcm",
    "2022-blake3-aes-256-gcm",
    "2022-blake3-chacha20-poly1305",
];

pub const STRATEGIES: &[&str] = &["prefer_ipv4", "prefer_ipv6", "ipv4_only", "ipv6_only"];

impl Config {
    pub fn validate(&self) -> Result<(), ConfigError> {
        self.validate_log()?;
        self.validate_inbounds()?;
        self.validate_outbounds()?;
        self.validate_dns()?;
        self.validate_route()?;
        self.validate_testing_recovery()?;
        self.validate_api_ports()?;
        Ok(())
    }

    fn validate_api_ports(&self) -> Result<(), ConfigError> {
        if self.experimental.api.enabled {
            if let Some(clash) = &self.experimental.clash_api {
                let clash_listen = clash
                    .external_controller
                    .as_deref()
                    .filter(|v| !v.trim().is_empty())
                    .unwrap_or(crate::config::DEFAULT_WEBUI_CONTROLLER);
                if clash_listen.trim() == self.experimental.api.listen.trim() {
                    return Err(ConfigError::invalid(
                        "experimental.api.listen",
                        format!(
                            "conflicts with experimental.clash_api.external_controller ({clash_listen})"
                        ),
                    ));
                }
            }
        }
        Ok(())
    }

    fn validate_log(&self) -> Result<(), ConfigError> {
        if !LOG_LEVELS.contains(&self.log.level.as_str()) {
            return Err(ConfigError::invalid(
                "log.level",
                format!("`{}` is not one of {:?}", self.log.level, LOG_LEVELS),
            ));
        }
        if !LOG_FORMATS.contains(&self.log.format.as_str()) {
            return Err(ConfigError::invalid(
                "log.format",
                format!("`{}` is not one of {:?}", self.log.format, LOG_FORMATS),
            ));
        }
        if self.log.output.is_some() {
            return Err(ConfigError::unsupported(
                "log.output",
                "file logging is not implemented; redirect stdout/stderr instead",
            ));
        }
        if let Some(api) = &self.experimental.clash_api {
            if api.external_ui.as_deref().is_some_and(|v| !v.is_empty()) {
                return Err(ConfigError::unsupported(
                    "experimental.clash_api.external_ui",
                    "an external UI directory is not supported; the built-in WebUI is embedded",
                ));
            }
        }
        if self.experimental.cache_file.store_fakeip {
            return Err(ConfigError::unsupported(
                "experimental.cache_file.store_fakeip",
                "fakeip is not provided by this build; set store_fakeip = false",
            ));
        }
        if let Some(v2ray) = &self.experimental.v2ray_api {
            if !v2ray.listen.trim().is_empty() {
                let addr: std::net::SocketAddr = v2ray.listen.trim().parse().map_err(|e| {
                    ConfigError::invalid(
                        "experimental.v2ray_api.listen",
                        format!("`{}` is not a socket address: {e}", v2ray.listen),
                    )
                })?;
                if !addr.ip().is_loopback()
                    && v2ray
                        .secret
                        .as_deref()
                        .map(str::trim)
                        .unwrap_or("")
                        .is_empty()
                {
                    return Err(ConfigError::invalid(
                        "experimental.v2ray_api.secret",
                        "a non-empty secret is required when v2ray_api listens on a non-loopback address",
                    ));
                }
            }
        }
        Ok(())
    }

    fn validate_inbounds(&self) -> Result<(), ConfigError> {
        let mut tags = HashSet::new();
        let mut listeners = HashSet::new();
        for inbound in &self.inbounds {
            if inbound.tag.is_empty() {
                return Err(ConfigError::invalid(
                    "inbounds",
                    "every inbound requires a `tag`",
                ));
            }
            if !tags.insert(inbound.tag.clone()) {
                return Err(ConfigError::DuplicateTag {
                    kind: "inbound",
                    tag: inbound.tag.clone(),
                });
            }
            match &inbound.kind {
                InboundKind::Socks(o) => {
                    require_port(o.listen_port, &inbound.tag)?;
                    register_listener(
                        &mut listeners,
                        o.listen.as_deref(),
                        o.listen_port,
                        "tcp",
                        &inbound.tag,
                    )?;
                }
                InboundKind::Http(o) => {
                    require_port(o.listen_port, &inbound.tag)?;
                    register_listener(
                        &mut listeners,
                        o.listen.as_deref(),
                        o.listen_port,
                        "tcp",
                        &inbound.tag,
                    )?;
                    if let Some(tls) = &o.tls {
                        if tls.enabled {
                            // The HTTP listener has no TLS acceptor; accepting the field would
                            // silently serve plaintext HTTP while the operator expects HTTPS.
                            return Err(ConfigError::unsupported(
                                format!("inbounds[{}].tls", inbound.tag),
                                "TLS is not implemented for the http inbound; use mixed/trojan or terminate TLS in front",
                            ));
                        }
                    }
                    validate_users(&o.users, &inbound.tag)?;
                }
                InboundKind::Mixed(o) => {
                    require_port(o.listen_port, &inbound.tag)?;
                    register_listener(
                        &mut listeners,
                        o.listen.as_deref(),
                        o.listen_port,
                        "tcp",
                        &inbound.tag,
                    )?;
                    if let Some(tls) = &o.tls {
                        if tls.enabled {
                            return Err(ConfigError::unsupported(
                                format!("inbounds[{}].tls", inbound.tag),
                                "TLS is not implemented for the mixed inbound; use separate socks/http or terminate TLS in front",
                            ));
                        }
                    }
                    validate_users(&o.users, &inbound.tag)?;
                }
                InboundKind::Direct(o) => {
                    require_port(o.listen_port, &inbound.tag)?;
                }
                InboundKind::Redirect(o) | InboundKind::Tproxy(o) => {
                    require_port(o.listen_port, &inbound.tag)?;
                    register_listener(
                        &mut listeners,
                        o.listen.as_deref(),
                        o.listen_port,
                        "tcp",
                        &inbound.tag,
                    )?;
                    register_listener(
                        &mut listeners,
                        o.listen.as_deref(),
                        o.listen_port,
                        "udp",
                        &inbound.tag,
                    )?;
                }
                InboundKind::ShadowTls(o) => {
                    require_port(o.listen_port, &inbound.tag)?;
                    register_listener(
                        &mut listeners,
                        o.listen.as_deref(),
                        o.listen_port,
                        "tcp",
                        &inbound.tag,
                    )?;
                    let version = o.version.unwrap_or(3);
                    if version != 3 {
                        return Err(ConfigError::unsupported(
                            format!("inbounds[{}].version", inbound.tag),
                            format!("shadowtls version {version} is not implemented (only v3)"),
                        ));
                    }
                    if let Some(password) = o.password.as_deref() {
                        if !password.is_empty() {
                            return Err(ConfigError::unsupported(
                                format!("inbounds[{}].password", inbound.tag),
                                "shadowtls v3 authenticates per user; put credentials in `users`",
                            ));
                        }
                    }
                    if o.users.is_empty() {
                        return Err(ConfigError::invalid(
                            format!("inbounds[{}].users", inbound.tag),
                            "shadowtls v3 requires at least one user with a password",
                        ));
                    }
                    let mut seen = HashSet::new();
                    for user in &o.users {
                        if user.password.is_empty() {
                            return Err(ConfigError::invalid(
                                format!("inbounds[{}].users", inbound.tag),
                                "shadowtls user password must not be empty",
                            ));
                        }
                        if !seen.insert(user.password.clone()) {
                            return Err(ConfigError::invalid(
                                format!("inbounds[{}].users", inbound.tag),
                                "duplicate shadowtls password; each user needs a distinct one",
                            ));
                        }
                    }
                    let wildcard = match o.wildcard_sni.as_deref().unwrap_or("off") {
                        "" | "off" => 0u8,
                        "authed" => 1,
                        "all" => 2,
                        other => {
                            return Err(ConfigError::invalid(
                                format!("inbounds[{}].wildcard_sni", inbound.tag),
                                format!("unknown wildcard_sni `{other}` (expected off/authed/all)"),
                            ))
                        }
                    };
                    match &o.handshake {
                        Some(handshake) => {
                            if handshake.server.trim().is_empty() {
                                return Err(ConfigError::invalid(
                                    format!("inbounds[{}].handshake.server", inbound.tag),
                                    "shadowtls handshake server must not be empty",
                                ));
                            }
                            if let Some(detour) = handshake.detour.as_deref() {
                                if !detour.is_empty() {
                                    return Err(ConfigError::unsupported(
                                        format!(
                                            "inbounds[{}].handshake.detour",
                                            inbound.tag
                                        ),
                                        "dialing the decoy through an outbound is not implemented; use a direct handshake server",
                                    ));
                                }
                            }
                            for (sni, entry) in o
                                .handshake_for_server_name
                                .as_ref()
                                .map(|m| m.iter().collect::<Vec<_>>())
                                .unwrap_or_default()
                            {
                                if sni.trim().is_empty() || entry.server.trim().is_empty() {
                                    return Err(ConfigError::invalid(
                                        format!(
                                            "inbounds[{}].handshake_for_server_name",
                                            inbound.tag
                                        ),
                                        "handshake_for_server_name entries need a non-empty SNI and server",
                                    ));
                                }
                            }
                        }
                        None if wildcard != 0 => {}
                        None => {
                            return Err(ConfigError::invalid(
                                format!("inbounds[{}].handshake", inbound.tag),
                                "shadowtls requires a handshake (decoy) server unless wildcard_sni is set",
                            ))
                        }
                    }
                    let detour_tag = o.detour.as_deref().unwrap_or_default();
                    if detour_tag.is_empty() {
                        return Err(ConfigError::invalid(
                            format!("inbounds[{}].detour", inbound.tag),
                            "shadowtls requires `detour` to name the inbound that consumes the decrypted stream",
                        ));
                    }
                    if detour_tag == inbound.tag {
                        return Err(ConfigError::invalid(
                            format!("inbounds[{}].detour", inbound.tag),
                            "a shadowtls inbound cannot detour into itself",
                        ));
                    }
                    let target = self
                        .inbounds
                        .iter()
                        .find(|candidate| candidate.tag == detour_tag)
                        .ok_or_else(|| {
                            ConfigError::invalid(
                                format!("inbounds[{}].detour", inbound.tag),
                                format!("unknown inbound `{detour_tag}`"),
                            )
                        })?;
                    // The detour target must be a plain-TCP proxy inbound listening on an
                    // address; otherwise the loopback bridge has nowhere to connect.
                    let (target_listen, target_port) = target.listen_addr().ok_or_else(|| {
                        ConfigError::invalid(
                            format!("inbounds[{}].detour", inbound.tag),
                            format!("inbound `{detour_tag}` does not expose a TCP listener"),
                        )
                    })?;
                    if target_port == 0 {
                        return Err(ConfigError::invalid(
                            format!("inbounds[{}].detour", inbound.tag),
                            format!("inbound `{detour_tag}` needs an explicit listen_port"),
                        ));
                    }
                    let _ = target_listen;
                    if matches!(target.kind, InboundKind::ShadowTls(_)) {
                        return Err(ConfigError::unsupported(
                            format!("inbounds[{}].detour", inbound.tag),
                            "nested shadowtls detours are not implemented (one bridge hop)",
                        ));
                    }
                    if matches!(
                        target.kind,
                        InboundKind::Tun(_) | InboundKind::Redirect(_) | InboundKind::Tproxy(_)
                    ) {
                        return Err(ConfigError::unsupported(
                            format!("inbounds[{}].detour", inbound.tag),
                            format!(
                                "inbound `{detour_tag}` is not a TCP proxy listener and cannot receive a decrypted stream"
                            ),
                        ));
                    }
                }
                InboundKind::Vless(o) => {
                    require_port(o.listen_port, &inbound.tag)?;
                    if o.users.is_empty() {
                        return Err(ConfigError::invalid(
                            format!("inbounds[{}].users", inbound.tag),
                            "vless requires at least one user with a uuid",
                        ));
                    }
                    for user in &o.users {
                        if uuid::Uuid::parse_str(&user.uuid).is_err() {
                            return Err(ConfigError::invalid(
                                format!("inbounds[{}].users", inbound.tag),
                                format!("invalid vless uuid `{}`", user.uuid),
                            ));
                        }
                        match user.flow.as_deref() {
                            None | Some("") => {}
                            Some("xtls-rprx-vision") => {
                                return Err(ConfigError::unsupported(
                                    format!("inbounds[{}].users.flow", inbound.tag),
                                    "flow `xtls-rprx-vision` is not implemented yet",
                                ))
                            }
                            Some(other) => {
                                return Err(ConfigError::unsupported(
                                    format!("inbounds[{}].users.flow", inbound.tag),
                                    format!("unknown vless flow `{other}`"),
                                ))
                            }
                        }
                    }
                    if let Some(tls) = &o.tls {
                        if tls.enabled {
                            require_inbound_certificate(
                                tls.certificate_path.as_deref(),
                                tls.key_path.as_deref(),
                                &inbound.tag,
                            )?;
                        }
                    }
                    validate_transport_ws(o.transport.as_ref(), &inbound.tag)?;
                    register_listener(
                        &mut listeners,
                        o.listen.as_deref(),
                        o.listen_port,
                        "tcp",
                        &inbound.tag,
                    )?;
                }
                InboundKind::Vmess(o) => {
                    require_port(o.listen_port, &inbound.tag)?;
                    if o.users.is_empty() {
                        return Err(ConfigError::invalid(
                            format!("inbounds[{}].users", inbound.tag),
                            "vmess requires at least one user with a uuid",
                        ));
                    }
                    for user in &o.users {
                        if uuid::Uuid::parse_str(&user.uuid).is_err() {
                            return Err(ConfigError::invalid(
                                format!("inbounds[{}].users", inbound.tag),
                                format!("invalid vmess uuid `{}`", user.uuid),
                            ));
                        }
                        if user.alter_id.unwrap_or(0) != 0 {
                            return Err(ConfigError::unsupported(
                                format!("inbounds[{}].users.alter_id", inbound.tag),
                                "legacy MD5 authentication (alter_id > 0) is not implemented",
                            ));
                        }
                        match user.security.as_deref() {
                            None
                            | Some("")
                            | Some("auto")
                            | Some("aes-128-gcm")
                            | Some("chacha20-poly1305")
                            | Some("none")
                            | Some("zero") => {}
                            Some(other) => {
                                return Err(ConfigError::unsupported(
                                    format!("inbounds[{}].users.security", inbound.tag),
                                    format!("vmess security `{other}` is not implemented"),
                                ))
                            }
                        }
                    }
                    if let Some(tls) = &o.tls {
                        if tls.enabled {
                            require_inbound_certificate(
                                tls.certificate_path.as_deref(),
                                tls.key_path.as_deref(),
                                &inbound.tag,
                            )?;
                        }
                    }
                    register_listener(
                        &mut listeners,
                        o.listen.as_deref(),
                        o.listen_port,
                        "tcp",
                        &inbound.tag,
                    )?;
                }
                InboundKind::Naive(o) => {
                    require_port(o.listen_port, &inbound.tag)?;
                    if o.users.is_empty() {
                        return Err(ConfigError::invalid(
                            format!("inbounds[{}].users", inbound.tag),
                            "naive requires at least one user",
                        ));
                    }
                    for user in &o.users {
                        if user.username.is_empty() {
                            return Err(ConfigError::invalid(
                                format!("inbounds[{}].users", inbound.tag),
                                "naive username must not be empty",
                            ));
                        }
                    }
                    match &o.tls {
                        Some(tls) if tls.enabled => {
                            require_inbound_certificate(
                                tls.certificate_path.as_deref(),
                                tls.key_path.as_deref(),
                                &inbound.tag,
                            )?;
                        }
                        _ => {
                            return Err(ConfigError::invalid(
                                format!("inbounds[{}].tls", inbound.tag),
                                "naive inbound requires TLS (set tls.enabled = true)",
                            ))
                        }
                    }
                    register_listener(
                        &mut listeners,
                        o.listen.as_deref(),
                        o.listen_port,
                        "tcp",
                        &inbound.tag,
                    )?;
                }
                InboundKind::AnyTls(o) => {
                    require_port(o.listen_port, &inbound.tag)?;
                    if o.password.is_empty() {
                        return Err(ConfigError::invalid(
                            format!("inbounds[{}]", inbound.tag),
                            "anytls requires a password",
                        ));
                    }
                    match &o.tls {
                        Some(tls) if tls.enabled => {
                            require_inbound_certificate(
                                tls.certificate_path.as_deref(),
                                tls.key_path.as_deref(),
                                &inbound.tag,
                            )?;
                        }
                        _ => {
                            return Err(ConfigError::invalid(
                                format!("inbounds[{}].tls", inbound.tag),
                                "anytls inbound requires TLS (set tls.enabled = true)",
                            ))
                        }
                    }
                    register_listener(
                        &mut listeners,
                        o.listen.as_deref(),
                        o.listen_port,
                        "tcp",
                        &inbound.tag,
                    )?;
                }
                InboundKind::Hysteria2(o) => {
                    require_port(o.listen_port, &inbound.tag)?;
                    if o.users.is_empty() || o.users.iter().any(|u| u.password.is_empty()) {
                        return Err(ConfigError::invalid(
                            format!("inbounds[{}].users", inbound.tag),
                            "hysteria2 inbound requires at least one user with a non-empty password",
                        ));
                    }
                    if o.obfs.as_deref().is_some_and(|s| !s.is_empty()) {
                        return Err(ConfigError::unsupported(
                            format!("inbounds[{}].obfs", inbound.tag),
                            "hysteria2 obfs (salamander) is not implemented",
                        ));
                    }
                    match &o.tls {
                        Some(tls) if tls.enabled => {
                            require_inbound_certificate(
                                tls.certificate_path.as_deref(),
                                tls.key_path.as_deref(),
                                &inbound.tag,
                            )?;
                        }
                        _ => {
                            return Err(ConfigError::invalid(
                                format!("inbounds[{}].tls", inbound.tag),
                                "hysteria2 inbound requires TLS (set tls.enabled = true)",
                            ))
                        }
                    }
                    register_listener(
                        &mut listeners,
                        o.listen.as_deref(),
                        o.listen_port,
                        "udp",
                        &inbound.tag,
                    )?;
                }
                InboundKind::Tuic(o) => {
                    require_port(o.listen_port, &inbound.tag)?;
                    if o.users.is_empty() {
                        return Err(ConfigError::invalid(
                            format!("inbounds[{}].users", inbound.tag),
                            "tuic inbound requires at least one user",
                        ));
                    }
                    for (idx, user) in o.users.iter().enumerate() {
                        if uuid::Uuid::parse_str(&user.uuid).is_err() {
                            return Err(ConfigError::invalid(
                                format!("inbounds[{}].users[{idx}].uuid", inbound.tag),
                                format!("invalid UUID `{}`", user.uuid),
                            ));
                        }
                        if user.password.is_empty() {
                            return Err(ConfigError::invalid(
                                format!("inbounds[{}].users[{idx}].password", inbound.tag),
                                "tuic user requires a non-empty password",
                            ));
                        }
                    }
                    if o.zero_rtt_handshake == Some(true) {
                        return Err(ConfigError::unsupported(
                            format!("inbounds[{}].zero_rtt_handshake", inbound.tag),
                            "tuic zero_rtt_handshake is not implemented",
                        ));
                    }
                    if let Some(cc) = o.congestion_control.as_deref() {
                        if !matches!(cc, "cubic" | "new_reno" | "bbr") {
                            return Err(ConfigError::invalid(
                                format!("inbounds[{}].congestion_control", inbound.tag),
                                "tuic congestion_control must be `cubic`, `new_reno` or `bbr`",
                            ));
                        }
                    }
                    match &o.tls {
                        Some(tls) if tls.enabled => {
                            require_inbound_certificate(
                                tls.certificate_path.as_deref(),
                                tls.key_path.as_deref(),
                                &inbound.tag,
                            )?;
                        }
                        _ => {
                            return Err(ConfigError::invalid(
                                format!("inbounds[{}].tls", inbound.tag),
                                "tuic inbound requires TLS (set tls.enabled = true)",
                            ))
                        }
                    }
                    register_listener(
                        &mut listeners,
                        o.listen.as_deref(),
                        o.listen_port,
                        "udp",
                        &inbound.tag,
                    )?;
                }
                InboundKind::Trojan(o) => {
                    require_port(o.listen_port, &inbound.tag)?;
                    if o.password.is_empty() {
                        return Err(ConfigError::invalid(
                            format!("inbounds[{}]", inbound.tag),
                            "trojan requires a password",
                        ));
                    }
                    match &o.tls {
                        Some(tls) if tls.enabled => {
                            require_inbound_certificate(
                                tls.certificate_path.as_deref(),
                                tls.key_path.as_deref(),
                                &inbound.tag,
                            )?;
                        }
                        _ => {
                            return Err(ConfigError::invalid(
                                format!("inbounds[{}].tls", inbound.tag),
                                "trojan requires tls enabled with certificate/key",
                            ))
                        }
                    }
                    validate_transport_ws(o.transport.as_ref(), &inbound.tag)?;
                    register_listener(
                        &mut listeners,
                        o.listen.as_deref(),
                        o.listen_port,
                        "tcp",
                        &inbound.tag,
                    )?;
                }
                InboundKind::Shadowsocks(o) => {
                    require_port(o.listen_port, &inbound.tag)?;
                    if !matches!(
                        o.method.as_str(),
                        "aes-128-gcm" | "aes-256-gcm" | "chacha20-ietf-poly1305"
                    ) {
                        return Err(ConfigError::unsupported(
                            format!("inbounds[{}].method", inbound.tag),
                            format!(
                                "shadowsocks method `{}` is not implemented \
                                 (implemented: aes-128-gcm, aes-256-gcm, chacha20-ietf-poly1305)",
                                o.method
                            ),
                        ));
                    }
                    if o.password.is_empty() {
                        return Err(ConfigError::invalid(
                            format!("inbounds[{}]", inbound.tag),
                            "shadowsocks requires a password",
                        ));
                    }
                    register_listener(
                        &mut listeners,
                        o.listen.as_deref(),
                        o.listen_port,
                        "tcp",
                        &inbound.tag,
                    )?;
                    // Shadowsocks also binds UDP on the same address/port.
                    register_listener(
                        &mut listeners,
                        o.listen.as_deref(),
                        o.listen_port,
                        "udp",
                        &inbound.tag,
                    )?;
                }
                InboundKind::Tun(o) => {
                    if o.interface_name.as_deref().unwrap_or("").is_empty() {
                        return Err(ConfigError::invalid(
                            format!("inbounds[{}]", inbound.tag),
                            "tun requires `interface_name`",
                        ));
                    }
                    if let Some(mtu) = o.mtu {
                        if !(576..=65535).contains(&mtu) {
                            return Err(ConfigError::Invalid {
                                context: format!("inbounds[{}].mtu", inbound.tag),
                                message: "TUN MTU must be within 576..=65535".into(),
                            });
                        }
                    }
                    if std::env::consts::OS != "linux" {
                        return Err(ConfigError::unsupported(
                            format!("inbounds[{}]", inbound.tag),
                            format!(
                                "TUN is only implemented on Linux in this build (host: {})",
                                std::env::consts::OS
                            ),
                        ));
                    }
                    for (field, set) in [
                        ("strict_route", o.strict_route),
                        ("auto_redirect", o.auto_redirect),
                        ("endpoint_independent_nat", o.endpoint_independent_nat),
                        ("sniff", o.sniff),
                        ("address", o.address.is_some()),
                        ("inet4_address", o.inet4_address.is_some()),
                        ("inet6_address", o.inet6_address.is_some()),
                        ("udp_timeout", o.udp_timeout.is_some()),
                        (
                            "include_interface",
                            o.include_interface.as_ref().is_some_and(|v| !v.is_empty()),
                        ),
                        (
                            "exclude_interface",
                            o.exclude_interface.as_ref().is_some_and(|v| !v.is_empty()),
                        ),
                        (
                            "include_uid",
                            o.include_uid.as_ref().is_some_and(|v| !v.is_empty()),
                        ),
                        (
                            "exclude_uid",
                            o.exclude_uid.as_ref().is_some_and(|v| !v.is_empty()),
                        ),
                        (
                            "route_address",
                            o.route_address.as_ref().is_some_and(|v| !v.is_empty()),
                        ),
                        (
                            "exclude_route_address",
                            o.exclude_route_address
                                .as_ref()
                                .is_some_and(|v| !v.is_empty()),
                        ),
                        (
                            "platform",
                            o.platform.as_ref().is_some_and(|v| !v.is_empty()),
                        ),
                    ] {
                        if set {
                            return Err(ConfigError::unsupported(
                                format!("inbounds[{}].{field}", inbound.tag),
                                "not implemented for TUN; the process programs the device address \
                                 and the policy route itself (see `auto_route`)",
                            ));
                        }
                    }
                    if let Some(stack) = &o.stack {
                        if !matches!(stack.as_str(), "gvisor" | "userspace") {
                            return Err(ConfigError::unsupported(
                                format!("inbounds[{}].stack", inbound.tag),
                                format!(
                                    "TUN stack `{stack}` is not implemented (only the userspace/gVisor-like stack exists)"
                                ),
                            ));
                        }
                    }
                }
            }
            if let InboundKind::Socks(o) = &inbound.kind {
                validate_users(&o.users, &inbound.tag)?;
            }
            // `detour` is only consumed by the shadowtls inbound (the stream is handed to
            // another inbound); everywhere else it stays an explicit rejection.
            let mut ignored_fields: Vec<&str> = if matches!(inbound.kind, InboundKind::ShadowTls(_))
            {
                vec!["domain_strategy", "tcp_fast_open", "tcp_multi_path"]
            } else {
                vec![
                    "domain_strategy",
                    "tcp_fast_open",
                    "tcp_multi_path",
                    "detour",
                ]
            };
            // Only the SOCKS UDP relay consumes `udp_timeout`; the shadowsocks / mixed /
            // redirect / tproxy / tun / direct inbounds parsed it and silently used their
            // own fixed timeout.
            if !matches!(inbound.kind, InboundKind::Socks(_)) {
                ignored_fields.push("udp_timeout");
            }
            reject_ignored_fields(
                &inbound.raw,
                &format!("inbounds[{}]", inbound.tag),
                &ignored_fields,
            )?;
        }
        if self.route.auto_detect_interface {
            return Err(ConfigError::unsupported(
                "route.auto_detect_interface",
                "automatic default-interface detection is not implemented",
            ));
        }
        if self
            .route
            .default_interface
            .as_deref()
            .is_some_and(|v| !v.is_empty())
        {
            return Err(ConfigError::unsupported(
                "route.default_interface",
                "binding outbound sockets to an interface is not implemented",
            ));
        }
        if self.route.default_mark.is_some() {
            return Err(ConfigError::unsupported(
                "route.default_mark",
                "socket marking (SO_MARK) is not implemented",
            ));
        }
        if self.route.override_android_vpn {
            return Err(ConfigError::unsupported(
                "route.override_android_vpn",
                "Android VPN bypass is not implemented",
            ));
        }
        Ok(())
    }

    fn validate_outbounds(&self) -> Result<(), ConfigError> {
        let tags = self.outbound_tags();
        let mut seen = HashSet::new();
        for outbound in &self.outbounds {
            if !seen.insert(outbound.tag.clone()) {
                return Err(ConfigError::DuplicateTag {
                    kind: "outbound",
                    tag: outbound.tag.clone(),
                });
            }
            match &outbound.kind {
                OutboundKind::Direct(o) => {
                    check_detour(&tags, o.detour.as_deref(), &outbound.tag)?;
                }
                OutboundKind::Block => {}
                OutboundKind::Socks(o) => {
                    require_server(&o.server, &outbound.tag)?;
                    if o.version
                        .as_deref()
                        .is_some_and(|v| !matches!(v, "4" | "4a" | "5"))
                    {
                        return Err(ConfigError::invalid(
                            format!("outbounds[{}]", outbound.tag),
                            "socks `version` must be 4, 4a or 5",
                        ));
                    }
                    check_detour(&tags, o.detour.as_deref(), &outbound.tag)?;
                }
                OutboundKind::Http(o) => {
                    require_server(&o.server, &outbound.tag)?;
                    if o.username.is_some() != o.password.is_some() {
                        return Err(ConfigError::invalid(
                            format!("outbounds[{}]", outbound.tag),
                            "http username and password must be provided together",
                        ));
                    }
                    validate_tls(o.tls.as_ref(), &outbound.tag)?;
                    if o.tls.as_ref().is_some_and(|t| t.enabled) {
                        // The HTTP outbound only speaks plaintext CONNECT; sending credentials
                        // in the clear while the config says TLS is a security bug, not a silent
                        // downgrade.
                        return Err(ConfigError::unsupported(
                            format!("outbounds[{}].tls", outbound.tag),
                            "HTTPS CONNECT outbound is not implemented; use trojan/vless or put the plaintext http outbound behind an encrypted tunnel",
                        ));
                    }
                    if o.path.as_deref().is_some_and(|p| !p.is_empty())
                        || o.headers.as_ref().is_some_and(|h| !h.is_empty())
                    {
                        return Err(ConfigError::unsupported(
                            format!("outbounds[{}].path/headers", outbound.tag),
                            "path and custom headers are only implemented for WebSocket/HTTP transports",
                        ));
                    }
                    check_detour(&tags, o.detour.as_deref(), &outbound.tag)?;
                }
                OutboundKind::Shadowsocks(o) => {
                    require_server(&o.server, &outbound.tag)?;
                    if !SS_METHODS.contains(&o.method.as_str()) {
                        return Err(ConfigError::unsupported(
                            format!("outbounds[{}]", outbound.tag),
                            format!(
                                "shadowsocks method `{}` is not implemented (supported: {:?})",
                                o.method, SS_METHODS
                            ),
                        ));
                    }
                    if o.password.is_empty() {
                        return Err(ConfigError::invalid(
                            format!("outbounds[{}]", outbound.tag),
                            "shadowsocks requires a non-empty password",
                        ));
                    }
                    if let Some(plugin) = o.plugin.as_deref() {
                        let lower = plugin.trim().to_ascii_lowercase();
                        if !lower.contains("v2ray") && !lower.contains("obfs") {
                            return Err(ConfigError::unsupported(
                                format!("outbounds[{}].plugin", outbound.tag),
                                format!("shadowsocks SIP003 plugin `{plugin}` is not supported (v2ray-plugin / obfs-local)"),
                            ));
                        }
                    }
                    check_detour(&tags, o.detour.as_deref(), &outbound.tag)?;
                }
                OutboundKind::Vmess(o) => {
                    require_server(&o.server, &outbound.tag)?;
                    validate_uuid(&o.uuid, &outbound.tag)?;
                    validate_tls(o.tls.as_ref(), &outbound.tag)?;
                    validate_transport(o.transport.as_ref(), &outbound.tag)?;
                    check_detour(&tags, o.detour.as_deref(), &outbound.tag)?;
                    if o.alter_id.unwrap_or(0) != 0 {
                        return Err(ConfigError::unsupported(
                            format!("outbounds[{}].alter_id", outbound.tag),
                            "legacy MD5 authentication (alter_id > 0) is not implemented",
                        ));
                    }
                    if o.global_padding.unwrap_or(false) || o.authenticated_length.unwrap_or(false)
                    {
                        return Err(ConfigError::unsupported(
                            format!("outbounds[{}]", outbound.tag),
                            "vmess global padding / authenticated length are not implemented",
                        ));
                    }
                    match o.security.as_deref() {
                        None
                        | Some("")
                        | Some("auto")
                        | Some("aes-128-gcm")
                        | Some("chacha20-poly1305")
                        | Some("none")
                        | Some("zero") => {}
                        Some(other) => {
                            return Err(ConfigError::unsupported(
                                format!("outbounds[{}].security", outbound.tag),
                                format!("vmess security `{other}` is not implemented"),
                            ))
                        }
                    }
                }
                OutboundKind::Naive(o) => {
                    require_server(&o.server, &outbound.tag)?;
                    let tls = o.tls.as_ref();
                    if !tls.map(|t| t.enabled).unwrap_or(false) {
                        return Err(ConfigError::invalid(
                            format!("outbounds[{}].tls", outbound.tag),
                            "naive outbound requires TLS (set tls.enabled = true)",
                        ));
                    }
                    validate_tls(tls, &outbound.tag)?;
                    check_detour(&tags, o.detour.as_deref(), &outbound.tag)?;
                }
                OutboundKind::AnyTls(o) => {
                    require_server(&o.server, &outbound.tag)?;
                    if o.password.is_empty() {
                        return Err(ConfigError::invalid(
                            format!("outbounds[{}]", outbound.tag),
                            "anytls requires a password",
                        ));
                    }
                    let tls = o.tls.as_ref();
                    if !tls.map(|t| t.enabled).unwrap_or(false) {
                        return Err(ConfigError::invalid(
                            format!("outbounds[{}].tls", outbound.tag),
                            "anytls outbound requires TLS (set tls.enabled = true)",
                        ));
                    }
                    validate_tls(tls, &outbound.tag)?;
                    check_detour(&tags, o.detour.as_deref(), &outbound.tag)?;
                }
                OutboundKind::Hysteria2(o) => {
                    require_server(&o.server, &outbound.tag)?;
                    if o.password.is_empty() {
                        return Err(ConfigError::invalid(
                            format!("outbounds[{}]", outbound.tag),
                            "hysteria2 requires a non-empty password",
                        ));
                    }
                    if let Some(obfs) = &o.obfs {
                        if obfs.is_empty() {
                            return Err(ConfigError::invalid(
                                format!("outbounds[{}].obfs", outbound.tag),
                                "hysteria2 obfs password must not be empty",
                            ));
                        }
                        if obfs.len() < 4 {
                            return Err(ConfigError::invalid(
                                format!("outbounds[{}].obfs", outbound.tag),
                                "hysteria2 obfs password must be at least 4 bytes (salamander)",
                            ));
                        }
                    }
                    let tls = o.tls.as_ref();
                    if !tls.map(|t| t.enabled).unwrap_or(false) {
                        return Err(ConfigError::invalid(
                            format!("outbounds[{}].tls", outbound.tag),
                            "hysteria2 outbound requires TLS (set tls.enabled = true)",
                        ));
                    }
                    validate_tls(tls, &outbound.tag)?;
                    // Bandwidth values are Mbps; reject overflow beyond what the wire format
                    // (bytes/sec in Hysteria-CC-RX) can express comfortably.
                    for (name, value) in [("up_mbps", o.up_mbps), ("down_mbps", o.down_mbps)] {
                        if let Some(v) = value {
                            if v > 100_000 {
                                return Err(ConfigError::invalid(
                                    format!("outbounds[{}].{name}", outbound.tag),
                                    "bandwidth must be <= 100000 Mbps",
                                ));
                            }
                        }
                    }
                    for spec in &o.server_ports {
                        let valid = if let Some((a, b)) = spec.split_once('-') {
                            matches!(
                                (a.trim().parse::<u16>(), b.trim().parse::<u16>()),
                                (Ok(start), Ok(end)) if start > 0 && start <= end
                            )
                        } else {
                            matches!(spec.trim().parse::<u16>(), Ok(p) if p > 0)
                        };
                        if !valid {
                            return Err(ConfigError::invalid(
                                format!("outbounds[{}].server_ports", outbound.tag),
                                format!("invalid port or range `{spec}`"),
                            ));
                        }
                    }
                    check_detour(&tags, o.detour.as_deref(), &outbound.tag)?;
                }
                OutboundKind::Tuic(o) => {
                    require_server(&o.server, &outbound.tag)?;
                    validate_uuid(&o.uuid, &outbound.tag)?;
                    if o.password.is_empty() {
                        return Err(ConfigError::invalid(
                            format!("outbounds[{}]", outbound.tag),
                            "tuic requires a non-empty password",
                        ));
                    }
                    let tls = o.tls.as_ref();
                    if !tls.map(|t| t.enabled).unwrap_or(false) {
                        return Err(ConfigError::invalid(
                            format!("outbounds[{}].tls", outbound.tag),
                            "tuic outbound requires TLS (set tls.enabled = true)",
                        ));
                    }
                    validate_tls(tls, &outbound.tag)?;
                    if o.udp_over_stream == Some(true) && o.udp_relay_mode.is_some() {
                        return Err(ConfigError::invalid(
                            format!("outbounds[{}]", outbound.tag),
                            "tuic udp_over_stream conflicts with udp_relay_mode",
                        ));
                    }
                    if let Some(mode) = o.udp_relay_mode.as_deref() {
                        if !matches!(mode, "native" | "quic") {
                            return Err(ConfigError::invalid(
                                format!("outbounds[{}].udp_relay_mode", outbound.tag),
                                "tuic udp_relay_mode must be `native` or `quic`",
                            ));
                        }
                        // Both `native` (QUIC datagram) and `quic` (UDP over uni stream, UoT)
                        // are implemented in the data plane.
                    }
                    if let Some(cc) = o.congestion_control.as_deref() {
                        if !matches!(cc, "cubic" | "new_reno" | "bbr") {
                            return Err(ConfigError::invalid(
                                format!("outbounds[{}].congestion_control", outbound.tag),
                                "tuic congestion_control must be `cubic`, `new_reno` or `bbr`",
                            ));
                        }
                    }
                    check_detour(&tags, o.detour.as_deref(), &outbound.tag)?;
                }
                OutboundKind::ShadowTls(o) => {
                    require_server(&o.server, &outbound.tag)?;
                    if o.password.is_empty() {
                        return Err(ConfigError::invalid(
                            format!("outbounds[{}]", outbound.tag),
                            "shadowtls requires a non-empty password",
                        ));
                    }
                    if o.version != 3 {
                        return Err(ConfigError::unsupported(
                            format!("outbounds[{}].version", outbound.tag),
                            format!(
                                "shadowtls version {} is not implemented (only v3)",
                                o.version
                            ),
                        ));
                    }
                    // The SNI must be derivable: either explicitly set, from tls.server_name,
                    // or from the server address itself (handled at build time).
                    validate_tls(o.tls.as_ref(), &outbound.tag)?;
                    check_detour(&tags, o.detour.as_deref(), &outbound.tag)?;
                }
                OutboundKind::Vless(o) => {
                    require_server(&o.server, &outbound.tag)?;
                    validate_uuid(&o.uuid, &outbound.tag)?;
                    validate_tls_with_reality(o.tls.as_ref(), &outbound.tag, true)?;
                    validate_transport_ws(o.transport.as_ref(), &outbound.tag)?;
                    check_detour(&tags, o.detour.as_deref(), &outbound.tag)?;
                    if o.flow
                        .as_deref()
                        .is_some_and(|f| !f.is_empty() && f != "xtls-rprx-vision")
                    {
                        return Err(ConfigError::unsupported(
                            format!("outbounds[{}]", outbound.tag),
                            format!(
                                "vless flow `{}` is not implemented",
                                o.flow.as_deref().unwrap_or_default()
                            ),
                        ));
                    }
                    if o.packet_encoding
                        .as_deref()
                        .is_some_and(|p| !p.is_empty() && p != "xudp")
                    {
                        return Err(ConfigError::unsupported(
                            format!("outbounds[{}].packet_encoding", outbound.tag),
                            "vless packet_encoding only supports `xudp`",
                        ));
                    }
                }
                OutboundKind::Trojan(o) => {
                    require_server(&o.server, &outbound.tag)?;
                    if o.password.is_empty() {
                        return Err(ConfigError::invalid(
                            format!("outbounds[{}]", outbound.tag),
                            "trojan requires a non-empty password",
                        ));
                    }
                    match o.tls.as_ref() {
                        Some(tls) if tls.enabled => validate_tls(Some(tls), &outbound.tag)?,
                        _ => {
                            return Err(ConfigError::invalid(
                                format!("outbounds[{}]", outbound.tag),
                                "trojan requires `tls.enabled = true`",
                            ))
                        }
                    }
                    validate_transport_ws(o.transport.as_ref(), &outbound.tag)?;
                    if o.multiplex.is_some() {
                        return Err(ConfigError::unsupported(
                            format!("outbounds[{}]", outbound.tag),
                            "multiplexing is not implemented",
                        ));
                    }
                    check_detour(&tags, o.detour.as_deref(), &outbound.tag)?;
                }
                OutboundKind::Ssh(o) => {
                    require_server(&o.server, &outbound.tag)?;
                    let has_password = o.password.as_deref().is_some_and(|p| !p.is_empty());
                    let has_key = !o.private_key.is_empty() || o.private_key_path.is_some();
                    if !has_password && !has_key {
                        return Err(ConfigError::invalid(
                            format!("outbounds[{}]", outbound.tag),
                            "ssh requires `password` or `private_key`/`private_key_path`",
                        ));
                    }
                    if o.private_key_path.is_some()
                        && !std::path::Path::new(o.private_key_path.as_deref().unwrap()).exists()
                    {
                        return Err(ConfigError::invalid(
                            format!("outbounds[{}].private_key_path", outbound.tag),
                            "ssh private key file does not exist",
                        ));
                    }
                    if !o.private_key.is_empty() && o.private_key_path.is_some() {
                        return Err(ConfigError::invalid(
                            format!("outbounds[{}]", outbound.tag),
                            "ssh: `private_key` and `private_key_path` are mutually exclusive",
                        ));
                    }
                    check_detour(&tags, o.detour.as_deref(), &outbound.tag)?;
                }
                OutboundKind::Tor(o) => {
                    if let Some(server) = &o.server {
                        if server.is_empty() {
                            return Err(ConfigError::invalid(
                                format!("outbounds[{}].server", outbound.tag),
                                "tor server must not be empty",
                            ));
                        }
                    }
                    if o.server_port.is_some_and(|p| p == 0) {
                        return Err(ConfigError::invalid(
                            format!("outbounds[{}].server_port", outbound.tag),
                            "tor server_port must be > 0",
                        ));
                    }
                    check_detour(&tags, o.detour.as_deref(), &outbound.tag)?;
                }
                OutboundKind::WireGuard(o) => {
                    if o.private_key.trim().is_empty() || o.peer_public_key.trim().is_empty() {
                        return Err(ConfigError::invalid(
                            format!("outbounds[{}]", outbound.tag),
                            "wireguard requires `private_key` and `peer_public_key`",
                        ));
                    }
                    if o.peer_endpoint.trim().is_empty() {
                        return Err(ConfigError::invalid(
                            format!("outbounds[{}]", outbound.tag),
                            "wireguard requires `peer_endpoint`",
                        ));
                    }
                    check_detour(&tags, o.detour.as_deref(), &outbound.tag)?;
                }
                OutboundKind::Warp(o) => {
                    if o.private_key.trim().is_empty() || o.peer_public_key.trim().is_empty() {
                        return Err(ConfigError::invalid(
                            format!("outbounds[{}]", outbound.tag),
                            "warp requires `private_key` and `peer_public_key` (run warp register)",
                        ));
                    }
                    if o.peer_endpoint.trim().is_empty() {
                        return Err(ConfigError::invalid(
                            format!("outbounds[{}].peer_endpoint", outbound.tag),
                            "warp requires a selected `peer_endpoint`",
                        ));
                    }
                    check_detour(&tags, o.detour.as_deref(), &outbound.tag)?;
                }
                OutboundKind::Reality(_) => {
                    // There is no standalone REALITY outbound in any peer implementation: REALITY
                    // is a TLS layer for an inner protocol. The previous non-Xray handshake only
                    // worked against this project's own mock and ignored the requested target.
                    // Use `vless.tls.reality` (the Xray-compatible path) instead of pretending.
                    return Err(ConfigError::unsupported(
                        format!("outbounds[{}]", outbound.tag),
                        "standalone `type = \"reality\"` is not a real transport; \
                         use `vless` with `tls.reality` (Xray-compatible) instead",
                    ));
                }
                OutboundKind::Selector(o) | OutboundKind::Fallback(o) => {
                    validate_group(&o.outbounds, &outbound.tag, &tags)?;
                    if let Some(default) = &o.default {
                        if !tags.contains(default.as_str()) {
                            return Err(ConfigError::UnknownReference {
                                kind: "outbound",
                                tag: default.clone(),
                                context: format!("outbounds[{}].default", outbound.tag),
                            });
                        }
                    }
                    if let Some(detour) = &o.detour {
                        check_detour(&tags, Some(detour.as_str()), &outbound.tag)?;
                    }
                }
                OutboundKind::UrlTest(o) => {
                    validate_group(&o.outbounds, &outbound.tag, &tags)?;
                    if let Some(url) = &o.url {
                        validate_url(url, &format!("outbounds[{}].url", outbound.tag))?;
                    }
                    if let Some(detour) = &o.detour {
                        check_detour(&tags, Some(detour.as_str()), &outbound.tag)?;
                    }
                }
                OutboundKind::LoadBalance(o) => {
                    validate_group(&o.outbounds, &outbound.tag, &tags)?;
                    if o.strategy.as_deref().is_some_and(|s| s != "round-robin") {
                        return Err(ConfigError::unsupported(
                            format!("outbounds[{}].strategy", outbound.tag),
                            "loadbalance only implements round-robin",
                        ));
                    }
                    if let Some(detour) = &o.detour {
                        check_detour(&tags, Some(detour.as_str()), &outbound.tag)?;
                    }
                }
            }
            if let Some(detour) = outbound_detour(outbound) {
                // The runtime dialers return concrete `TcpStream`s, so a detour is implemented by
                // a loopback bridge that dials the real server through the detour outbound.
                // Protocols whose UDP/QUIC paths bypass a byte stream (Shadowsocks, Hysteria2,
                // TUIC, WireGuard/WARP, REALITY) cannot be tunnelled that way and stay rejected.
                let tcp_carried = matches!(
                    &outbound.kind,
                    OutboundKind::Socks(_)
                        | OutboundKind::Http(_)
                        | OutboundKind::Vless(_)
                        | OutboundKind::Trojan(_)
                        | OutboundKind::Vmess(_)
                        | OutboundKind::Naive(_)
                        | OutboundKind::AnyTls(_)
                        | OutboundKind::ShadowTls(_)
                        | OutboundKind::Ssh(_)
                );
                if !tcp_carried {
                    return Err(ConfigError::unsupported(
                        format!("outbounds[{}].detour", outbound.tag),
                        format!(
                            "outbound detour `{detour}` is only implemented for TCP-carried \
                             protocols (socks/http/vless/trojan/vmess/naive/anytls/shadowtls/ssh); \
                             use a routing rule or selector instead"
                        ),
                    ));
                }
                if matches!(
                    &outbound.kind,
                    OutboundKind::Vless(o)
                        if o.transport
                            .as_ref()
                            .is_some_and(|t| t.transport_type == "quic")
                ) || matches!(
                    &outbound.kind,
                    OutboundKind::Trojan(o)
                        if o.transport
                            .as_ref()
                            .is_some_and(|t| t.transport_type == "quic")
                ) {
                    return Err(ConfigError::unsupported(
                        format!("outbounds[{}].detour", outbound.tag),
                        "QUIC transport cannot be tunnelled through a TCP detour bridge",
                    ));
                }
                let target = self
                    .outbounds
                    .iter()
                    .find(|o| o.tag == detour)
                    .ok_or_else(|| {
                        ConfigError::invalid(
                            format!("outbounds[{}].detour", outbound.tag),
                            format!("unknown outbound `{detour}`"),
                        )
                    })?;
                if matches!(
                    &target.kind,
                    OutboundKind::Selector(_)
                        | OutboundKind::UrlTest(_)
                        | OutboundKind::Fallback(_)
                        | OutboundKind::LoadBalance(_)
                ) {
                    return Err(ConfigError::unsupported(
                        format!("outbounds[{}].detour", outbound.tag),
                        format!(
                            "detour target `{detour}` is a group; groups have no dialable server"
                        ),
                    ));
                }
                if outbound_detour(target).is_some() {
                    return Err(ConfigError::unsupported(
                        format!("outbounds[{}].detour", outbound.tag),
                        "nested outbound detours are not implemented (only one bridge hop)",
                    ));
                }
            }
            let mut ignored_list: Vec<&str> = if matches!(&outbound.kind, OutboundKind::Vless(_)) {
                vec![
                    "domain_strategy",
                    "bind_interface",
                    "udp_over_tcp",
                    "global_padding",
                    "authenticated_length",
                ]
            } else {
                vec![
                    "domain_strategy",
                    "packet_encoding",
                    "bind_interface",
                    "udp_over_tcp",
                    "global_padding",
                    "authenticated_length",
                ]
            };
            // Only these dialers actually consume `connect_timeout`; everywhere else the field
            // was parsed and silently dropped.
            if !matches!(
                &outbound.kind,
                OutboundKind::Ssh(_)
                    | OutboundKind::WireGuard(_)
                    | OutboundKind::Warp(_)
                    | OutboundKind::Tor(_)
            ) {
                ignored_list.push("connect_timeout");
            }
            // Group-only knobs parsed for sing-box parity but never applied.
            ignored_list.extend_from_slice(&["interrupt_exist_connections", "idle_timeout"]);
            if matches!(&outbound.kind, OutboundKind::Tor(_)) {
                ignored_list.extend_from_slice(&[
                    "executable_path",
                    "extra_args",
                    "data_directory",
                    "torrc",
                ]);
            }
            if matches!(&outbound.kind, OutboundKind::Hysteria2(_)) {
                ignored_list.push("up_mbps");
            }
            reject_ignored_fields(
                &outbound.raw,
                &format!("outbounds[{}]", outbound.tag),
                &ignored_list,
            )?;
            if let Some(network) = outbound.raw.get("network").and_then(|v| v.as_str()) {
                if network != "tcp" && !network.is_empty() {
                    return Err(ConfigError::unsupported(
                        format!("outbounds[{}].network", outbound.tag),
                        format!(
                            "outbound network restriction `{network}` is not implemented (both TCP and UDP are always available)"
                        ),
                    ));
                }
            }
        }
        self.check_detour_cycles()?;
        Ok(())
    }

    fn check_detour_cycles(&self) -> Result<(), ConfigError> {
        let mut edges: HashMap<&str, Vec<&str>> = HashMap::new();
        for outbound in &self.outbounds {
            let mut targets = Vec::new();
            if let Some(members) = outbound.group_members() {
                targets.extend(members.iter().map(|s| s.as_str()));
            }
            if let Some(detour) = outbound_detour(outbound) {
                targets.push(detour);
            }
            edges.insert(outbound.tag.as_str(), targets);
        }
        fn visit<'a>(
            node: &'a str,
            edges: &HashMap<&'a str, Vec<&'a str>>,
            visiting: &mut HashSet<&'a str>,
            done: &mut HashSet<&'a str>,
        ) -> Result<(), &'a str> {
            if done.contains(node) {
                return Ok(());
            }
            if !visiting.insert(node) {
                return Err(node);
            }
            for next in edges.get(node).cloned().unwrap_or_default() {
                if edges.contains_key(next) {
                    visit(next, edges, visiting, done)?;
                }
            }
            visiting.remove(node);
            done.insert(node);
            Ok(())
        }
        let mut done = HashSet::new();
        for tag in edges.keys() {
            let mut visiting = HashSet::new();
            if let Err(cycle) = visit(tag, &edges, &mut visiting, &mut done) {
                return Err(ConfigError::invalid(
                    format!("outbounds[{cycle}]"),
                    "outbound detour/group chain contains a cycle",
                ));
            }
        }
        Ok(())
    }

    fn validate_dns(&self) -> Result<(), ConfigError> {
        let mut tags = HashSet::new();
        for server in &self.dns.servers {
            if server.tag.is_empty() {
                return Err(ConfigError::invalid(
                    "dns.servers",
                    "every DNS server requires a `tag`",
                ));
            }
            if !tags.insert(server.tag.clone()) {
                return Err(ConfigError::DuplicateTag {
                    kind: "dns server",
                    tag: server.tag.clone(),
                });
            }
            let kind = server.resolve_type()?;
            if !SUPPORTED_DNS_TYPES.contains(&kind.as_str()) {
                return Err(ConfigError::unsupported(
                    format!("dns.servers[{}]", server.tag),
                    format!("DNS transport `{kind}` is not implemented"),
                ));
            }
            match kind.as_str() {
                "udp" | "tcp" => {
                    require_dns_host(server)?;
                }
                "tls" | "https" | "quic" | "h3" => {
                    require_dns_host(server)?;
                }
                "hosts" => {
                    if server.path.is_none() && server.predefined.is_none() {
                        return Err(ConfigError::invalid(
                            format!("dns.servers[{}]", server.tag),
                            "hosts transport requires `path` or `predefined`",
                        ));
                    }
                }
                "fakeip" => {
                    validate_cidr(
                        server.inet4_range.as_deref().unwrap_or("198.18.0.0/15"),
                        "dns.fakeip.inet4_range",
                    )?;
                    if let Some(r) = &server.inet6_range {
                        validate_cidr(r, "dns.fakeip.inet6_range")?;
                    }
                }
                _ => {}
            }
            if let Some(detour) = &server.detour {
                if !self.outbound_tags().contains(detour.as_str()) {
                    return Err(ConfigError::UnknownReference {
                        kind: "outbound",
                        tag: detour.clone(),
                        context: format!("dns.servers[{}].detour", server.tag),
                    });
                }
            }
            if let Some(timeout) = server.timeout {
                if timeout.is_zero() {
                    return Err(ConfigError::invalid(
                        format!("dns.servers[{}].timeout", server.tag),
                        "must be greater than zero",
                    ));
                }
            }
            // These upstream socket options are parsed for sing-box compatibility but the
            // resolver does not apply them yet. Reject non-default values instead of silently
            // ignoring them (a wrong source interface/bind address can leak traffic or break
            // policy routing).
            for (field, set) in [
                (
                    "bind_interface",
                    server
                        .bind_interface
                        .as_deref()
                        .is_some_and(|v| !v.is_empty()),
                ),
                (
                    "inet4_bind_address",
                    server
                        .inet4_bind_address
                        .as_deref()
                        .is_some_and(|v| !v.is_empty()),
                ),
                (
                    "inet6_bind_address",
                    server
                        .inet6_bind_address
                        .as_deref()
                        .is_some_and(|v| !v.is_empty()),
                ),
                (
                    "interface",
                    server.interface.as_deref().is_some_and(|v| !v.is_empty()),
                ),
                (
                    "headers",
                    server.headers.as_ref().is_some_and(|v| !v.is_empty()),
                ),
                (
                    "strategy",
                    server.strategy.as_deref().is_some_and(|v| !v.is_empty()),
                ),
                ("idle_timeout", server.idle_timeout.is_some()),
            ] {
                if set {
                    return Err(ConfigError::unsupported(
                        format!("dns.servers[{}].{field}", server.tag),
                        "this DNS upstream socket option is not implemented in this build",
                    ));
                }
            }
        }
        if self.dns.independent_cache {
            return Err(ConfigError::unsupported(
                "dns.independent_cache",
                "independent per-server cache is not implemented; the shared engine cache is used",
            ));
        }
        for group in &self.dns.groups {
            if group.tag.is_empty() {
                return Err(ConfigError::invalid(
                    "dns.groups",
                    "every DNS group requires a `tag`",
                ));
            }
            if !tags.insert(group.tag.clone()) {
                return Err(ConfigError::DuplicateTag {
                    kind: "dns group",
                    tag: group.tag.clone(),
                });
            }
            if group.servers.is_empty() {
                return Err(ConfigError::invalid(
                    format!("dns.groups[{}]", group.tag),
                    "a DNS group requires at least one member in `servers`",
                ));
            }
            for member in &group.servers {
                if !tags.contains(member.as_str()) {
                    return Err(ConfigError::UnknownReference {
                        kind: "dns server",
                        tag: member.clone(),
                        context: format!("dns.groups[{}].servers", group.tag),
                    });
                }
                if self.dns.groups.iter().any(|g| &g.tag == member) {
                    return Err(ConfigError::invalid(
                        format!("dns.groups[{}]", group.tag),
                        "groups may not contain other groups as members",
                    ));
                }
            }
            if let Some(capacity) = group.cache_capacity {
                if capacity == 0 {
                    return Err(ConfigError::invalid(
                        format!("dns.groups[{}].cache_capacity", group.tag),
                        "must be greater than zero",
                    ));
                }
            }
            if let Some(strategy) = &group.strategy {
                validate_strategy(strategy, &format!("dns.groups[{}].strategy", group.tag))?;
            }
        }
        if let Some(final_server) = &self.dns.final_server {
            if !tags.contains(final_server.as_str()) {
                return Err(ConfigError::UnknownReference {
                    kind: "dns server",
                    tag: final_server.clone(),
                    context: "dns.final".into(),
                });
            }
        }
        if let Some(strategy) = &self.dns.strategy {
            validate_strategy(strategy, "dns.strategy")?;
        }
        if let Some(prewarm) = &self.dns.prewarm {
            if prewarm.domains.is_empty() {
                return Err(ConfigError::invalid(
                    "dns.prewarm.domains",
                    "prewarm requires at least one domain to keep warm",
                ));
            }
            if prewarm.domains.iter().any(|d| d.trim().is_empty()) {
                return Err(ConfigError::invalid(
                    "dns.prewarm.domains",
                    "prewarm domains must not contain empty entries",
                ));
            }
            if let Some(interval) = &prewarm.interval {
                if interval.get().is_zero() {
                    return Err(ConfigError::invalid(
                        "dns.prewarm.interval",
                        "prewarm interval must be greater than zero",
                    ));
                }
            }
        }
        for server in &self.dns.proxy_server_nameserver {
            let kind = server.resolve_type()?;
            if !matches!(
                kind.as_str(),
                "udp" | "tcp" | "tls" | "https" | "quic" | "h3"
            ) {
                return Err(ConfigError::unsupported(
                    format!("dns.proxy_server_nameserver[{}]", server.tag),
                    format!(
                        "proxy-server nameserver transport `{kind}` is not usable for node-domain resolution"
                    ),
                ));
            }
            require_dns_host(server)?;
            if server.detour.is_some() {
                return Err(ConfigError::invalid(
                    format!("dns.proxy_server_nameserver[{}].detour", server.tag),
                    "proxy-server nameservers always resolve DIRECT; detour would create a resolution loop",
                ));
            }
        }
        if let Some(tls) = &self.dns.tls {
            if tls.enabled {
                if !self.dns.tcp {
                    return Err(ConfigError::invalid(
                        "dns.tcp",
                        "DNS over TLS needs dns.tcp = true",
                    ));
                }
                if self.dns.listen_port.is_none() {
                    return Err(ConfigError::invalid(
                        "dns.listen_port",
                        "DNS over TLS needs dns.listen_port",
                    ));
                }
                require_inbound_certificate(
                    tls.certificate_path.as_deref(),
                    tls.key_path.as_deref(),
                    "dns",
                )?;
            }
        }
        if let Some(port) = self.dns.doh_listen_port {
            if port == 0 {
                return Err(ConfigError::invalid(
                    "dns.doh_listen_port",
                    "must be greater than zero",
                ));
            }
            if let Some(path) = &self.dns.doh_path {
                if !path.starts_with('/') {
                    return Err(ConfigError::invalid("dns.doh_path", "must start with `/`"));
                }
            }
        }
        if let Some(port) = self.dns.listen_port {
            if port == 0 {
                return Err(ConfigError::invalid(
                    "dns.listen_port",
                    "must be greater than zero",
                ));
            }
            if !self.dns.udp && !self.dns.tcp {
                return Err(ConfigError::invalid(
                    "dns",
                    "at least one of `udp`/`tcp` must be enabled",
                ));
            }
        }
        if let Some(capacity) = self.dns.cache_capacity {
            if capacity == 0 {
                return Err(ConfigError::invalid(
                    "dns.cache_capacity",
                    "must be greater than zero",
                ));
            }
        }
        if let Some(timeout) = self.dns.timeout {
            if timeout.is_zero() {
                return Err(ConfigError::invalid(
                    "dns.timeout",
                    "must be greater than zero",
                ));
            }
        }
        let mut seen_tags: HashSet<&str> = HashSet::new();
        for tag in self
            .dns
            .server_tags()
            .into_iter()
            .chain(self.route.rule_set.iter().map(|r| r.tag.as_str()))
        {
            if !seen_tags.insert(tag) {
                return Err(ConfigError::invalid(
                    "dns/route",
                    format!("duplicate tag `{tag}`"),
                ));
            }
        }
        for rule in &self.dns.rules {
            validate_dns_rule(rule, &tags, &self.dns)?;
        }
        Ok(())
    }

    fn validate_route(&self) -> Result<(), ConfigError> {
        let outbounds = self.outbound_tags();
        if let Some(final_outbound) = &self.route.final_outbound {
            if !outbounds.contains(final_outbound.as_str()) {
                return Err(ConfigError::UnknownReference {
                    kind: "outbound",
                    tag: final_outbound.clone(),
                    context: "route.final".into(),
                });
            }
        }
        if let Some(iface) = &self.route.default_interface {
            if iface.is_empty() {
                return Err(ConfigError::invalid(
                    "route.default_interface",
                    "must not be empty",
                ));
            }
        }
        for (name, geo) in [
            ("geoip", self.route.geoip.as_ref()),
            ("geosite", self.route.geosite.as_ref()),
        ] {
            if let Some(geo) = geo {
                if geo
                    .path
                    .as_deref()
                    .is_some_and(|path| path.trim().is_empty())
                {
                    return Err(ConfigError::invalid(
                        format!("route.{name}.path"),
                        "must not be empty",
                    ));
                }
                if let Some(url) = &geo.download_url {
                    validate_url(url, &format!("route.{name}.download_url"))?;
                }
                for (idx, url) in geo.download_urls.iter().enumerate() {
                    validate_url(url, &format!("route.{name}.download_urls[{idx}]"))?;
                }
                if geo
                    .download_detour
                    .as_deref()
                    .is_some_and(|v| !v.trim().is_empty())
                {
                    return Err(ConfigError::unsupported(
                        format!("route.{name}.download_detour"),
                        "geo database downloads always use the direct network path; remove download_detour",
                    ));
                }
            }
        }
        let mut rule_set_tags = HashSet::new();
        for set in &self.route.rule_set {
            validate_rule_set(set)?;
            if !rule_set_tags.insert(set.tag.clone()) {
                return Err(ConfigError::DuplicateTag {
                    kind: "rule set",
                    tag: set.tag.clone(),
                });
            }
        }
        for (idx, rule) in self.route.rules.iter().enumerate() {
            validate_rule(
                rule,
                &outbounds,
                &rule_set_tags,
                &format!("route.rules[{idx}]"),
                false,
            )?;
        }
        Ok(())
    }

    fn validate_testing_recovery(&self) -> Result<(), ConfigError> {
        // Only parallelism/timeout/history_capacity are consumed by the probe engine. The rest
        // of the section describes a scheduled-testing feature that does not exist; rejecting
        // explicit values is preferable to parsing them and doing nothing.
        if let Some(table) = self.raw.get("testing").and_then(|v| v.as_table()) {
            for key in [
                "test_dns",
                "test_tcp",
                "test_tls",
                "test_http",
                "test_quic",
                "test_udp",
                "test_icmp",
                "test_download",
                "degraded_rtt_ms",
                "unhealthy_loss_ratio",
            ] {
                if table.contains_key(key) {
                    return Err(ConfigError::unsupported(
                        format!("testing.{key}"),
                        "scheduled endpoint testing is not implemented; only \
                         testing.parallelism/timeout/history_capacity are consumed",
                    ));
                }
            }
        }
        let t = &self.testing;
        if t.enabled {
            if t.parallelism == 0 || t.parallelism > 1024 {
                return Err(ConfigError::invalid(
                    "testing.parallelism",
                    "must be within 1..=1024",
                ));
            }
            if t.interval.is_zero() {
                return Err(ConfigError::invalid(
                    "testing.interval",
                    "must be greater than zero",
                ));
            }
            if t.timeout.is_zero() {
                return Err(ConfigError::invalid(
                    "testing.timeout",
                    "must be greater than zero",
                ));
            }
            validate_url(&t.test_url, "testing.test_url")?;
            if !(0.0..=1.0).contains(&t.unhealthy_loss_ratio) {
                return Err(ConfigError::invalid(
                    "testing.unhealthy_loss_ratio",
                    "must be within 0..=1",
                ));
            }
        }
        let r = &self.recovery;
        if !BACKOFF_MODES.contains(&r.backoff.as_str()) {
            return Err(ConfigError::invalid(
                "recovery.backoff",
                format!("`{}` is not one of {:?}", r.backoff, BACKOFF_MODES),
            ));
        }
        if r.max_retries == 0 {
            return Err(ConfigError::invalid(
                "recovery.max_retries",
                "must be greater than zero",
            ));
        }
        if r.max_backoff.is_zero() || r.retry_interval.is_zero() {
            return Err(ConfigError::invalid(
                "recovery.backoff",
                "intervals must be greater than zero",
            ));
        }
        Ok(())
    }
}

fn outbound_detour(outbound: &Outbound) -> Option<&str> {
    match &outbound.kind {
        OutboundKind::Direct(o) => o.detour.as_deref(),
        OutboundKind::Socks(o) => o.detour.as_deref(),
        OutboundKind::Http(o) => o.detour.as_deref(),
        OutboundKind::Shadowsocks(o) => o.detour.as_deref(),
        OutboundKind::Vmess(o) => o.detour.as_deref(),
        OutboundKind::Naive(o) => o.detour.as_deref(),
        OutboundKind::AnyTls(o) => o.detour.as_deref(),
        OutboundKind::Hysteria2(o) => o.detour.as_deref(),
        OutboundKind::Tuic(o) => o.detour.as_deref(),
        OutboundKind::ShadowTls(o) => o.detour.as_deref(),
        OutboundKind::Vless(o) => o.detour.as_deref(),
        OutboundKind::Trojan(o) => o.detour.as_deref(),
        OutboundKind::Ssh(o) => o.detour.as_deref(),
        OutboundKind::Tor(o) => o.detour.as_deref(),
        OutboundKind::WireGuard(o) => o.detour.as_deref(),
        OutboundKind::Warp(o) => o.detour.as_deref(),
        OutboundKind::Reality(o) => o.detour.as_deref(),
        OutboundKind::Selector(o) | OutboundKind::Fallback(o) => o.detour.as_deref(),
        OutboundKind::UrlTest(o) => o.detour.as_deref(),
        OutboundKind::LoadBalance(o) => o.detour.as_deref(),
        OutboundKind::Block => None,
    }
}

fn require_port(port: Option<u16>, tag: &str) -> Result<(), ConfigError> {
    match port {
        Some(0) | None => Err(ConfigError::invalid(
            format!("inbounds[{tag}]"),
            "`listen_port` is required and must be non-zero",
        )),
        _ => Ok(()),
    }
}

/// Rejects fields that are parsed for schema parity but have no implementation behind them.
/// Silently accepting them would make a configuration look effective when it is not.
fn reject_ignored_fields(
    raw: &toml::Table,
    context: &str,
    fields: &[&str],
) -> Result<(), ConfigError> {
    use toml::Value;
    for field in fields {
        let Some(value) = raw.get(*field) else {
            continue;
        };
        let is_default = match value {
            Value::Boolean(v) => !*v,
            Value::String(v) => v.is_empty(),
            Value::Integer(v) => *v == 0,
            Value::Float(v) => *v == 0.0,
            Value::Array(v) => v.is_empty(),
            Value::Table(v) => v.is_empty(),
            Value::Datetime(_) => false,
        };
        if !is_default {
            return Err(ConfigError::unsupported(
                format!("{context}.{field}"),
                "this field is not implemented in this build; remove it (see docs/FEATURE_MATRIX.md)",
            ));
        }
    }
    Ok(())
}

/// Resolve a `listen` value to the host the runtime will actually bind, matching `build.rs`
/// (omitted -> `127.0.0.1`, empty -> `0.0.0.0`).
fn canonical_listen_host(listen: Option<&str>) -> String {
    match listen.map(str::trim).filter(|h| !h.is_empty()) {
        None => "127.0.0.1".to_string(),
        Some("localhost") => "127.0.0.1".to_string(),
        Some(h) => h.to_ascii_lowercase(),
    }
}

/// True if a bind to `host` would collide with a bind to `other` on the same port.
/// A wildcard covers every address of its own family, so `0.0.0.0` conflicts with any IPv4
/// literal but not with an IPv6 one (those are independent sockets).
fn listen_hosts_conflict(host: &str, other: &str) -> bool {
    if host == other {
        return true;
    }
    let is_v4 = |h: &str| h.parse::<std::net::Ipv4Addr>().is_ok();
    let is_v6 = |h: &str| h.parse::<std::net::Ipv6Addr>().is_ok();
    match (host, other) {
        ("0.0.0.0", h) | (h, "0.0.0.0") => is_v4(h),
        ("::", h) | (h, "::") => is_v6(h),
        _ => false,
    }
}

fn register_listener(
    listeners: &mut HashSet<(String, u16, &'static str)>,
    listen: Option<&str>,
    port: Option<u16>,
    network: &'static str,
    tag: &str,
) -> Result<(), ConfigError> {
    let Some(port) = port else { return Ok(()) };
    // Keying this set on the *raw* `listen` string meant `None`, `""`, `"localhost"` and an
    // explicit `127.0.0.1` all hashed differently even though several of them bind the very same
    // socket. The config then validated cleanly and the process died at bind time — with
    // `panic = "abort"` that kills the whole router, which is exactly what this check exists to
    // prevent. Canonicalise the host and compare wildcard overlap too.
    let host = canonical_listen_host(listen);
    if listeners
        .iter()
        .any(|(h, p, n)| *p == port && *n == network && listen_hosts_conflict(h, &host))
    {
        return Err(ConfigError::invalid(
            format!("inbounds[{tag}]"),
            format!(
                "listener on {host}:{port}/{network} collides with an already-configured inbound"
            ),
        ));
    }
    let key = (host, port, network);
    listeners.insert(key);
    Ok(())
}

fn require_inbound_certificate(
    cert: Option<&str>,
    key: Option<&str>,
    tag: &str,
) -> Result<(), ConfigError> {
    let cert = cert.ok_or_else(|| {
        ConfigError::invalid(
            format!("inbounds[{tag}].tls"),
            "`certificate_path` is required when TLS is enabled",
        )
    })?;
    let key = key.ok_or_else(|| {
        ConfigError::invalid(
            format!("inbounds[{tag}].tls"),
            "`key_path` is required when TLS is enabled",
        )
    })?;
    for path in [cert, key] {
        if !std::path::Path::new(path).exists() {
            return Err(ConfigError::invalid(
                format!("inbounds[{tag}].tls"),
                format!("file `{path}` does not exist"),
            ));
        }
    }
    Ok(())
}

fn validate_users(users: &[crate::inbound::AuthUser], tag: &str) -> Result<(), ConfigError> {
    for user in users {
        if user.username.is_empty() {
            return Err(ConfigError::invalid(
                format!("inbounds[{tag}].users"),
                "username must not be empty",
            ));
        }
    }
    Ok(())
}

fn require_server(server: &str, tag: &str) -> Result<(), ConfigError> {
    if server.trim().is_empty() {
        return Err(ConfigError::invalid(
            format!("outbounds[{tag}]"),
            "`server` must not be empty",
        ));
    }
    Ok(())
}

fn require_dns_host(server: &DnsServer) -> Result<(), ConfigError> {
    if server.upstream_host().unwrap_or_default().is_empty() {
        return Err(ConfigError::invalid(
            format!("dns.servers[{}]", server.tag),
            "missing upstream host",
        ));
    }
    Ok(())
}

fn check_detour(
    tags: &std::collections::BTreeSet<&str>,
    detour: Option<&str>,
    tag: &str,
) -> Result<(), ConfigError> {
    if let Some(detour) = detour {
        if detour == tag {
            return Err(ConfigError::invalid(
                format!("outbounds[{tag}].detour"),
                "detour must not reference itself",
            ));
        }
        if !tags.contains(detour) {
            return Err(ConfigError::UnknownReference {
                kind: "outbound",
                tag: detour.to_string(),
                context: format!("outbounds[{tag}].detour"),
            });
        }
    }
    Ok(())
}

fn validate_group(
    members: &[String],
    tag: &str,
    tags: &std::collections::BTreeSet<&str>,
) -> Result<(), ConfigError> {
    if members.is_empty() {
        return Err(ConfigError::invalid(
            format!("outbounds[{tag}]"),
            "group requires at least one outbound",
        ));
    }
    for member in members {
        if member == tag {
            return Err(ConfigError::invalid(
                format!("outbounds[{tag}]"),
                "group must not contain itself",
            ));
        }
        if !tags.contains(member.as_str()) {
            return Err(ConfigError::UnknownReference {
                kind: "outbound",
                tag: member.clone(),
                context: format!("outbounds[{tag}].outbounds"),
            });
        }
    }
    Ok(())
}

fn validate_tls(tls: Option<&OutboundTlsOptions>, tag: &str) -> Result<(), ConfigError> {
    validate_tls_with_reality(tls, tag, false)
}

fn validate_tls_with_reality(
    tls: Option<&OutboundTlsOptions>,
    tag: &str,
    allow_reality_utls: bool,
) -> Result<(), ConfigError> {
    let Some(tls) = tls else { return Ok(()) };
    if let Some(utls) = &tls.utls {
        if utls.enabled {
            if !allow_reality_utls {
                return Err(ConfigError::unsupported(
                    format!("outbounds[{tag}].tls.utls"),
                    "uTLS fingerprint impersonation is not implemented",
                ));
            }
            if let Some(fp) = utls.fingerprint.as_deref().filter(|s| !s.is_empty()) {
                if !matches!(
                    fp.trim().to_ascii_lowercase().as_str(),
                    "chrome" | "chromium" | "firefox" | "safari"
                ) {
                    return Err(ConfigError::unsupported(
                        format!("outbounds[{tag}].tls.utls.fingerprint"),
                        format!("unsupported uTLS fingerprint `{fp}` (chrome/firefox/safari)"),
                    ));
                }
            }
        }
    }
    if let Some(reality) = &tls.reality {
        if reality.enabled {
            if !allow_reality_utls {
                return Err(ConfigError::unsupported(
                    format!("outbounds[{tag}].tls.reality"),
                    "REALITY transport is not implemented",
                ));
            }
            if reality
                .public_key
                .as_deref()
                .map(|s| s.trim().is_empty())
                .unwrap_or(true)
            {
                return Err(ConfigError::invalid(
                    format!("outbounds[{tag}].tls.reality.public_key"),
                    "REALITY requires `public_key`",
                ));
            }
        }
    }
    if let Some(ech) = &tls.ech {
        if ech.enabled {
            return Err(ConfigError::unsupported(
                format!("outbounds[{tag}].tls.ech"),
                "ECH is not implemented",
            ));
        }
    }
    if let Some(frag) = &tls.fragment {
        if frag.enabled {
            return Err(ConfigError::unsupported(
                format!("outbounds[{tag}].tls.fragment"),
                "TLS record fragmentation is not implemented",
            ));
        }
    }
    for version in [tls.min_version.as_deref(), tls.max_version.as_deref()]
        .into_iter()
        .flatten()
    {
        if !matches!(version, "1.0" | "1.1" | "1.2" | "1.3") {
            return Err(ConfigError::invalid(
                format!("outbounds[{tag}].tls"),
                format!("unsupported TLS version `{version}`"),
            ));
        }
    }
    if let Some(cert) = &tls.certificate_path {
        if !std::path::Path::new(cert).exists() {
            return Err(ConfigError::invalid(
                format!("outbounds[{tag}].tls"),
                format!("certificate file `{cert}` does not exist"),
            ));
        }
    }
    // These materials are parsed/validated but no outbound TLS stack consumes them yet: every
    // outbound builds its rustls config from `insecure`/`alpn` only. Silently ignoring a pinned
    // CA or client certificate downgrades the operator's security model.
    let unsupported_material = [
        ("certificate", tls.certificate.is_some()),
        (
            "certificate_path",
            tls.certificate_path
                .as_deref()
                .is_some_and(|v| !v.is_empty()),
        ),
        (
            "client_certificate",
            tls.client_certificate.is_some()
                || tls
                    .client_certificate_path
                    .as_deref()
                    .is_some_and(|v| !v.is_empty()),
        ),
        (
            "client_key",
            tls.client_key.is_some()
                || tls
                    .client_key_path
                    .as_deref()
                    .is_some_and(|v| !v.is_empty()),
        ),
        (
            "min_version",
            tls.min_version.as_deref().is_some_and(|v| !v.is_empty()),
        ),
        (
            "max_version",
            tls.max_version.as_deref().is_some_and(|v| !v.is_empty()),
        ),
    ];
    let reality_forces_tls13 = tls.reality.as_ref().is_some_and(|r| r.enabled);
    for (field, set) in unsupported_material {
        // REALITY always negotiates TLS 1.3, so version fields are harmless there.
        if reality_forces_tls13 && matches!(field, "min_version" | "max_version") {
            continue;
        }
        if set {
            return Err(ConfigError::unsupported(
                format!("outbounds[{tag}].tls.{field}"),
                "custom trust anchors, client certificates and TLS version pinning are not plumbed to the outbound TLS stack",
            ));
        }
    }
    Ok(())
}

/// VLESS and Trojan support the native WebSocket and V2Ray HTTP Upgrade transports in addition
/// to plain TCP. Other protocols (VMess, ...) still go through the strict `validate_transport`.
fn validate_transport_ws(
    transport: Option<&TransportOptions>,
    tag: &str,
) -> Result<(), ConfigError> {
    let Some(transport) = transport else {
        return Ok(());
    };
    let ty = transport.transport_type.as_str();
    match ty {
        TRANSPORT_TCP => Ok(()),
        TRANSPORT_WS | TRANSPORT_HTTPUPGRADE | TRANSPORT_HTTP => {
            if transport.path.as_deref().unwrap_or("").is_empty() {
                return Err(ConfigError::invalid(
                    format!("outbounds[{tag}].transport"),
                    format!("{ty} transport requires `path`"),
                ));
            }
            Ok(())
        }
        TRANSPORT_GRPC | TRANSPORT_HTTP2 => Ok(()),
        // QUIC is a native transport (UDP + TLS 1.3 owned by quinn); no `path` needed. TLS must
        // still be configured (see the outbound TLS validation) so QUIC has a certificate chain.
        TRANSPORT_QUIC => Ok(()),
        other => Err(ConfigError::unsupported(
            format!("outbounds[{tag}].transport"),
            format!(
                "transport `{other}` is not implemented for this protocol in this build (tcp, ws, httpupgrade, grpc, http2, quic)"
            ),
        )),
    }
}

fn validate_transport(transport: Option<&TransportOptions>, tag: &str) -> Result<(), ConfigError> {
    let Some(transport) = transport else {
        return Ok(());
    };
    let ty = transport.transport_type.as_str();
    match ty {
        TRANSPORT_TCP => {}
        TRANSPORT_WS
        | TRANSPORT_HTTPUPGRADE
        | TRANSPORT_HTTP
        | TRANSPORT_GRPC
        | TRANSPORT_HTTP2
        | TRANSPORT_QUIC => {
            return Err(ConfigError::unsupported(
                format!("outbounds[{tag}].transport"),
                format!("transport `{ty}` is not implemented in this build (only tcp)"),
            ))
        }
        other => {
            return Err(ConfigError::invalid(
                format!("outbounds[{tag}].transport"),
                format!("unknown transport type `{other}`"),
            ))
        }
    }
    if ty == TRANSPORT_HTTPUPGRADE && transport.path.as_deref().unwrap_or("").is_empty() {
        return Err(ConfigError::invalid(
            format!("outbounds[{tag}].transport"),
            "httpupgrade requires `path`",
        ));
    }
    Ok(())
}

fn validate_uuid(uuid: &str, tag: &str) -> Result<(), ConfigError> {
    let ok = uuid.len() == 36
        && uuid.chars().filter(|c| *c == '-').count() == 4
        && uuid.chars().all(|c| c == '-' || c.is_ascii_hexdigit());
    if !ok {
        return Err(ConfigError::invalid(
            format!("outbounds[{tag}].uuid"),
            format!("`{uuid}` is not a valid UUID"),
        ));
    }
    Ok(())
}

fn validate_strategy(strategy: &str, context: &str) -> Result<(), ConfigError> {
    if !STRATEGIES.contains(&strategy) {
        return Err(ConfigError::invalid(
            context,
            format!("unknown strategy `{strategy}`"),
        ));
    }
    Ok(())
}

fn validate_cidr(cidr: &str, context: &str) -> Result<(), ConfigError> {
    cidr.parse::<ipnet::IpNet>()
        .map_err(|e| ConfigError::invalid(context, format!("invalid CIDR `{cidr}`: {e}")))?;
    Ok(())
}

pub fn validate_url(url: &str, context: &str) -> Result<(), ConfigError> {
    let parsed = url::Url::parse(url)
        .map_err(|e| ConfigError::invalid(context, format!("invalid URL `{url}`: {e}")))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(ConfigError::invalid(
            context,
            format!("`{url}` must be an http(s) URL"),
        ));
    }
    if parsed.host_str().is_none() {
        return Err(ConfigError::invalid(
            context,
            format!("`{url}` is missing a host"),
        ));
    }
    Ok(())
}

fn validate_rule_set(set: &RuleSetOptions) -> Result<(), ConfigError> {
    if set.tag.is_empty() {
        return Err(ConfigError::invalid(
            "route.rule_set",
            "rule set requires a `tag`",
        ));
    }
    let set_type = if set.set_type.is_empty() {
        RULESET_INLINE
    } else {
        set.set_type.as_str()
    };
    match set_type {
        RULESET_INLINE => {
            if set.rules.as_ref().map(|r| r.is_empty()).unwrap_or(true) {
                return Err(ConfigError::invalid(
                    format!("route.rule_set[{}]", set.tag),
                    "inline rule set requires non-empty `rules`",
                ));
            }
            if set.update_interval.is_some() {
                return Err(ConfigError::unsupported(
                    format!("route.rule_set[{}].update_interval", set.tag),
                    "inline rule sets are static; update_interval only applies to local/remote sets",
                ));
            }
        }
        RULESET_LOCAL => {
            if set.path.is_none() {
                return Err(ConfigError::invalid(
                    format!("route.rule_set[{}]", set.tag),
                    "local rule set requires `path`",
                ));
            }
            validate_rule_set_format_and_behavior(set)?;
        }
        RULESET_REMOTE => {
            if set.url.is_none() {
                return Err(ConfigError::invalid(
                    format!("route.rule_set[{}]", set.tag),
                    "remote rule set requires `url`",
                ));
            }
            if let Some(url) = &set.url {
                validate_url(url, &format!("route.rule_set[{}].url", set.tag))?;
            }
            validate_rule_set_format_and_behavior(set)?;
        }
        other => {
            return Err(ConfigError::invalid(
                format!("route.rule_set[{}].type", set.tag),
                format!("unknown rule set type `{other}`"),
            ))
        }
    }
    if let Some(interval) = &set.update_interval {
        if interval.get().is_zero() {
            return Err(ConfigError::invalid(
                format!("route.rule_set[{}].update_interval", set.tag),
                "must be greater than zero",
            ));
        }
    }
    for (field, set_value) in [
        (
            "download_detour",
            set.download_detour
                .as_deref()
                .is_some_and(|v| !v.trim().is_empty()),
        ),
        (
            "http_client",
            set.http_client
                .as_deref()
                .is_some_and(|v| !v.trim().is_empty()),
        ),
    ] {
        if set_value {
            return Err(ConfigError::unsupported(
                format!("route.rule_set[{}].{field}", set.tag),
                "remote rule set downloads always use the direct network path; remove this field",
            ));
        }
    }
    Ok(())
}

fn validate_rule_set_format_and_behavior(set: &RuleSetOptions) -> Result<(), ConfigError> {
    let format = set.effective_format();
    if !matches!(
        format,
        FORMAT_SOURCE | FORMAT_BINARY | FORMAT_YAML | FORMAT_TEXT
    ) {
        return Err(ConfigError::invalid(
            format!("route.rule_set[{}].format", set.tag),
            "format must be `source`, `binary`, `yaml`, or `text`",
        ));
    }
    if let Some(behavior) = set.behavior.as_deref() {
        if !matches!(
            behavior,
            BEHAVIOR_DOMAIN | BEHAVIOR_IPCIDR | BEHAVIOR_CLASSICAL
        ) {
            return Err(ConfigError::invalid(
                format!("route.rule_set[{}].behavior", set.tag),
                "behavior must be `domain`, `ipcidr`, or `classical`",
            ));
        }
    }
    Ok(())
}

fn validate_dns_rule(
    rule: &Rule,
    server_tags: &HashSet<String>,
    _dns: &crate::dns::DnsOptions,
) -> Result<(), ConfigError> {
    validate_common_rule(rule, "dns.rules", false)?;
    let action = rule.action.as_deref();
    if action.is_none() && rule.server.is_none() && rule.outbound.is_none() {
        return Err(ConfigError::invalid(
            "dns.rules",
            "DNS rule requires `server` or `action`",
        ));
    }
    if let Some(action) = action {
        if action == "predefined" {
            return Err(ConfigError::unsupported(
                "dns.rules.action",
                "DNS rule action `predefined` is not implemented; use explicit `server` or `action = \"reject\"` rules",
            ));
        }
        if !matches!(action, "route" | "reject") {
            return Err(ConfigError::invalid(
                "dns.rules",
                format!("DNS rule action `{action}` is not valid"),
            ));
        }
    }
    if let Some(server) = &rule.server {
        if !server_tags.contains(server) {
            return Err(ConfigError::UnknownReference {
                kind: "dns server",
                tag: server.clone(),
                context: "dns.rules.server".into(),
            });
        }
    }
    if rule.ip_cidr.is_some() {
        return Err(ConfigError::unsupported(
            "dns.rules.ip_cidr",
            "matching resolved response addresses in DNS rules is not implemented",
        ));
    }
    if rule.rewrite_ttl.is_some() {
        return Err(ConfigError::unsupported(
            "dns.rules.rewrite_ttl",
            "TTL rewriting is not implemented",
        ));
    }
    Ok(())
}

fn validate_rule(
    rule: &Rule,
    outbounds: &std::collections::BTreeSet<&str>,
    rule_sets: &HashSet<String>,
    context: &str,
    dns: bool,
) -> Result<(), ConfigError> {
    validate_common_rule(rule, context, dns)?;
    if rule.is_logical() {
        let mode = rule.mode.as_deref().unwrap_or("");
        if mode != "and" && mode != "or" {
            return Err(ConfigError::invalid(
                format!("{context}.mode"),
                "logical rule mode must be `and` or `or`",
            ));
        }
        if rule.rules.as_ref().map(|r| r.is_empty()).unwrap_or(true) {
            return Err(ConfigError::invalid(
                format!("{context}.rules"),
                "logical rule requires nested rules",
            ));
        }
        if let Some(nested) = &rule.rules {
            for (i, child) in nested.iter().enumerate() {
                validate_rule(
                    child,
                    outbounds,
                    rule_sets,
                    &format!("{context}.rules[{i}]"),
                    dns,
                )?;
            }
        }
    } else if rule.rule_type.is_empty() || rule.rule_type == "default" {
        if !rule.has_matcher() {
            return Err(ConfigError::invalid(
                context,
                "rule requires at least one match condition",
            ));
        }
    } else {
        return Err(ConfigError::invalid(
            format!("{context}.type"),
            format!("unknown rule type `{}`", rule.rule_type),
        ));
    }

    let action = rule.action.as_deref();
    if let Some(action) = action {
        if !matches!(
            action,
            "route" | "reject" | "hijack-dns" | "sniff" | "resolve" | "bypass"
        ) {
            return Err(ConfigError::invalid(
                format!("{context}.action"),
                format!("unknown action `{action}`"),
            ));
        }
        if action == "route" && rule.outbound.is_none() {
            return Err(ConfigError::invalid(
                context.to_string(),
                "action `route` requires `outbound`",
            ));
        }
        if matches!(action, "hijack-dns" | "sniff" | "resolve") {
            // These actions were accepted at validation time but the router fell through to
            // later rules (the matched rule did not take effect). Reject them honestly instead
            // of silently rewriting routing policy.
            return Err(ConfigError::unsupported(
                format!("{context}.action"),
                format!(
                    "routing rule action `{action}` is not implemented in this build;                      remove the rule or use `route` / `reject` / `bypass`"
                ),
            ));
        }
    }
    if let Some(outbound) = &rule.outbound {
        if !outbounds.contains(outbound.as_str()) {
            return Err(ConfigError::UnknownReference {
                kind: "outbound",
                tag: outbound.clone(),
                context: format!("{context}.outbound"),
            });
        }
    }
    if let Some(sets) = &rule.rule_set {
        for tag in sets {
            if !rule_sets.contains(tag) {
                return Err(ConfigError::UnknownReference {
                    kind: "rule set",
                    tag: tag.clone(),
                    context: format!("{context}.rule_set"),
                });
            }
        }
    }
    for cidr in rule
        .ip_cidr
        .iter()
        .chain(rule.source_ip_cidr.iter())
        .flatten()
    {
        validate_cidr(cidr, &format!("{context}.ip_cidr"))?;
    }
    for range in rule
        .port_range
        .iter()
        .chain(rule.source_port_range.iter())
        .flatten()
    {
        parse_port_range(range)
            .map_err(|e| ConfigError::invalid(format!("{context}.port_range"), e))?;
    }
    Ok(())
}

fn validate_common_rule(rule: &Rule, context: &str, dns: bool) -> Result<(), ConfigError> {
    // Platform-specific matchers are parsed but rejected where they cannot be honoured.
    if rule.package_name.is_some() || rule.package_name_regex.is_some() {
        return Err(ConfigError::unsupported(
            format!("{context}.package_name"),
            "Android package matching is only available on Android",
        ));
    }
    if rule.wifi_ssid.is_some() || rule.wifi_bssid.is_some() || rule.network_type.is_some() {
        return Err(ConfigError::unsupported(
            format!("{context}.network_type"),
            "Wi-Fi/network type matching requires platform APIs not available in this build",
        ));
    }
    if rule.network_is_expensive || rule.network_is_constrained {
        return Err(ConfigError::unsupported(
            context.to_string(),
            "network cost/constraint matching requires platform APIs not available in this build",
        ));
    }
    for (field, values) in [
        ("geoip", rule.geoip.as_deref()),
        ("geosite", rule.geosite.as_deref()),
        ("source_geoip", rule.source_geoip.as_deref()),
    ] {
        if let Some(values) = values {
            for value in values {
                let tag = value
                    .strip_prefix("geoip:")
                    .or_else(|| value.strip_prefix("geosite:"))
                    .unwrap_or(value);
                if tag.is_empty() {
                    return Err(ConfigError::invalid(
                        format!("{context}.{field}"),
                        "geo database tag must not be empty",
                    ));
                }
            }
        }
    }
    if rule.client.is_some() {
        return Err(ConfigError::unsupported(
            format!("{context}.client"),
            "client (application) matching is not implemented",
        ));
    }
    if dns && rule.protocol.is_some() {
        return Err(ConfigError::invalid(
            format!("{context}.protocol"),
            "protocol matching is not valid in DNS rules",
        ));
    }
    // Validate regexes eagerly so a bad pattern fails at reload time, not at connect time.
    for pattern in rule
        .domain_regex
        .iter()
        .chain(rule.process_path_regex.iter())
        .flatten()
    {
        regex::Regex::new(pattern).map_err(|e| {
            ConfigError::invalid(
                format!("{context}.regex"),
                format!("invalid regex `{pattern}`: {e}"),
            )
        })?;
    }
    Ok(())
}

pub fn parse_port_range(input: &str) -> Result<(u16, u16), String> {
    let s = input.trim();
    if let Some((a, b)) = s.split_once('-') {
        let start: u16 = a
            .trim()
            .parse()
            .map_err(|_| format!("invalid port range `{input}`"))?;
        let end: u16 = b
            .trim()
            .parse()
            .map_err(|_| format!("invalid port range `{input}`"))?;
        if start == 0 || end == 0 || start > end {
            return Err(format!("invalid port range `{input}`"));
        }
        Ok((start, end))
    } else if let Some((a, b)) = s.split_once(':') {
        parse_port_range(&format!("{a}-{b}"))
    } else {
        let port: u16 = s
            .parse()
            .map_err(|_| format!("invalid port range `{input}`"))?;
        if port == 0 {
            return Err(format!("invalid port `{input}`"));
        }
        Ok((port, port))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unsupported_context(toml: &str) -> String {
        match Config::parse_str(toml) {
            Err(ConfigError::Unsupported { context, .. }) => context,
            Err(other) => panic!("expected Unsupported, got {other:?}"),
            Ok(_) => panic!("expected Unsupported, config was accepted:\n{toml}"),
        }
    }

    /// Regression: `register_listener` keyed on the raw `listen` string, so an omitted
    /// `listen` (which `build.rs` binds as 127.0.0.1) and an explicit `listen = "127.0.0.1"`
    /// on the same port both validated and then aborted the process at bind time.
    #[test]
    fn listeners_that_resolve_to_the_same_socket_are_rejected() {
        let conflicting = r#"
[route]
final = "direct"

[[inbounds]]
tag = "a"
type = "socks"
listen = "127.0.0.1"
listen_port = 1080

[[inbounds]]
tag = "b"
type = "http"
listen_port = 1080

[[outbounds]]
tag = "direct"
type = "direct"
"#;
        let err = Config::parse_str(conflicting)
            .and_then(|c| c.validate())
            .expect_err("127.0.0.1 and the default loopback bind are the same socket");
        let msg = err.to_string();
        assert!(
            msg.contains("collides"),
            "expected a collision error, got: {msg}"
        );

        // An IPv4 and an IPv6 address on one port are genuinely different sockets.
        let fine = conflicting.replace("listen = \"127.0.0.1\"", "listen = \"::1\"");
        Config::parse_str(&fine)
            .and_then(|c| c.validate())
            .expect("::1 and 127.0.0.1 on one port are different sockets");

        // Wildcard vs a specific address of the same family really does collide.
        let wildcard = conflicting.replace("listen = \"127.0.0.1\"", "listen = \"\"");
        assert!(Config::parse_str(&wildcard)
            .and_then(|c| c.validate())
            .is_err());
    }

    #[test]
    fn port_ranges() {
        assert_eq!(parse_port_range("1000-2000").unwrap(), (1000, 2000));
        assert_eq!(parse_port_range("443").unwrap(), (443, 443));
        assert!(parse_port_range("2000-1000").is_err());
    }

    #[test]
    fn parsed_but_unimplemented_outbound_fields_are_rejected() {
        let toml = r#"
[route]
final = "direct"

[[outbounds]]
tag = "direct"
type = "direct"
bind_interface = "eth0"
"#;
        assert_eq!(
            unsupported_context(toml),
            "outbounds[direct].bind_interface"
        );
    }

    #[test]
    fn default_values_of_ignored_fields_are_accepted() {
        let toml = r#"
[route]
final = "direct"

[[outbounds]]
tag = "direct"
type = "direct"
bind_interface = ""
"#;
        Config::parse_str(toml).expect("empty/default values must not be rejected");
    }

    #[test]
    fn parsed_but_unimplemented_inbound_fields_are_rejected() {
        let toml = r#"
[route]
final = "direct"

[[inbounds]]
tag = "mixed-in"
type = "mixed"
listen_port = 2080
domain_strategy = "prefer_ipv4"

[[outbounds]]
tag = "direct"
type = "direct"
"#;
        assert_eq!(
            unsupported_context(toml),
            "inbounds[mixed-in].domain_strategy"
        );
    }

    #[test]
    fn sniff_fields_are_accepted_and_enabled_by_default() {
        let toml = r#"
[route]
final = "direct"

[[inbounds]]
tag = "mixed-in"
type = "mixed"
listen_port = 2080
sniff = true
sniff_override_destination = true

[[outbounds]]
tag = "direct"
type = "direct"
"#;
        let config = Config::parse_str(toml).expect("sniff fields must be accepted");
        let InboundKind::Mixed(opts) = &config.inbounds[0].kind else {
            panic!("expected mixed inbound");
        };
        assert!(opts.sniff);
        assert!(opts.sniff_override_destination);
    }

    #[test]
    fn sniff_defaults_to_true() {
        let toml = r#"
[route]
final = "direct"

[[inbounds]]
tag = "socks-in"
type = "socks"
listen_port = 1080

[[outbounds]]
tag = "direct"
type = "direct"
"#;
        let config = Config::parse_str(toml).expect("valid config");
        let InboundKind::Socks(opts) = &config.inbounds[0].kind else {
            panic!("expected socks inbound");
        };
        assert!(opts.sniff, "sniff must be enabled by default");
        assert!(!opts.sniff_override_destination);
    }

    #[test]
    fn loadbalance_only_implements_round_robin() {
        let unsupported = r#"
[route]
final = "direct"

[[outbounds]]
tag = "direct"
type = "direct"

[[outbounds]]
tag = "lb"
type = "loadbalance"
outbounds = ["direct"]
strategy = "consistent-hashing"
"#;
        assert_eq!(unsupported_context(unsupported), "outbounds[lb].strategy");

        let supported = r#"
[route]
final = "direct"

[[outbounds]]
tag = "direct"
type = "direct"

[[outbounds]]
tag = "lb"
type = "loadbalance"
outbounds = ["direct"]
strategy = "round-robin"
"#;
        Config::parse_str(supported).expect("round-robin is implemented");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn tun_rejects_route_programming_fields() {
        let toml = r#"
[route]
final = "direct"

[[inbounds]]
tag = "tun-in"
type = "tun"
interface_name = "anovex0"
stack = "system"

[[outbounds]]
tag = "direct"
type = "direct"
"#;
        assert_eq!(unsupported_context(toml), "inbounds[tun-in].stack");
    }
}

#[cfg(test)]
mod honesty_tests {
    use super::*;

    fn unsupported_context(toml: &str) -> String {
        match Config::parse_str(toml) {
            Err(ConfigError::Unsupported { context, .. }) => context,
            Err(other) => panic!("expected Unsupported, got {other:?}"),
            Ok(_) => panic!("expected Unsupported, config was accepted:\n{toml}"),
        }
    }

    #[test]
    fn dns_upstream_socket_options_are_rejected() {
        let toml = r#"
[dns]
[[dns.servers]]
tag = "ns"
address = "1.1.1.1"
inet4_bind_address = "192.0.2.10"

[[outbounds]]
tag = "direct"
type = "direct"

[route]
final = "direct"
"#;
        assert_eq!(
            unsupported_context(toml),
            "dns.servers[ns].inet4_bind_address"
        );
    }

    #[test]
    fn dns_independent_cache_is_rejected() {
        let toml = r#"
[dns]
independent_cache = true

[[dns.servers]]
tag = "ns"
address = "1.1.1.1"

[[outbounds]]
tag = "direct"
type = "direct"

[route]
final = "direct"
"#;
        assert_eq!(unsupported_context(toml), "dns.independent_cache");
    }

    #[test]
    fn log_output_and_external_ui_are_rejected() {
        let toml = r#"
[log]
output = "/tmp/anovex.log"

[[outbounds]]
tag = "direct"
type = "direct"

[route]
final = "direct"
"#;
        assert_eq!(unsupported_context(toml), "log.output");

        let toml = r#"
[experimental.clash_api]
external_ui = "/srv/ui"

[[outbounds]]
tag = "direct"
type = "direct"

[route]
final = "direct"
"#;
        assert_eq!(
            unsupported_context(toml),
            "experimental.clash_api.external_ui"
        );
    }

    #[test]
    fn hysteria2_obfs_password_is_validated() {
        let toml = r#"
[[outbounds]]
tag = "hy2"
type = "hysteria2"
server = "example.com"
password = "auth"
obfs = "abc"
[outbounds.tls]
enabled = true

[route]
final = "hy2"
"#;
        match Config::parse_str(toml) {
            Err(ConfigError::Invalid { context, .. }) => {
                assert_eq!(context, "outbounds[hy2].obfs")
            }
            Err(other) => panic!("expected Invalid, got {other:?}"),
            Ok(_) => panic!("short obfs password must be rejected"),
        }
    }
    #[test]
    fn http_and_mixed_inbound_tls_are_rejected() {
        let http = r#"
[[inbounds]]
tag = "http-in"
type = "http"
listen_port = 18082
tls.enabled = true
tls.certificate_path = "tests/data/cert.pem"
tls.key_path = "tests/data/key.pem"

[[outbounds]]
tag = "direct"
type = "direct"

[route]
final = "direct"
"#;
        assert_eq!(unsupported_context(http), "inbounds[http-in].tls");

        let mixed = r#"
[[inbounds]]
tag = "mixed-in"
type = "mixed"
listen_port = 18083
tls.enabled = true

[[outbounds]]
tag = "direct"
type = "direct"

[route]
final = "direct"
"#;
        assert_eq!(unsupported_context(mixed), "inbounds[mixed-in].tls");
    }

    #[test]
    fn outbound_detour_is_accepted() {
        let toml = r#"
[[outbounds]]
tag = "proxy"
type = "trojan"
server = "127.0.0.1"
server_port = 443
password = "pw"
tls.enabled = true
detour = "direct"

[[outbounds]]
tag = "direct"
type = "direct"

[route]
final = "direct"
"#;
        Config::parse_str(toml).expect("TCP-carried outbound detour is supported");
    }
    #[test]
    fn rest_api_and_clash_api_ports_must_not_collide() {
        let toml = r#"
[experimental.api]
enabled = true
listen = "127.0.0.1:9090"

[experimental.clash_api]
external_controller = "127.0.0.1:9090"

[[outbounds]]
tag = "direct"
type = "direct"

[route]
final = "direct"
"#;
        match Config::parse_str(toml) {
            Err(ConfigError::Invalid { context, .. }) => {
                assert_eq!(context, "experimental.api.listen")
            }
            Err(other) => panic!("expected Invalid, got {other:?}"),
            Ok(_) => panic!("colliding API listeners must be rejected"),
        }
    }
    #[test]
    fn unsupported_testing_flags_are_rejected() {
        let toml = r#"
[testing]
test_dns = false

[[outbounds]]
tag = "direct"
type = "direct"

[route]
final = "direct"
"#;
        assert_eq!(unsupported_context(toml), "testing.test_dns");
    }

    #[test]
    fn tun_mtu_range_is_validated() {
        let toml = r#"
[[inbounds]]
tag = "tun-in"
type = "tun"
interface_name = "anovex-test0"
mtu = 100

[[outbounds]]
tag = "direct"
type = "direct"

[route]
final = "direct"
"#;
        match Config::parse_str(toml) {
            Err(ConfigError::Invalid { context, .. }) => {
                assert_eq!(context, "inbounds[tun-in].mtu")
            }
            Err(other) => panic!("expected Invalid, got {other:?}"),
            Ok(_) => panic!("tiny TUN MTU must be rejected"),
        }
    }
    #[test]
    fn tcp_carried_outbound_detour_is_accepted() {
        let toml = r#"
[[outbounds]]
tag = "direct"
type = "direct"

[[outbounds]]
tag = "up"
type = "http"
server = "127.0.0.1"
server_port = 8080
detour = "direct"

[route]
final = "up"
"#;
        Config::parse_str(toml).expect("HTTP detour through a TCP outbound is supported");
    }

    #[test]
    fn udp_outbound_detour_is_still_rejected() {
        let toml = r#"
[[outbounds]]
tag = "direct"
type = "direct"

[[outbounds]]
tag = "ss"
type = "shadowsocks"
server = "127.0.0.1"
server_port = 8388
method = "aes-256-gcm"
password = "secret"
detour = "direct"

[route]
final = "ss"
"#;
        assert_eq!(unsupported_context(toml), "outbounds[ss].detour");
    }

    #[test]
    fn group_detour_target_is_rejected() {
        let toml = r#"
[[outbounds]]
tag = "direct"
type = "direct"

[[outbounds]]
tag = "sel"
type = "selector"
outbounds = ["direct"]
detour = "direct"

[route]
final = "sel"
"#;
        assert_eq!(unsupported_context(toml), "outbounds[sel].detour");
    }

    #[test]
    fn nested_outbound_detour_is_rejected() {
        let toml = r#"
[[outbounds]]
tag = "direct"
type = "direct"

[[outbounds]]
tag = "middle"
type = "http"
server = "127.0.0.1"
server_port = 8080
detour = "direct"

[[outbounds]]
tag = "outer"
type = "http"
server = "127.0.0.1"
server_port = 8081
detour = "middle"

[route]
final = "outer"
"#;
        assert_eq!(unsupported_context(toml), "outbounds[outer].detour");
    }

    #[test]
    fn quic_transport_detour_is_rejected() {
        let toml = r#"
[[outbounds]]
tag = "direct"
type = "direct"

[[outbounds]]
tag = "trojan"
type = "trojan"
server = "127.0.0.1"
server_port = 443
password = "secret"
detour = "direct"
tls.enabled = true
tls.insecure = true

[outbounds.transport]
type = "quic"

[route]
final = "trojan"
"#;
        assert_eq!(unsupported_context(toml), "outbounds[trojan].detour");
    }

    #[test]
    fn unimplemented_route_rule_actions_are_rejected() {
        for action in ["hijack-dns", "sniff", "resolve"] {
            let toml = format!(
                r#"
[[outbounds]]
tag = "direct"
type = "direct"

[route]
final = "direct"

[[route.rules]]
domain = ["example.com"]
action = "{action}"
"#
            );
            assert_eq!(
                unsupported_context(&toml),
                "route.rules[0].action",
                "action {action} must be rejected at validation time"
            );
        }
        // `bypass` is implemented (falls through to final) and must stay accepted.
        let bypass = r#"
[[outbounds]]
tag = "direct"
type = "direct"

[route]
final = "direct"

[[route.rules]]
domain = ["example.com"]
action = "bypass"
"#;
        crate::Config::parse_str(bypass)
            .expect("parse")
            .validate()
            .expect("bypass is implemented");
    }

    #[test]
    fn dns_predefined_action_is_rejected() {
        let toml = r#"
[route]
final = "direct"

[[outbounds]]
tag = "direct"
type = "direct"

[[dns.servers]]
tag = "local"
type = "udp"
server = "8.8.8.8"

[[dns.rules]]
query_type = ["A"]
action = "predefined"
server = "local"
"#;
        assert_eq!(unsupported_context(toml), "dns.rules.action");
    }

    #[test]
    fn unimplemented_outbound_fields_are_rejected() {
        let cases = [
            (
                r#"
[[outbounds]]
tag = "direct"
type = "direct"
connect_timeout = "5s"

[route]
final = "direct"
"#,
                "outbounds[direct].connect_timeout",
            ),
            (
                r#"
[[outbounds]]
tag = "node"
type = "socks"
server = "127.0.0.1"
server_port = 1080

[[outbounds]]
tag = "urltest"
type = "urltest"
outbounds = ["node"]
idle_timeout = "30m"

[route]
final = "node"
"#,
                "outbounds[urltest].idle_timeout",
            ),
            (
                r#"
[[outbounds]]
tag = "tor"
type = "tor"
executable_path = "/usr/bin/tor"

[route]
final = "tor"
"#,
                "outbounds[tor].executable_path",
            ),
            (
                r#"
[[outbounds]]
tag = "hy"
type = "hysteria2"
server = "127.0.0.1"
server_port = 443
password = "secret"
up_mbps = 100
tls.enabled = true
tls.insecure = true

[route]
final = "hy"
"#,
                "outbounds[hy].up_mbps",
            ),
        ];
        for (toml, expected) in cases {
            assert_eq!(unsupported_context(toml), expected);
        }
    }

    #[test]
    fn unimplemented_dns_and_ruleset_download_fields_are_rejected() {
        let dns = r#"
[[outbounds]]
tag = "direct"
type = "direct"

[route]
final = "direct"

[[dns.servers]]
tag = "local"
type = "udp"
server = "8.8.8.8"
strategy = "ipv4_only"
"#;
        assert_eq!(unsupported_context(dns), "dns.servers[local].strategy");

        let rule_set = r#"
[[outbounds]]
tag = "direct"
type = "direct"

[route]
final = "direct"

[[route.rule_set]]
tag = "rs"
type = "remote"
format = "binary"
url = "https://example.com/rules.srs"
download_detour = "direct"
"#;
        assert_eq!(
            unsupported_context(rule_set),
            "route.rule_set[rs].download_detour"
        );
    }

    #[test]
    fn non_loopback_v2ray_api_requires_secret() {
        let toml = r#"
[[outbounds]]
tag = "direct"
type = "direct"

[route]
final = "direct"

[experimental.v2ray_api]
listen = "0.0.0.0:9091"
"#;
        match Config::parse_str(toml) {
            Err(ConfigError::Invalid { context, .. }) => {
                assert_eq!(context, "experimental.v2ray_api.secret")
            }
            Err(other) => panic!("expected Invalid, got {other:?}"),
            Ok(cfg) => panic!("expected error, validate={:?}", cfg.validate()),
        }
    }
}
