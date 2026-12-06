//! SSH outbound (sing-box `outbound/ssh` compatible).
//!
//! TCP connections are carried over SSH `direct-tcpip` channels on a multiplexed connection.
//! Authentication supports password and private key (optionally passphrase-protected). Host keys
//! can be pinned; when none are configured the server key is accepted, matching sing-box's default.
//! UDP is intentionally unsupported by the reference implementation and is reported explicitly.

use std::borrow::Cow;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use anovex_common::addr::SocksAddr;
use anovex_option::outbound::SshOutboundOptions;
use anovex_route::outbound::{
    Outbound, OutboundError, OutboundKind, OutboundStream, OutboundTarget, OutboundUdp,
};
use async_trait::async_trait;
use russh::client::{Config as SshConfig, Handle};
use russh::keys::key::parse_public_key;
use russh::keys::{decode_secret_key, PrivateKeyWithHashAlg, PublicKeyOrCertificate};
use russh::{Channel, SshId};

/// Client handler that pins configured host keys.
struct SshHandler {
    /// Accepted server host keys in `to_bytes()` form. Empty accepts any server key.
    pinned: Vec<Vec<u8>>,
}

impl russh::client::Handler for SshHandler {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        server_public_key: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        if self.pinned.is_empty() {
            return Ok(true);
        }
        let Ok(key_bytes) = server_public_key.public_key().to_bytes() else {
            return Ok(false);
        };
        Ok(self
            .pinned
            .iter()
            .any(|k| k.as_slice() == key_bytes.as_slice()))
    }
}

/// A live, authenticated SSH connection, shared across direct-tcpip channels.
struct SshSession {
    handle: Handle<SshHandler>,
}

/// SSH outbound: dials the SSH server once and multiplexes proxy connections as direct-tcpip
/// channels. The connection is re-established transparently if the server closes it.
pub struct SshOutbound {
    tag: String,
    server: SocksAddr,
    user: String,
    password: Option<String>,
    /// Decoded private key + optional RSA hash algorithm selected at authentication time.
    private_key: Option<Arc<russh::keys::PrivateKey>>,
    host_keys: Vec<Vec<u8>>,
    client_version: Option<String>,
    timeout: Duration,
    session: tokio::sync::Mutex<Option<Arc<SshSession>>>,
    /// Proxy-server nameserver (`dns.proxy_server_nameserver`); resolves node domains only.
    resolver: Option<Arc<dyn anovex_common::dial::DomainResolver>>,
}

impl std::fmt::Debug for SshOutbound {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SshOutbound")
            .field("tag", &self.tag)
            .field("server", &self.server)
            .field("user", &self.user)
            .field(
                "auth",
                &self
                    .private_key
                    .as_ref()
                    .map(|_| "key")
                    .unwrap_or("password"),
            )
            .finish()
    }
}

impl SshOutbound {
    pub fn new(
        tag: impl Into<String>,
        server: SocksAddr,
        opts: &SshOutboundOptions,
        timeout: Duration,
    ) -> Result<Self, String> {
        let user = opts
            .user
            .clone()
            .filter(|u| !u.is_empty())
            .unwrap_or_else(|| "root".to_string());

        let private_key = if !opts.private_key.is_empty() {
            let pem = opts.private_key.join("\n");
            Some(Arc::new(
                decode_secret_key(&pem, opts.private_key_passphrase.as_deref())
                    .map_err(|e| format!("ssh private key: {e}"))?,
            ))
        } else if let Some(path) = &opts.private_key_path {
            let pem = std::fs::read_to_string(path)
                .map_err(|e| format!("ssh read private key `{path}`: {e}"))?;
            Some(Arc::new(
                decode_secret_key(&pem, opts.private_key_passphrase.as_deref())
                    .map_err(|e| format!("ssh private key: {e}"))?,
            ))
        } else {
            None
        };

        let mut host_keys = Vec::new();
        for line in &opts.host_key {
            let key = parse_public_key(line.as_bytes())
                .map_err(|e| format!("ssh host_key `{line}`: {e}"))?;
            host_keys.push(
                key.to_bytes()
                    .map_err(|e| format!("ssh host_key encode: {e}"))?,
            );
        }

        Ok(Self {
            tag: tag.into(),
            server,
            user,
            password: opts.password.clone().filter(|p| !p.is_empty()),
            private_key,
            host_keys,
            client_version: opts.client_version.clone().filter(|v| !v.is_empty()),
            timeout,
            session: tokio::sync::Mutex::new(None),
            resolver: None,
        })
    }

    /// Scopes node-domain resolution to the proxy-server nameserver (`dns.proxy_server_nameserver`).
    pub fn with_resolver(
        mut self,
        resolver: Option<Arc<dyn anovex_common::dial::DomainResolver>>,
    ) -> Self {
        self.resolver = resolver;
        self
    }

    fn ssh_config(&self) -> Arc<SshConfig> {
        let config = SshConfig {
            nodelay: true,
            client_id: self
                .client_version
                .as_ref()
                .map(|v| SshId::Standard(Cow::Owned(v.clone())))
                .unwrap_or_else(|| SshConfig::default().client_id),
            ..Default::default()
        };
        Arc::new(config)
    }

    async fn resolve_server(&self) -> Result<SocketAddr, OutboundError> {
        if let Some(addr) = self.server.as_socket_addr() {
            return Ok(addr);
        }
        let host = self.server.host_string();
        let port = self.server.port();
        if let Some(resolver) = &self.resolver {
            let addrs = resolver
                .resolve(&host, port)
                .await
                .map_err(|e| OutboundError::Resolve(format!("resolve ssh server `{host}`: {e}")))?;
            return addrs.into_iter().next().ok_or_else(|| {
                OutboundError::Resolve(format!("ssh server `{host}` has no address"))
            });
        }
        // No profile nameserver: fail closed instead of leaking the node domain to the
        // system resolver (cross-profile leakage / possible proxy loop).
        Err(OutboundError::Resolve(format!(
            "refusing to resolve ssh server `{host}` through the system resolver: \
             this profile has no proxy-server nameserver"
        )))
    }

    async fn session(&self) -> Result<Arc<SshSession>, OutboundError> {
        let mut existing = self.session.lock().await;
        if let Some(session) = existing.as_ref() {
            // A cached session whose transport has closed can never serve another channel:
            // `channel_open_direct_tcpip` fails forever and the outbound is permanently dead
            // even though the server is reachable again. Drop it and reconnect (this mirrors
            // the `close_reason()` handling in tuic.rs / hysteria2.rs).
            if session.handle.is_closed() {
                *existing = None;
            } else {
                return Ok(Arc::clone(session));
            }
        }
        drop(existing);

        let addr = self.resolve_server().await?;
        let config = self.ssh_config();
        let handler = SshHandler {
            pinned: self.host_keys.clone(),
        };
        let mut handle =
            tokio::time::timeout(self.timeout, russh::client::connect(config, addr, handler))
                .await
                .map_err(|_| {
                    OutboundError::Io(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "ssh handshake timeout",
                    ))
                })?
                .map_err(|e| OutboundError::Io(io::Error::other(format!("ssh connect: {e}"))))?;

        let authed = if let Some(key) = &self.private_key {
            let rsa_hash = handle
                .best_supported_rsa_hash()
                .await
                .ok()
                .flatten()
                .flatten();
            let result = handle
                .authenticate_publickey(
                    self.user.clone(),
                    PrivateKeyWithHashAlg::new(Arc::clone(key), rsa_hash),
                )
                .await
                .map_err(|e| OutboundError::Io(io::Error::other(format!("ssh auth key: {e}"))))?;
            result.success()
        } else if let Some(password) = &self.password {
            let result = handle
                .authenticate_password(self.user.clone(), password.clone())
                .await
                .map_err(|e| {
                    OutboundError::Io(io::Error::other(format!("ssh auth password: {e}")))
                })?;
            result.success()
        } else {
            false
        };
        if !authed {
            return Err(OutboundError::Invalid(format!(
                "ssh authentication failed for user `{}`",
                self.user
            )));
        }

        let session = Arc::new(SshSession { handle });
        let mut guard = self.session.lock().await;
        *guard = Some(Arc::clone(&session));
        Ok(session)
    }
}

#[async_trait]
impl Outbound for SshOutbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn kind(&self) -> OutboundKind {
        OutboundKind::Proxy
    }

    async fn connect(
        &self,
        target: &OutboundTarget,
    ) -> Result<Box<dyn OutboundStream>, OutboundError> {
        let (host, port) = match (&target.domain, target.addr) {
            (Some(domain), _) => (domain.clone(), target.port),
            (None, Some(addr)) => (addr.ip().to_string(), addr.port()),
            (None, None) => return Err(OutboundError::Invalid("ssh needs a destination".into())),
        };
        let session = self.session().await?;
        let channel: Channel<russh::client::Msg> = session
            .handle
            .channel_open_direct_tcpip(host.clone(), port as u32, "127.0.0.1", 0)
            .await
            .map_err(|e| OutboundError::Io(io::Error::other(format!("ssh direct-tcpip: {e}"))))?;
        Ok(Box::new(channel.into_stream()))
    }

    async fn connect_udp_session(&self) -> Result<Box<dyn OutboundUdp>, OutboundError> {
        Err(OutboundError::NotSupported(
            "ssh outbound does not support UDP (matches sing-box)".into(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ssh_outbound_debug_does_not_leak_password() {
        let opts = SshOutboundOptions {
            server: "127.0.0.1".into(),
            server_port: Some(22),
            user: Some("tester".into()),
            password: Some("super-secret".into()),
            ..Default::default()
        };
        let ob = SshOutbound::new(
            "ssh-test",
            SocksAddr::new_domain("127.0.0.1", 22),
            &opts,
            Duration::from_secs(5),
        )
        .unwrap();
        let debug = format!("{ob:?}");
        assert!(!debug.contains("super-secret"));
        assert!(debug.contains("tester"));
    }

    #[test]
    fn ssh_outbound_requires_auth_material() {
        // With no password and no key the protocol layer would fail authentication; the option
        // layer rejects this earlier. Here we only verify parsing tolerates the empty-auth shape.
        let opts = SshOutboundOptions {
            server: "127.0.0.1".into(),
            ..Default::default()
        };
        let ob = SshOutbound::new(
            "ssh-noauth",
            SocksAddr::new_domain("127.0.0.1", 22),
            &opts,
            Duration::from_secs(5),
        );
        assert!(ob.is_ok());
    }
}
