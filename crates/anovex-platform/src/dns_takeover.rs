//! Transactional DNS takeover for Linux hosts.
//!
//! Order of operations is fixed: preflight (privileges + backend + conflicts) → backup
//! (resolv.conf bytes, created rules) → apply → verify → either commit or roll back. A failed
//! takeover therefore never leaves the host without working DNS.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::Stdio;

use parking_lot::Mutex;
use serde::Serialize;

const MARKER: &str = "# managed by anovex: DNS takeover";

/// Must match `anovex_common::net::ANOVEX_SOCKET_MARK`. Packets carrying it are the core's own
/// upstream traffic and must bypass the takeover redirect (otherwise a UDP/53 upstream loops).
const CORE_SOCKET_MARK: &str = "0x1a2b";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum FirewallBackend {
    Nftables,
    Iptables,
}

#[derive(Debug, Clone)]
pub struct TakeoverConfig {
    pub listen: SocketAddr,
    pub resolv_conf: PathBuf,
    pub redirect_udp: bool,
    pub redirect_tcp: bool,
    /// Plan and validate without touching the firewall; resolv.conf backup/restore still runs.
    pub simulate: bool,
}

impl TakeoverConfig {
    pub fn new(listen: SocketAddr) -> Self {
        Self {
            listen,
            resolv_conf: PathBuf::from("/etc/resolv.conf"),
            redirect_udp: true,
            redirect_tcp: true,
            simulate: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FirewallCommand {
    pub program: &'static str,
    pub args: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct TakeoverReport {
    pub backend: FirewallBackend,
    pub commands: Vec<FirewallCommand>,
    pub simulated: bool,
    pub resolv_conf_bytes: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct TakeoverStatus {
    pub active: bool,
    pub backend: Option<FirewallBackend>,
    pub applied_at_unix_ms: Option<u128>,
    pub resolv_conf_backed_up: bool,
}

#[derive(Debug, thiserror::Error)]
pub enum PlatformError {
    #[error("DNS takeover requires root (CAP_NET_ADMIN); current euid is {0}")]
    Permission(u32),
    #[error("no supported firewall backend found (nftables or iptables)")]
    NoBackend,
    #[error("DNS is already taken over by anovex")]
    AlreadyActive,
    #[error("DNS takeover is not active")]
    NotActive,
    #[error("another resolver already claims port 53 in {0}")]
    Conflict(String),
    #[error("io error on {path}: {source}")]
    Io {
        path: String,
        #[source]
        source: std::io::Error,
    },
    #[error("firewall command failed: {0}")]
    Command(String),
    #[error("verification failed: {0}")]
    Verify(String),
    #[error("unsupported platform: {0}")]
    Unsupported(String),
}

#[derive(Debug, Clone)]
struct Backup {
    resolv_conf: Vec<u8>,
    commands: Vec<FirewallCommand>,
}

struct State {
    backup: Option<Backup>,
    applied_at: Option<u128>,
    backend: Option<FirewallBackend>,
}

pub struct DnsTakeover {
    config: TakeoverConfig,
    state: Mutex<State>,
}

impl DnsTakeover {
    pub fn new(config: TakeoverConfig) -> Self {
        // A previous process may have crashed after rewriting resolv.conf. Its in-memory backup
        // is gone, so persist the original bytes next to resolv.conf and reload them here.
        // Otherwise rollback would report NotActive while the marker still blocks re-apply.
        let (backup, backend) = match load_persisted_backup(&config) {
            Some((bytes, backend)) => {
                let commands = plan_for_backend(&config, backend);
                (
                    Some(Backup {
                        resolv_conf: bytes,
                        commands,
                    }),
                    Some(backend),
                )
            }
            None => (None, None),
        };
        Self {
            config,
            state: Mutex::new(State {
                backup,
                applied_at: None,
                backend,
            }),
        }
    }

    pub fn status(&self) -> TakeoverStatus {
        let state = self.state.lock();
        TakeoverStatus {
            active: state.backup.is_some(),
            backend: state.backend,
            applied_at_unix_ms: state.applied_at,
            resolv_conf_backed_up: state.backup.is_some(),
        }
    }

    /// Pure rule generation; also used by `simulate` and by tests.
    pub fn plan(&self, backend: FirewallBackend) -> Vec<FirewallCommand> {
        plan_for_backend(&self.config, backend)
    }
    pub fn detect_backend(&self) -> Option<FirewallBackend> {
        if Path::new("/usr/sbin/nft").exists() || Path::new("/usr/bin/nft").exists() {
            return Some(FirewallBackend::Nftables);
        }
        if Path::new("/usr/sbin/iptables").exists() || Path::new("/usr/bin/iptables").exists() {
            return Some(FirewallBackend::Iptables);
        }
        None
    }

    pub fn preflight(&self) -> Result<FirewallBackend, PlatformError> {
        #[cfg(not(target_os = "linux"))]
        {
            Err(PlatformError::Unsupported(
                "DNS takeover (resolv.conf + nftables/iptables) is Linux-only".into(),
            ))
        }
        #[cfg(target_os = "linux")]
        {
            if !self.config.simulate {
                let euid = unsafe { libc::geteuid() };
                if euid != 0 {
                    return Err(PlatformError::Permission(euid));
                }
            }
            let backend = self.detect_backend().ok_or(PlatformError::NoBackend)?;
            let current = std::fs::read_to_string(&self.config.resolv_conf).unwrap_or_default();
            if current.contains(MARKER) {
                return Err(PlatformError::AlreadyActive);
            }
            if let Some(line) = current
                .lines()
                .find(|l| l.trim_start().starts_with("nameserver"))
            {
                let server = line.trim_start().trim_start_matches("nameserver").trim();
                if server == "127.0.0.53" && !self.config.simulate {
                    return Err(PlatformError::Conflict("systemd-resolved owns DNS".into()));
                }
            }
            Ok(backend)
        }
    }

    pub async fn apply(&self) -> Result<TakeoverReport, PlatformError> {
        let backend = self.preflight()?;
        let commands = self.plan(backend);

        // Backup before any mutation (persisted so a crash cannot strand the host without DNS).
        let original =
            std::fs::read(&self.config.resolv_conf).map_err(|source| PlatformError::Io {
                path: self.config.resolv_conf.display().to_string(),
                source,
            })?;
        persist_backup(&self.config, &original, backend)?;
        {
            let mut state = self.state.lock();
            state.backup = Some(Backup {
                resolv_conf: original.clone(),
                commands: commands.clone(),
            });
            state.backend = Some(backend);
        }

        let apply_result = self.apply_inner(backend, &commands, &original).await;
        match apply_result {
            Ok(()) => {
                self.state.lock().applied_at = Some(unix_ms());
                tracing::info!(
                    ?backend,
                    port = self.config.listen.port(),
                    simulated = self.config.simulate,
                    "DNS takeover active"
                );
                Ok(TakeoverReport {
                    backend,
                    commands,
                    simulated: self.config.simulate,
                    resolv_conf_bytes: original.len(),
                })
            }
            Err(e) => {
                if let Err(rollback) = self.rollback().await {
                    tracing::error!(error = %rollback, "DNS takeover rollback failed");
                }
                Err(e)
            }
        }
    }

    async fn apply_inner(
        &self,
        backend: FirewallBackend,
        commands: &[FirewallCommand],
        original: &[u8],
    ) -> Result<(), PlatformError> {
        let ip = self.config.listen.ip();
        // Keep the original content (search domains, options, fallback nameservers) instead of
        // replacing the file with a single line; rollback restores the exact original bytes.
        let content = format!(
            "{MARKER}\nnameserver {ip}\n{}",
            String::from_utf8_lossy(original)
        );
        std::fs::write(&self.config.resolv_conf, content.as_bytes()).map_err(|source| {
            PlatformError::Io {
                path: self.config.resolv_conf.display().to_string(),
                source,
            }
        })?;

        if !self.config.simulate {
            for command in commands {
                run_command(command).await?;
            }
        } else {
            tracing::info!(?backend, rules = commands.len(), "simulated firewall rules");
        }

        // Verify: resolv.conf must point at us and (for real runs) the redirect must be installed.
        let current = std::fs::read_to_string(&self.config.resolv_conf).unwrap_or_default();
        if !current.contains(&format!("nameserver {ip}")) {
            return Err(PlatformError::Verify(
                "resolv.conf does not point at anovex".into(),
            ));
        }
        if !self.config.simulate {
            verify_firewall(backend, self.config.listen.port()).await?;
        }
        Ok(())
    }

    /// Restores resolv.conf and removes the rules created by `apply`.
    pub async fn rollback(&self) -> Result<(), PlatformError> {
        let backup = {
            let mut state = self.state.lock();
            match state.backup.take() {
                Some(backup) => backup,
                // Process restarted since `apply`: recover from the persisted backup.
                None => {
                    let (bytes, backend) =
                        load_persisted_backup(&self.config).ok_or(PlatformError::NotActive)?;
                    state.backend = Some(backend);
                    Backup {
                        resolv_conf: bytes,
                        commands: plan_for_backend(&self.config, backend),
                    }
                }
            }
        };
        if !self.config.simulate {
            let backend = self
                .state
                .lock()
                .backend
                .unwrap_or(FirewallBackend::Iptables);
            for command in &backup.commands {
                let delete = delete_variant(backend, command);
                if let Err(e) = run_command(&delete).await {
                    tracing::warn!(error = %e, "failed to remove firewall rule during rollback");
                }
            }
        }
        std::fs::write(&self.config.resolv_conf, &backup.resolv_conf).map_err(|source| {
            PlatformError::Io {
                path: self.config.resolv_conf.display().to_string(),
                source,
            }
        })?;
        remove_persisted_backup(&self.config);
        self.state.lock().applied_at = None;
        tracing::info!("DNS takeover rolled back, original resolver restored");
        Ok(())
    }
}

fn backup_path(config: &TakeoverConfig) -> PathBuf {
    config.resolv_conf.with_extension("anovex-bak")
}

fn meta_path(config: &TakeoverConfig) -> PathBuf {
    config.resolv_conf.with_extension("anovex-meta")
}

/// Persists the original resolv.conf and backend before `apply` mutates anything. A crash after
/// this point can still be rolled back by the next process (`DnsTakeover::new` reloads it).
fn persist_backup(
    config: &TakeoverConfig,
    original: &[u8],
    backend: FirewallBackend,
) -> Result<(), PlatformError> {
    let backup = backup_path(config);
    let tmp = config.resolv_conf.with_extension("anovex-bak.tmp");
    std::fs::write(&tmp, original).map_err(|source| PlatformError::Io {
        path: tmp.display().to_string(),
        source,
    })?;
    std::fs::rename(&tmp, &backup).map_err(|source| PlatformError::Io {
        path: backup.display().to_string(),
        source,
    })?;
    let meta = meta_path(config);
    let value = match backend {
        FirewallBackend::Nftables => "nftables",
        FirewallBackend::Iptables => "iptables",
    };
    std::fs::write(&meta, value).map_err(|source| PlatformError::Io {
        path: meta.display().to_string(),
        source,
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&backup, std::fs::Permissions::from_mode(0o600));
        let _ = std::fs::set_permissions(&meta, std::fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

fn load_persisted_backup(config: &TakeoverConfig) -> Option<(Vec<u8>, FirewallBackend)> {
    let bytes = std::fs::read(backup_path(config)).ok()?;
    let backend = match std::fs::read_to_string(meta_path(config)).ok()?.trim() {
        "nftables" => FirewallBackend::Nftables,
        "iptables" => FirewallBackend::Iptables,
        _ => return None,
    };
    Some((bytes, backend))
}

fn remove_persisted_backup(config: &TakeoverConfig) {
    let _ = std::fs::remove_file(backup_path(config));
    let _ = std::fs::remove_file(meta_path(config));
}

/// Pure rule generation shared by the live instance and crash-recovery loading.
fn plan_for_backend(config: &TakeoverConfig, backend: FirewallBackend) -> Vec<FirewallCommand> {
    let port = config.listen.port().to_string();
    match backend {
        FirewallBackend::Nftables => {
            let mut script = String::from("table inet anovex_dns {\n  chain output {\n    type nat hook output priority -100; policy accept;\n");
            script.push_str(&format!("    meta mark {CORE_SOCKET_MARK} accept\n"));

            if config.redirect_udp {
                script.push_str(&format!(
                    "    meta l4proto udp th dport 53 redirect to :{port}\n"
                ));
            }
            if config.redirect_tcp {
                script.push_str(&format!(
                    "    meta l4proto tcp th dport 53 redirect to :{port}\n"
                ));
            }
            script.push_str("  }\n}\n");
            vec![FirewallCommand {
                program: "nft",
                args: vec!["-f".into(), "-".into(), script],
            }]
        }
        FirewallBackend::Iptables => {
            let mut commands = vec![FirewallCommand {
                program: "iptables",
                args: vec![
                    "-t".into(),
                    "nat".into(),
                    "-A".into(),
                    "OUTPUT".into(),
                    "-m".into(),
                    "mark".into(),
                    "--mark".into(),
                    CORE_SOCKET_MARK.into(),
                    "-j".into(),
                    "ACCEPT".into(),
                ],
            }];
            if config.redirect_udp {
                commands.push(FirewallCommand {
                    program: "iptables",
                    args: vec![
                        "-t".into(),
                        "nat".into(),
                        "-A".into(),
                        "OUTPUT".into(),
                        "-p".into(),
                        "udp".into(),
                        "--dport".into(),
                        "53".into(),
                        "-j".into(),
                        "REDIRECT".into(),
                        "--to-ports".into(),
                        port.clone(),
                    ],
                });
            }
            if config.redirect_tcp {
                commands.push(FirewallCommand {
                    program: "iptables",
                    args: vec![
                        "-t".into(),
                        "nat".into(),
                        "-A".into(),
                        "OUTPUT".into(),
                        "-p".into(),
                        "tcp".into(),
                        "--dport".into(),
                        "53".into(),
                        "-j".into(),
                        "REDIRECT".into(),
                        "--to-ports".into(),
                        port,
                    ],
                });
            }
            commands
        }
    }
}

fn delete_variant(backend: FirewallBackend, command: &FirewallCommand) -> FirewallCommand {
    match backend {
        FirewallBackend::Nftables => FirewallCommand {
            program: "nft",
            args: vec![
                "delete".into(),
                "table".into(),
                "inet".into(),
                "anovex_dns".into(),
            ],
        },
        FirewallBackend::Iptables => {
            let mut args = command.args.clone();
            for arg in args.iter_mut() {
                if arg == "-A" {
                    *arg = "-D".to_string();
                }
            }
            FirewallCommand {
                program: "iptables",
                args,
            }
        }
    }
}

async fn run_command(command: &FirewallCommand) -> Result<(), PlatformError> {
    use tokio::io::AsyncWriteExt;

    // `nft -f -` reads the ruleset from stdin. The plan keeps the script as the third argv
    // element for display/simulation, but it must never be passed as a real argument (doing so
    // makes nft parse it as a file name or block on the inherited stdin).
    let mut args = command.args.clone();
    let stdin_script =
        if command.program == "nft" && args.len() == 3 && args[0] == "-f" && args[1] == "-" {
            args.pop()
        } else {
            None
        };
    let mut process = tokio::process::Command::new(command.program);
    process
        .args(&args)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        // Dropping the wait future after the timeout kills the child instead of leaking it.
        .kill_on_drop(true);
    if stdin_script.is_some() {
        process.stdin(Stdio::piped());
    }
    let mut child = process
        .spawn()
        .map_err(|e| PlatformError::Command(format!("{}: {e}", command.program)))?;
    if let Some(script) = stdin_script {
        if let Some(mut stdin) = child.stdin.take() {
            stdin
                .write_all(script.as_bytes())
                .await
                .map_err(|e| PlatformError::Command(format!("{} stdin: {e}", command.program)))?;
            // Closing stdin signals EOF so nft starts applying the transaction.
            drop(stdin);
        }
    }
    let output =
        match tokio::time::timeout(std::time::Duration::from_secs(15), child.wait_with_output())
            .await
        {
            Ok(result) => {
                result.map_err(|e| PlatformError::Command(format!("{}: {e}", command.program)))?
            }
            Err(_) => {
                return Err(PlatformError::Command(format!(
                    "{} {:?}: timed out after 15s",
                    command.program, command.args
                )));
            }
        };
    if !output.status.success() {
        return Err(PlatformError::Command(format!(
            "{} {:?}: {}",
            command.program,
            command.args,
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }
    Ok(())
}

async fn verify_firewall(backend: FirewallBackend, port: u16) -> Result<(), PlatformError> {
    let output = match backend {
        FirewallBackend::Nftables => {
            tokio::process::Command::new("nft")
                .args(["list", "table", "inet", "anovex_dns"])
                .output()
                .await
        }
        FirewallBackend::Iptables => {
            tokio::process::Command::new("iptables")
                .args(["-t", "nat", "-S", "OUTPUT"])
                .output()
                .await
        }
    }
    .map_err(|e| PlatformError::Command(e.to_string()))?;
    let text = String::from_utf8_lossy(&output.stdout);
    if !text.contains(&port.to_string()) {
        return Err(PlatformError::Verify(
            "redirect rule for anovex DNS port not found".into(),
        ));
    }
    Ok(())
}

fn unix_ms() -> u128 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or_default()
}
