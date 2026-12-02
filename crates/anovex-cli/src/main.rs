//! anovex CLI: run / check / convert / probe.

use std::path::PathBuf;
use std::time::Duration;

use anovex_option::convert::json_to_toml;
use anovex_option::load;
use anovex_probe::engine::ProbeConfig;
use anovex_probe::{Check, ProbeEngine, ProbeRequest, Target};
use anovex_runtime::Runtime;
use anyhow::{Context, Result};
use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(
    name = "anovex",
    version,
    about = "Native Rust network proxy engine (sing-box compatible surface)"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Run the proxy with a TOML configuration.
    Run {
        #[arg(short, long, default_value = "config.toml")]
        config: PathBuf,
    },
    /// Validate a configuration and print a summary.
    Check {
        #[arg(default_value = "config.toml")]
        config: PathBuf,
    },
    /// Convert a sing-box JSON configuration to TOML.
    Convert {
        input: PathBuf,
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
    /// Manage the transactional DNS takeover (Linux).
    Takeover {
        #[arg(long, default_value_t = 5353)]
        port: u16,
        /// Print the firewall plan without touching the system.
        #[arg(long)]
        simulate: bool,
        /// Restore the original resolver configuration.
        #[arg(long)]
        rollback: bool,
        #[arg(long, default_value = "/etc/resolv.conf")]
        resolv_conf: PathBuf,
    },
    /// Probe a target with the native test engine.
    Probe {
        /// host, host:port or a URL
        target: String,
        #[arg(long)]
        https: bool,
        #[arg(long, default_value_t = 1)]
        samples: usize,
        #[arg(long, default_value_t = 5)]
        timeout: u64,
        #[arg(long)]
        json: bool,
    },
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("failed to build Tokio runtime")?;
    runtime.block_on(async move {
        match cli.command {
            Command::Run { config } => run(config).await,
            Command::Check { config } => check(config),
            Command::Convert { input, output } => convert(input, output),
            Command::Probe {
                target,
                https,
                samples,
                timeout,
                json,
            } => probe(target, https, samples, timeout, json).await,
            Command::Takeover {
                port,
                simulate,
                rollback,
                resolv_conf,
            } => takeover(port, simulate, rollback, resolv_conf).await,
        }
    })
}

async fn run(path: PathBuf) -> Result<()> {
    let config = load::load_file(&path).with_context(|| format!("loading {}", path.display()))?;
    let runtime = Runtime::start(&config)
        .await
        .map_err(|e| anyhow::anyhow!("startup failed: {e}"))?;
    println!(
        "anovex running: inbounds={:?} outbounds={:?} rules={}",
        runtime.inbound_tags(),
        runtime.outbound_tags(),
        runtime.router().rule_count()
    );
    runtime.run_until_ctrl_c().await?;
    Ok(())
}

fn check(path: PathBuf) -> Result<()> {
    let config = load::load_file(&path).with_context(|| format!("loading {}", path.display()))?;
    config
        .validate()
        .map_err(|e| anyhow::anyhow!("invalid configuration: {e}"))?;
    println!("configuration OK: {}", path.display());
    println!("  inbounds:  {}", config.inbounds.len());
    println!("  outbounds: {}", config.outbounds.len());
    println!("  dns servers: {}", config.dns.servers.len());
    println!("  dns rules: {}", config.dns.rules.len());
    println!("  route rules: {}", config.route.rules.len());
    println!("  final outbound: {:?}", config.route.final_outbound);
    Ok(())
}

fn convert(input: PathBuf, output: Option<PathBuf>) -> Result<()> {
    let text =
        std::fs::read_to_string(&input).with_context(|| format!("reading {}", input.display()))?;
    let result = json_to_toml(&text).map_err(|e| anyhow::anyhow!("conversion failed: {e}"))?;
    for warning in &result.warnings {
        eprintln!("warning: {warning}");
    }
    for error in &result.errors {
        eprintln!("error: {error}");
    }
    if !result.errors.is_empty() {
        anyhow::bail!(
            "conversion produced {} error(s); output not written",
            result.errors.len()
        );
    }
    match output {
        Some(path) => {
            std::fs::write(&path, &result.toml)?;
            println!("wrote {}", path.display());
        }
        None => print!("{}", result.toml),
    }
    Ok(())
}

async fn takeover(port: u16, simulate: bool, rollback: bool, resolv_conf: PathBuf) -> Result<()> {
    use anovex_platform::dns_takeover::{DnsTakeover, TakeoverConfig};
    let mut cfg = TakeoverConfig::new(std::net::SocketAddr::from(([127, 0, 0, 1], port)));
    cfg.resolv_conf = resolv_conf;
    let takeover = DnsTakeover::new(cfg);

    if simulate {
        let backend = takeover
            .detect_backend()
            .ok_or_else(|| anyhow::anyhow!("no firewall backend found"))?;
        println!("backend: {backend:?}");
        for command in takeover.plan(backend) {
            println!("{} {}", command.program, command.args.join(" "));
        }
        return Ok(());
    }

    if rollback {
        takeover
            .rollback()
            .await
            .map_err(|e| anyhow::anyhow!("rollback failed: {e}"))?;
        println!("original resolver restored");
        return Ok(());
    }

    let report = takeover
        .apply()
        .await
        .map_err(|e| anyhow::anyhow!("takeover failed: {e}"))?;
    println!("takeover active via {backend:?}", backend = report.backend);
    println!("  rules applied: {}", report.commands.len());
    println!("  revert with: anovex takeover --rollback");
    Ok(())
}

async fn probe(raw: String, https: bool, samples: usize, timeout: u64, json: bool) -> Result<()> {
    let mut checks = vec![Check::Dns, Check::Tcp];
    let mut target_input = raw.clone();
    let mut port = None;
    if let Some(rest) = raw
        .strip_prefix("https://")
        .or_else(|| raw.strip_prefix("http://"))
    {
        let authority = rest.split('/').next().unwrap_or(rest);
        target_input = authority.to_string();
        checks = if raw.starts_with("https://") {
            vec![Check::Dns, Check::Tcp, Check::Tls, Check::Http]
        } else {
            vec![Check::Dns, Check::Tcp, Check::Http]
        };
    } else if https {
        checks = vec![Check::Dns, Check::Tcp, Check::Tls, Check::Http];
    }
    if let Some((host, p)) = target_input.rsplit_once(':') {
        if !host.is_empty() && p.chars().all(|c| c.is_ascii_digit()) {
            port = p.parse::<u16>().ok();
            target_input = host.to_string();
        }
    }

    let target = match target_input.parse::<std::net::IpAddr>() {
        Ok(ip) => Target::Ip(ip),
        Err(_) => Target::Host(target_input),
    };
    let mut request = ProbeRequest::new(target)
        .with_checks(checks)
        .samples(samples)
        .timeout(Duration::from_secs(timeout));
    if let Some(port) = port {
        request = request.port(port);
    }

    let engine = ProbeEngine::new(ProbeConfig::default())?;
    let report = engine
        .run(request)
        .await
        .map_err(|e| anyhow::anyhow!("probe failed: {e}"))?;
    if json {
        println!("{}", serde_json::to_string_pretty(&*report)?);
    } else {
        println!("target      {} ({})", report.target, report.protocol);
        println!("success     {}", report.success);
        if let Some(ip) = report.resolved_ip {
            println!("resolved    {ip}");
        }
        if let Some(v) = report.timings.dns_ms {
            println!("dns         {v:.2} ms");
        }
        if let Some(v) = report.timings.tcp_ms {
            println!("tcp         {v:.2} ms");
        }
        if let Some(v) = report.timings.tls_ms {
            println!("tls         {v:.2} ms");
        }
        if let Some(v) = report.timings.ttfb_ms {
            println!("ttfb        {v:.2} ms");
        }
        if let Some(v) = report.total_ms {
            println!("total       {v:.2} ms");
        }
        if let Some(code) = report.status_code {
            println!("http status {code}");
        }
        if let Some(j) = report.jitter_ms {
            println!("jitter      {j:.2} ms");
        }
        if let Some(e) = &report.error {
            println!("error       {e}");
        }
    }
    Ok(())
}
