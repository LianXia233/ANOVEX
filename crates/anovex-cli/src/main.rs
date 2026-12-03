//! anovex CLI: run / check / convert / import / probe.

use std::path::PathBuf;
use std::time::Duration;

use anovex_option::convert::{json_to_toml, ConversionResult};
use anovex_option::load;
use anovex_option::mihomo::mihomo_to_toml;
use anovex_probe::engine::ProbeConfig;
use anovex_probe::{Check, ProbeEngine, ProbeRequest, Target};
use anovex_runtime::Runtime;
use anyhow::{Context, Result};
use clap::{Parser, Subcommand, ValueEnum};

#[derive(Copy, Clone, Debug, PartialEq, Eq, ValueEnum)]
enum ConfigFormat {
    /// Detect from the document shape (JSON object vs YAML mapping).
    Auto,
    /// sing-box / anovex JSON configuration.
    Singbox,
    /// MetaCubeX/mihomo (Clash.Meta) YAML configuration.
    Mihomo,
}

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
        /// Supervise the core and restart it when the WebUI applies a new profile/config.
        #[arg(long)]
        supervise: bool,
    },
    /// Validate a configuration and print a summary.
    Check {
        #[arg(default_value = "config.toml")]
        config: PathBuf,
    },
    /// Convert a sing-box JSON or mihomo/Clash YAML configuration to TOML.
    Convert {
        input: PathBuf,
        #[arg(short, long)]
        output: Option<PathBuf>,
        /// Source format; `auto` inspects the document.
        #[arg(long, value_enum, default_value_t = ConfigFormat::Auto)]
        format: ConfigFormat,
        /// Validate the converted TOML before writing it.
        #[arg(long)]
        validate: bool,
    },
    /// Import a local file or subscription URL and write a validated anovex TOML config.
    Import {
        /// Local path or http(s) subscription URL.
        source: String,
        #[arg(short, long, default_value = "config.toml")]
        output: PathBuf,
        #[arg(long, value_enum, default_value_t = ConfigFormat::Auto)]
        format: ConfigFormat,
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
            Command::Run { config, supervise } => run(config, supervise).await,
            Command::Check { config } => check(config),
            Command::Convert {
                input,
                output,
                format,
                validate,
            } => convert(input, output, format, validate),
            Command::Import {
                source,
                output,
                format,
            } => import(source, output, format).await,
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

async fn run(path: PathBuf, supervise: bool) -> Result<()> {
    let absolute = std::fs::canonicalize(&path).unwrap_or_else(|_| path.clone());
    std::env::set_var("ANOVEX_CONFIG_PATH", &absolute);

    // Supervisor mode: re-spawn ourselves as the actual core process and restart it when the
    // child exits with code 75 (config/profile apply requested by the WebUI).
    if supervise && std::env::var("ANOVEX_SUPERVISED").as_deref() != Ok("1") {
        let exe = std::env::current_exe().context("locating the anovex binary")?;
        loop {
            let status = std::process::Command::new(&exe)
                .arg("run")
                .arg("--config")
                .arg(&absolute)
                .env("ANOVEX_SUPERVISED", "1")
                .env("ANOVEX_CONFIG_PATH", &absolute)
                .status()
                .context("spawning the supervised core")?;
            match status.code() {
                Some(75) => {
                    eprintln!("anovex: configuration changed, restarting core");
                    continue;
                }
                Some(code) => std::process::exit(code),
                None => std::process::exit(1),
            }
        }
    }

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

fn convert(
    input: PathBuf,
    output: Option<PathBuf>,
    format: ConfigFormat,
    validate: bool,
) -> Result<()> {
    let text =
        std::fs::read_to_string(&input).with_context(|| format!("reading {}", input.display()))?;
    let result = convert_text(&text, format)?;
    report(&result);
    if !result.errors.is_empty() {
        anyhow::bail!(
            "conversion produced {} error(s); output not written",
            result.errors.len()
        );
    }
    if validate {
        validate_generated(&result.toml)?;
    }
    write_output(&result.toml, output)
}

async fn import(source: String, output: PathBuf, format: ConfigFormat) -> Result<()> {
    let text = if source.starts_with("http://") || source.starts_with("https://") {
        fetch_subscription(&source).await?
    } else {
        std::fs::read_to_string(&source).with_context(|| format!("reading {source}"))?
    };
    let (text, decoded) = maybe_decode_base64(&text);
    if decoded {
        println!("input looked like a base64 subscription; decoded before conversion");
    }
    let result = convert_text(&text, format)?;
    report(&result);
    if !result.errors.is_empty() {
        anyhow::bail!(
            "conversion produced {} error(s); output not written",
            result.errors.len()
        );
    }
    validate_generated(&result.toml)?;
    write_output(&result.toml, Some(output.clone()))?;
    println!(
        "imported into {} (WebUI: http://{} {} )",
        output.display(),
        anovex_option::config::DEFAULT_WEBUI_CONTROLLER,
        anovex_option::config::WEBUI_PATH
    );
    Ok(())
}

fn convert_text(text: &str, format: ConfigFormat) -> Result<ConversionResult> {
    let format = match format {
        ConfigFormat::Auto => {
            if text.trim_start().starts_with('{') {
                ConfigFormat::Singbox
            } else {
                ConfigFormat::Mihomo
            }
        }
        other => other,
    };
    match format {
        ConfigFormat::Singbox => {
            json_to_toml(text).map_err(|e| anyhow::anyhow!("conversion failed: {e}"))
        }
        ConfigFormat::Mihomo => {
            mihomo_to_toml(text).map_err(|e| anyhow::anyhow!("conversion failed: {e}"))
        }
        ConfigFormat::Auto => unreachable!("auto is resolved above"),
    }
}

fn report(result: &ConversionResult) {
    for warning in &result.warnings {
        eprintln!("warning: {warning}");
    }
    for error in &result.errors {
        eprintln!("error: {error}");
    }
}

fn validate_generated(toml_text: &str) -> Result<()> {
    let config = anovex_option::Config::parse_str(toml_text)
        .map_err(|e| anyhow::anyhow!("converted configuration is invalid: {e}"))?;
    config
        .validate()
        .map_err(|e| anyhow::anyhow!("converted configuration fails validation: {e}"))?;
    println!(
        "validated: inbounds={} outbounds={} dns_servers={} rules={}",
        config.inbounds.len(),
        config.outbounds.len(),
        config.dns.servers.len(),
        config.route.rules.len()
    );
    Ok(())
}

fn write_output(toml_text: &str, output: Option<PathBuf>) -> Result<()> {
    match output {
        Some(path) => {
            std::fs::write(&path, toml_text)?;
            println!("wrote {}", path.display());
        }
        None => print!("{toml_text}"),
    }
    Ok(())
}

async fn fetch_subscription(url: &str) -> Result<String> {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(30))
        .user_agent("anovex/0.1 (clash.meta compatible)")
        .build()
        .context("building HTTP client")?;
    let response = client
        .get(url)
        .send()
        .await
        .with_context(|| format!("fetching {url}"))?;
    let status = response.status();
    if !status.is_success() {
        anyhow::bail!("subscription fetch failed: HTTP {status}");
    }
    response.text().await.context("reading subscription body")
}

/// Subscriptions are frequently base64-encoded YAML. Returns the original text when decoding
/// does not produce something that looks like a configuration document.
fn maybe_decode_base64(text: &str) -> (String, bool) {
    let compact: String = text.chars().filter(|c| !c.is_whitespace()).collect();
    if compact.len() < 64 || compact.contains(':') {
        return (text.to_string(), false);
    }
    use base64::Engine;
    for engine in [
        base64::engine::general_purpose::STANDARD,
        base64::engine::general_purpose::URL_SAFE,
        base64::engine::general_purpose::STANDARD_NO_PAD,
    ] {
        if let Ok(bytes) = engine.decode(&compact) {
            if let Ok(decoded) = String::from_utf8(bytes) {
                let trimmed = decoded.trim_start();
                if trimmed.starts_with('{') || trimmed.contains(':') || trimmed.contains("proxies")
                {
                    return (decoded, true);
                }
            }
        }
    }
    (text.to_string(), false)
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
