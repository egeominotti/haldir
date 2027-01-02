use std::net::IpAddr;
use std::path::PathBuf;

use clap::{Parser, Subcommand};

use crate::bait_emit::BaitFormat;
pub use crate::cli_args::{
    BansAction, CanaryAction, CanaryKindArg, PeerAction, ReportFormatArg, SandboxArgs, SimModeArg,
    TetragonAction, VerifyBundleArgs,
};
use crate::mcp_cmd::McpArgs;
use crate::profiles::InitProfile;
use crate::update_cmd::LibcArg;
use crate::watch_cmd::WatchArgs;

/// Haldir — active deception, anti-AI cognitive tarpit, and wire-speed containment daemon.
#[derive(Debug, Parser)]
#[command(name = "haldir", version, about)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Commands,
}

/// Top-level CLI subcommands.
#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Generate keys, starter config, and SQLite WAL DB with initial canaries.
    Init {
        /// Output path for the generated TOML config file.
        #[arg(long, default_value = "haldir.toml")]
        output: PathBuf,
        /// Directory storing node keys, SSH host key, SQLite DB, and JSONL audit log.
        #[arg(long, default_value = "./haldir-data")]
        data_dir: PathBuf,
        /// Overwrite existing config and key files if present.
        #[arg(long, default_value_t = false)]
        force: bool,
        /// Starter decoy pack profile to seed into SQLite.
        #[arg(long, value_enum)]
        profile: Option<InitProfile>,
        /// Auto-detect reverse proxy & backend stack and write a production-hardened config.
        #[arg(long, default_value_t = false)]
        auto: bool,
    },
    /// Run the Haldir daemon using the specified TOML configuration.
    Run {
        /// Path to haldir.toml.
        #[arg(long)]
        config: PathBuf,
        /// Suppress the startup ASCII banner.
        #[arg(long, default_value_t = false)]
        quiet: bool,
    },
    /// Parse and validate a haldir.toml configuration file without starting listeners.
    ValidateConfig {
        /// Path to haldir.toml (default: `./haldir.toml`, then `/etc/haldir/haldir.toml`).
        #[arg(long)]
        config: Option<PathBuf>,
    },
    /// Manage cryptographic canary artifacts stored in SQLite.
    Canary {
        #[command(subcommand)]
        action: CanaryAction,
    },
    /// Run deterministic simulation testing (DST) across multiple fault-injected seeds.
    Sim {
        /// Number of sequential seeds to run.
        #[arg(long)]
        seeds: u64,
        /// Number of virtual clock ticks per seed.
        #[arg(long)]
        ticks: u64,
        /// Starting seed value.
        #[arg(long, default_value_t = 1)]
        seed: u64,
        /// Optional deployment mode override (defaults to alternating standalone/inline).
        #[arg(long, value_enum)]
        mode: Option<SimModeArg>,
    },
    /// Run the deterministic Honeyval-style adversarial deception benchmark.
    Eval {
        /// Benchmark seed.
        #[arg(long, default_value_t = 1)]
        seed: u64,
    },
    /// Live terminal telemetry dashboard and zero-LLM maze demo.
    Top {
        /// Optional path to haldir.toml for auto-discovering metrics URL, mode, and SQLite DB
        #[arg(long)]
        config: Option<PathBuf>,
        /// Admin metrics URL to poll (auto-discovered from haldir.toml, or http://127.0.0.1:9090/metrics)
        #[arg(long)]
        metrics_url: Option<String>,
        /// Optional SQLite database path for live bans/trip/outbox counts
        #[arg(long)]
        sqlite_path: Option<PathBuf>,
        /// Refresh interval in milliseconds
        #[arg(long, default_value_t = 1000)]
        interval_ms: u64,
        /// Render a single snapshot and exit (script/CI friendly)
        #[arg(long)]
        once: bool,
        /// Launch self-contained live demo (real Haldir + simulated AI agent hitting hidden comment -> 90-hop zero-LLM maze)
        #[arg(long)]
        demo: bool,
        /// Max steps in --demo mode (0 = default 90)
        #[arg(long, default_value_t = 90)]
        demo_steps: usize,
    },
    /// Generate a forensic per-attacker timeline and SOC/CISO ROI report from SQLite WAL.
    Report {
        /// Optional path to haldir.toml (auto-discovers ./haldir.toml or /etc/haldir/haldir.toml).
        #[arg(long)]
        config: Option<PathBuf>,
        /// Direct path to Haldir's SQLite WAL database (overrides config).
        #[arg(long)]
        sqlite_path: Option<PathBuf>,
        /// Filter timelines to actors matching this substring (e.g. an IP, session, or pod).
        #[arg(long)]
        actor: Option<String>,
        /// Output report format.
        #[arg(long, value_enum, default_value_t = ReportFormatArg::Markdown)]
        format: ReportFormatArg,
        /// Only include events from the last N hours (0 = all retained events).
        #[arg(long, default_value_t = 0)]
        since_hours: u64,
        /// Maximum audit events to inspect from SQLite (bounded for safety).
        #[arg(long, default_value_t = 5_000)]
        limit: usize,
        /// Optional file path to write the report (prints to stdout when omitted).
        #[arg(long)]
        output: Option<PathBuf>,
        /// Merge authenticated audit streams from all configured mesh peers for cross-server correlation.
        #[arg(long, default_value_t = false)]
        fleet: bool,
        /// Export a tamper-evident, ML-DSA-65 signed forensic evidence bundle into this directory.
        #[arg(long)]
        bundle: Option<PathBuf>,
    },
    /// Inspect active bans, unban an IP, or manage dead-letter outbox rows.
    Bans {
        #[command(subcommand)]
        action: BansAction,
    },
    /// Remove active bans for an IP or CIDR prefix from SQLite WAL and the live daemon BanTable.
    Unban {
        /// IP address (IPv4/IPv6) or CIDR prefix (e.g. `2001:db8::/64`) to unban.
        target: String,
        /// Path to haldir.toml (default: `./haldir.toml`, then `/etc/haldir/haldir.toml`).
        #[arg(long)]
        config: Option<PathBuf>,
        /// Also propagate a signed cluster unban across all configured `[enforce] peer_urls`.
        #[arg(long, default_value_t = false)]
        cluster: bool,
        /// Emit machine-readable JSON output.
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Offline dry-run tester evaluating allowlist, path canonicalizer, canaries, exploit traps, and Zero-Rule WAF.
    Check {
        /// Path to haldir.toml (default: `./haldir.toml`, then `/etc/haldir/haldir.toml`).
        #[arg(long)]
        config: Option<PathBuf>,
        /// HTTP method (default: GET).
        #[arg(long, default_value = "GET")]
        method: String,
        /// HTTP URI or path + query string to evaluate (e.g. `/.env` or `/search?q=...`).
        #[arg(long)]
        uri: String,
        /// Optional request header in `Name: Value` format (repeatable).
        #[arg(long = "header")]
        headers: Vec<String>,
        /// Optional request body string to inspect with Zero-Rule WAF.
        #[arg(long)]
        body: Option<String>,
        /// Optional upstream response body string to test against Response Exfiltration / DLP Guard.
        #[arg(long)]
        response_body: Option<String>,
        /// Optional client IP address to test against `allowlist_cidrs`.
        #[arg(long)]
        ip: Option<IpAddr>,
        /// Emit machine-readable JSON output.
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Self-update Haldir from verified GitHub Releases (SHA-256 + atomic swap + `.prev` rollback).
    Update {
        /// Target release version (`latest`, `0.2.6`, or `v0.2.6`).
        #[arg(long, default_value = "latest")]
        version: String,
        /// Check whether a newer release is available without modifying disk.
        #[arg(long, default_value_t = false)]
        check: bool,
        /// Atomically restore the previous binary backup (`haldir.prev`).
        #[arg(long, default_value_t = false)]
        rollback: bool,
        /// Air-gapped update directory containing the release `.tar.gz` and `SHA256SUMS`.
        #[arg(long)]
        offline_dir: Option<PathBuf>,
        /// Linux C library artifact selector (`auto` defaults to static `musl`).
        #[arg(long, value_enum, default_value_t = LibcArg::Auto)]
        libc: LibcArg,
        /// Optional release base URL override (HTTPS required; loopback HTTP allowed for local tests).
        #[arg(long)]
        base_url: Option<String>,
        /// Optional target binary path to replace (defaults to the running executable).
        #[arg(long)]
        target_bin: Option<PathBuf>,
        /// Restart `haldir.service` if it runs the replaced binary, and fail unless it stays up.
        #[arg(long, default_value_t = false)]
        restart_systemd: bool,
        /// Resolve and validate the update plan without replacing the binary.
        #[arg(long, default_value_t = false)]
        dry_run: bool,
        /// Reinstall even when already on the requested version, or on a newer one than `latest`.
        #[arg(short, long, default_value_t = false)]
        force: bool,
        /// Emit machine-readable JSON output.
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Run preflight diagnostics (config, TLS PEM, 0600 permissions, kernel Landlock/XDP, live daemon).
    Doctor {
        /// Optional path to haldir.toml (auto-discovers `./haldir.toml` or `/etc/haldir/haldir.toml`).
        #[arg(long)]
        config: Option<PathBuf>,
        /// Emit machine-readable JSON output.
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Print a concise one-shot status summary of daemon health, bans, outbox, and telemetry.
    Status {
        /// Optional path to haldir.toml (auto-discovers `./haldir.toml` or `/etc/haldir/haldir.toml`).
        #[arg(long)]
        config: Option<PathBuf>,
        /// Emit machine-readable JSON output.
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Validate `haldir.toml` and send zero-downtime `SIGHUP` to the running Haldir daemon.
    Reload {
        /// Optional path to haldir.toml (auto-discovers `./haldir.toml` or `/etc/haldir/haldir.toml`).
        #[arg(long)]
        config: Option<PathBuf>,
        /// Explicit daemon PID to signal (auto-detects systemd MainPID or `haldir run` when omitted).
        // To `kill`, 0 is the caller with its whole process group, and larger numbers turn negative.
        #[arg(long, value_parser = clap::value_parser!(u32).range(1..=0x7fff_ffff))]
        pid: Option<u32>,
        /// Emit machine-readable JSON output.
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Send a synthetic connectivity test to the configured Slack, Discord, or OCSF alert sink.
    TestAlert {
        /// Path to haldir.toml (default: `./haldir.toml`, then `/etc/haldir/haldir.toml`).
        #[arg(long)]
        config: Option<PathBuf>,
    },
    /// Emit a zero-dependency WordPress mu-plugin (`haldir-canary-comment.php`) for HTML canary bait.
    EmitWpPlugin {
        /// Path to haldir.toml (default: `./haldir.toml`, then `/etc/haldir/haldir.toml`).
        #[arg(long)]
        config: Option<PathBuf>,
        /// Optional output path (prints PHP source to stdout when omitted).
        #[arg(long)]
        output: Option<PathBuf>,
    },
    /// Emit a passive AI-agent canary bait snippet for ANY backend stack or reverse proxy.
    EmitBait {
        /// Target backend stack or proxy format.
        #[arg(long, value_enum, default_value_t = BaitFormat::Html)]
        format: BaitFormat,
        /// Path to haldir.toml (default: `./haldir.toml`, then `/etc/haldir/haldir.toml`).
        #[arg(long)]
        config: Option<PathBuf>,
        /// Optional output path (prints snippet to stdout when omitted).
        #[arg(long)]
        output: Option<PathBuf>,
    },
    /// Generate backend-agnostic Cilium Tetragon kernel anti-RCE / anti-privesc TracingPolicies.
    Tetragon {
        #[command(subcommand)]
        action: TetragonAction,
    },
    /// Generate and manage self-contained Ed25519 PQ-TLS / mTLS certificates for peer federation.
    Peer {
        #[command(subcommand)]
        action: PeerAction,
    },
    /// Confine any backend process under Linux Landlock W^X + NO_NEW_PRIVS and exec it directly.
    Sandbox(SandboxArgs),
    /// Tail Caddy/Nginx/Apache access logs without editing reverse proxy configs and enforce bans.
    Watch(WatchArgs),
    /// Run Haldir's Blue-Team Model Context Protocol (MCP) stdio server for AI SOC & analyst clients.
    Mcp(McpArgs),
    /// Offline-verify a tamper-evident ML-DSA-65 signed forensic evidence bundle.
    VerifyBundle(VerifyBundleArgs),
}
