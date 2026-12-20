use std::net::IpAddr;
use std::path::PathBuf;

use clap::{Parser, Subcommand};

use crate::bait_emit::BaitFormat;
pub use crate::cli_args::{
    BansAction, CanaryAction, CanaryKindArg, ReportFormatArg, SimModeArg,
};
use crate::profiles::InitProfile;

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
        #[arg(long, value_enum, default_value_t = InitProfile::Default)]
        profile: InitProfile,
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
        /// Path to haldir.toml.
        #[arg(long)]
        config: PathBuf,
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
    },
    /// Inspect active bans, unban an IP, or manage dead-letter outbox rows.
    Bans {
        #[command(subcommand)]
        action: BansAction,
    },
    /// Remove active bans for an IP from SQLite WAL and the live daemon BanTable.
    Unban {
        /// IP address (IPv4 or IPv6) to unban.
        ip: IpAddr,
        /// Path to haldir.toml.
        #[arg(long, default_value = "haldir.toml")]
        config: PathBuf,
        /// Emit machine-readable JSON output.
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Offline dry-run tester evaluating allowlist, path canonicalizer, canaries, and exploit traps.
    Check {
        /// Path to haldir.toml.
        #[arg(long, default_value = "haldir.toml")]
        config: PathBuf,
        /// HTTP URI or path + query string to evaluate (e.g. `/.env` or `/search?q=...`).
        #[arg(long)]
        uri: String,
        /// Optional request header in `Name: Value` format (repeatable).
        #[arg(long = "header")]
        headers: Vec<String>,
        /// Optional client IP address to test against `allowlist_cidrs`.
        #[arg(long)]
        ip: Option<IpAddr>,
        /// Emit machine-readable JSON output.
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Send a synthetic connectivity test to the configured Slack, Discord, or OCSF alert sink.
    TestAlert {
        /// Path to haldir.toml.
        #[arg(long, default_value = "haldir.toml")]
        config: PathBuf,
    },
    /// Emit a zero-dependency WordPress mu-plugin (`haldir-canary-comment.php`) for HTML canary bait.
    EmitWpPlugin {
        /// Path to haldir.toml.
        #[arg(long, default_value = "haldir.toml")]
        config: PathBuf,
        /// Optional output path (prints PHP source to stdout when omitted).
        #[arg(long)]
        output: Option<PathBuf>,
    },
    /// Emit a passive AI-agent canary bait snippet for ANY backend stack or reverse proxy.
    EmitBait {
        /// Target backend stack or proxy format.
        #[arg(long, value_enum, default_value_t = BaitFormat::Html)]
        format: BaitFormat,
        /// Path to haldir.toml.
        #[arg(long, default_value = "haldir.toml")]
        config: PathBuf,
        /// Optional output path (prints snippet to stdout when omitted).
        #[arg(long)]
        output: Option<PathBuf>,
    },
}
