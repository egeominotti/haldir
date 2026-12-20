use std::net::IpAddr;
use std::path::PathBuf;

use clap::{Subcommand, ValueEnum};
use haldir_core::DeploymentMode;

/// Ban and outbox operator subcommands.
#[derive(Debug, Subcommand)]
pub enum BansAction {
    /// List active bans from the live daemon (falling back to SQLite WAL).
    List {
        /// Path to haldir.toml.
        #[arg(long, default_value = "haldir.toml")]
        config: PathBuf,
        /// Emit machine-readable JSON output.
        #[arg(long, default_value_t = false)]
        json: bool,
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
    /// List dead-letter outbox rows that exhausted retries.
    DeadLetters {
        /// Path to haldir.toml.
        #[arg(long, default_value = "haldir.toml")]
        config: PathBuf,
        /// Maximum dead-letter rows to list.
        #[arg(long, default_value_t = 50)]
        limit: usize,
        /// Emit machine-readable JSON output.
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Requeue all dead-letter outbox rows back to pending for immediate retry.
    RequeueDeadLetters {
        /// Path to haldir.toml.
        #[arg(long, default_value = "haldir.toml")]
        config: PathBuf,
    },
}

/// Canary management subcommands.
#[derive(Debug, Subcommand)]
pub enum CanaryAction {
    /// Mint and persist a new canary token or keypair in SQLite.
    Generate {
        /// Category of canary artifact to generate.
        #[arg(long, value_enum)]
        kind: CanaryKindArg,
        /// Path to haldir.toml.
        #[arg(long)]
        config: PathBuf,
        /// SSH public-key SHA-256 fingerprint (required for `--kind ssh-pubkey`).
        #[arg(long)]
        pubkey: Option<String>,
    },
    /// Revoke an active canary by its 16-character hexadecimal ID.
    Revoke {
        /// 16-character lowercase/uppercase hex CanaryId.
        #[arg(long)]
        id: String,
        /// Path to haldir.toml.
        #[arg(long)]
        config: PathBuf,
    },
    /// List all registered canaries (active and revoked) stored in SQLite.
    List {
        /// Path to haldir.toml.
        #[arg(long, default_value = "haldir.toml")]
        config: PathBuf,
        /// Emit machine-readable JSON output.
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Plant realistic host decoy credential files and emit a Cilium Tetragon TracingPolicy.
    Plant {
        /// Path to haldir.toml.
        #[arg(short, long, default_value = "haldir.toml")]
        config: PathBuf,
        /// Directory where decoy credential files will be planted.
        #[arg(long)]
        dir: PathBuf,
        /// Optional path to write the generated Cilium Tetragon TracingPolicy YAML.
        #[arg(long)]
        tetragon_out: Option<PathBuf>,
        /// Overwrite existing planted files (symlinks are always rejected).
        #[arg(long, default_value_t = false)]
        force: bool,
    },
}

/// Supported CLI canary kinds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum CanaryKindArg {
    Route,
    #[value(name = "aws-key")]
    AwsKey,
    Bearer,
    #[value(name = "api-key")]
    ApiKey,
    #[value(name = "mcp-tool")]
    McpTool,
    Semantic,
    #[value(name = "ssh-pubkey")]
    SshPubkey,
}

/// Output format selector for `haldir report`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ReportFormatArg {
    Markdown,
    Json,
}

/// Deployment mode selector for `haldir sim`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum SimModeArg {
    Standalone,
    Inline,
}

impl From<SimModeArg> for DeploymentMode {
    fn from(arg: SimModeArg) -> Self {
        match arg {
            SimModeArg::Standalone => Self::Standalone,
            SimModeArg::Inline => Self::Inline,
        }
    }
}
