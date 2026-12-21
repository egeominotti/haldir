use std::path::PathBuf;

use clap::{Args, Subcommand, ValueEnum};
use haldir_core::DeploymentMode;
use ipnet::IpNet;

use crate::tetragon_policy::TetragonPolicyMode;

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
    /// Remove active bans for an IP or CIDR prefix from SQLite WAL and the live daemon BanTable.
    Unban {
        /// IP address (IPv4/IPv6) or CIDR prefix (e.g. `2001:db8::/64`) to unban.
        target: String,
        /// Path to haldir.toml.
        #[arg(long, default_value = "haldir.toml")]
        config: PathBuf,
        /// Emit machine-readable JSON output.
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Enqueue a durable CIDR prefix ban (`DropCidr`) into SQLite WAL outbox.
    BanCidr {
        /// CIDR prefix to ban (e.g. `2001:db8:abcd::/64` or `198.51.100.0/24`).
        cidr: IpNet,
        /// Ban TTL in seconds.
        #[arg(long, default_value_t = 3600)]
        ttl_secs: u64,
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

/// Cilium Tetragon kernel anti-RCE / anti-privesc policy subcommands.
#[derive(Debug, Subcommand)]
pub enum TetragonAction {
    /// Emit a backend-agnostic Cilium Tetragon TracingPolicy blocking 0-day RCE, fileless exec, and privesc.
    EmitRcePolicy {
        /// Policy mode: `detect` (audit-only soak) or `enforce` (`Sigkill`).
        #[arg(long, value_enum, default_value_t = TetragonPolicyMode::Detect)]
        mode: TetragonPolicyMode,
        /// Backend binary prefix to protect (repeatable; defaults to php-fpm/node/python/java/ruby/nginx/apache/caddy).
        #[arg(long = "backend-binary")]
        backend_binaries: Vec<String>,
        /// Upload or immutable code directory to guard against webshell writes (avoid writable plugin/cache dirs; repeatable).
        #[arg(long = "app-dir")]
        app_dirs: Vec<String>,
        /// Also add a non-loopback `tcp_connect` reverse-shell egress guard (air-gapped backends only; breaks SMTP/payment/update APIs unless allowlisted).
        #[arg(long, default_value_t = false)]
        deny_egress: bool,
        /// Optional output path to write the YAML manifest (prints to stdout when omitted).
        #[arg(long)]
        output: Option<PathBuf>,
    },
}

/// Peer-to-peer mesh PKI and PQ-TLS/mTLS certificate subcommands.
#[derive(Debug, Subcommand)]
pub enum PeerAction {
    /// Bootstrap a private Ed25519 Mesh CA, per-node PQ-TLS 1.3 / mTLS certificates, and shared HMAC key.
    InitTls {
        /// Output directory for `peer-ca.{crt,key}`, `<node>.{crt,key}`, and optional `haldir-peer.key`.
        #[arg(long, default_value = "./haldir-peer-pki")]
        out_dir: PathBuf,
        /// Peer node specification `<name>=<ip-or-dns>[,<ip-or-dns>...]` (repeatable).
        #[arg(long = "node", required = true)]
        nodes: Vec<String>,
        /// Certificate validity period in days (1..=7300, default 3650).
        #[arg(long, default_value_t = 3650)]
        days: u32,
        /// Also generate a fresh mode-0600 shared `haldir-peer.key` HMAC secret.
        #[arg(long, default_value_t = true, action = clap::ArgAction::Set)]
        with_secret: bool,
        /// Overwrite existing non-symlink files in `--out-dir`.
        #[arg(long, default_value_t = false)]
        force: bool,
        /// Emit machine-readable JSON output.
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Issue a certificate for an additional node signed by an existing Mesh CA.
    IssueCert {
        /// Path to existing `peer-ca.crt`.
        #[arg(long)]
        ca_cert: PathBuf,
        /// Path to existing `peer-ca.key`.
        #[arg(long)]
        ca_key: PathBuf,
        /// Node name (used as CN and output filename `<name>.{crt,key}`).
        #[arg(long)]
        name: String,
        /// IP address or DNS Subject Alternative Name (repeatable).
        #[arg(long = "san", required = true)]
        sans: Vec<String>,
        /// Output directory for `<name>.{crt,key}`.
        #[arg(long, default_value = ".")]
        out_dir: PathBuf,
        /// Certificate validity period in days (1..=7300, default 3650).
        #[arg(long, default_value_t = 3650)]
        days: u32,
        /// Overwrite existing non-symlink files.
        #[arg(long, default_value_t = false)]
        force: bool,
        /// Emit machine-readable JSON output.
        #[arg(long, default_value_t = false)]
        json: bool,
    },
}

/// Arguments for `haldir sandbox -- <COMMAND> [ARGS...]`.
#[derive(Debug, Args)]
pub struct SandboxArgs {
    /// Read-only path (no Execute permission; repeatable, e.g. `/var/www/html`).
    #[arg(long = "ro")]
    pub ro_paths: Vec<PathBuf>,
    /// Read-write W^X path (NEVER Execute; repeatable, e.g. `/var/www/html/wp-content/uploads`).
    #[arg(long = "rw")]
    pub rw_paths: Vec<PathBuf>,
    /// Read+Execute binary/library directory (repeatable; system runtime dirs included by default).
    #[arg(long = "exec-dir")]
    pub exec_dirs: Vec<PathBuf>,
    /// Do not automatically include standard system runtime RO/Exec directories.
    #[arg(long, default_value_t = false)]
    pub no_default_sys: bool,
    /// Fail closed without executing if the kernel lacks Landlock LSM support.
    #[arg(long, default_value_t = false)]
    pub strict: bool,
    /// Validate and print the confinement plan without executing the target command.
    #[arg(long, default_value_t = false)]
    pub dry_run: bool,
    /// Emit machine-readable JSON output (for `--dry-run`).
    #[arg(long, default_value_t = false)]
    pub json: bool,
    /// Target backend command and arguments after `--`.
    #[arg(last = true, required = true)]
    pub command: Vec<String>,
}
