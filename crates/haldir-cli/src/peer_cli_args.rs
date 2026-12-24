use std::path::PathBuf;

use clap::Subcommand;

/// Peer-to-peer mesh PKI, PQ-TLS/mTLS, and zero-touch enrollment subcommands.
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
    /// Pack a single-node PQ-mTLS + ML-DSA-65 enrollment bundle or token (NEVER includes `peer-ca.key`).
    Pack {
        /// Directory produced by `haldir peer init-tls` (reads `peer-ca.crt`, `<node>.{crt,key}`, `haldir-peer.key`).
        #[arg(long)]
        pki_dir: PathBuf,
        /// Target node name matching `<node>.{crt,key}`.
        #[arg(long)]
        node: String,
        /// Listener address for `[http] peer_listen_addr` (e.g. `0.0.0.0:9092`).
        #[arg(long, default_value = "0.0.0.0:9092")]
        listen_addr: String,
        /// Remote peer sync endpoint URL (repeatable, e.g. `https://203.0.113.20:9092/_haldir/ingest/peer-sync`).
        #[arg(long = "peer-url", required = true)]
        peer_urls: Vec<String>,
        /// Allowed peer source CIDR for pre-TLS gating and stealth nftables (repeatable, e.g. `203.0.113.20/32`).
        #[arg(long = "peer-cidr")]
        peer_allowed_cidrs: Vec<String>,
        /// Remote peer ML-DSA-65 public key `<name>=<path>` (repeatable).
        #[arg(long = "peer-mldsa-pk")]
        peer_ml_dsa_pks: Vec<String>,
        /// Write bundle JSON (mode 0600) to this path.
        #[arg(long)]
        output: Option<PathBuf>,
        /// Emit compact `haldir-mesh-v1:...` enrollment token to stdout.
        #[arg(long, default_value_t = false)]
        token: bool,
        /// Overwrite existing non-symlink bundle file.
        #[arg(long, default_value_t = false)]
        force: bool,
        /// Emit machine-readable JSON summary.
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Apply a PQ-mTLS enrollment bundle or token to this node (`haldir.toml`, 0600 keys, optional nftables/systemd).
    Apply {
        /// Path to enrollment bundle file created by `haldir peer pack`.
        #[arg(long)]
        bundle: Option<PathBuf>,
        /// Compact `haldir-mesh-v1:...` token created by `haldir peer pack --token`.
        #[arg(long)]
        token: Option<String>,
        /// Target `haldir.toml` to update atomically.
        #[arg(long, default_value = "/etc/haldir/haldir.toml")]
        config: PathBuf,
        /// Directory where `peer-ca.crt` and `<node>.{crt,key}` will be installed.
        #[arg(long)]
        pki_dir: Option<PathBuf>,
        /// Optional path to write isolated `table inet haldir_peer_stealth` nftables rules.
        #[arg(long)]
        nft_out: Option<PathBuf>,
        /// Optional path to write systemd drop-in (`HALDIR_PEER_SECRET_FILE=...`).
        #[arg(long)]
        systemd_dropin: Option<PathBuf>,
        /// Write systemd drop-in directly to `/etc/systemd/system/haldir.service.d/30-peer.conf`.
        #[arg(long, default_value_t = false)]
        install_systemd_dropin: bool,
        /// Emit machine-readable JSON summary.
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Probe all configured PQ-mTLS + ML-DSA-65 mesh peers for live health, bans, DLQ, and cert expiry.
    Status {
        /// Optional path to haldir.toml (auto-discovers `./haldir.toml` or `/etc/haldir/haldir.toml`).
        #[arg(long)]
        config: Option<PathBuf>,
        /// Emit machine-readable JSON fleet status report.
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Revoke a compromised peer's X.509 cert serial and/or node_id in `haldir.toml` (activate with `haldir reload`).
    Revoke {
        /// Path to the compromised peer's PEM certificate (serial extracted automatically).
        #[arg(long)]
        cert: Option<PathBuf>,
        /// Explicit hex X.509 certificate serial to revoke (repeatable via successive runs).
        #[arg(long)]
        serial: Option<String>,
        /// Compromised peer's 16-hex `origin_node_id` to block at application layer.
        #[arg(long)]
        node_id: Option<String>,
        /// Also remove this CIDR from `[http] peer_allowed_cidrs` (repeatable).
        #[arg(long = "remove-cidr")]
        remove_cidrs: Vec<String>,
        /// Also remove this peer URL from `[enforce] peer_urls` (repeatable).
        #[arg(long = "remove-url")]
        remove_urls: Vec<String>,
        /// Target `haldir.toml` to update atomically.
        #[arg(long, default_value = "/etc/haldir/haldir.toml")]
        config: PathBuf,
        /// Emit machine-readable JSON summary.
        #[arg(long, default_value_t = false)]
        json: bool,
    },
}
