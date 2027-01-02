//! CLI definitions and reporting helpers for `haldir-sentinel-train`.

use std::path::PathBuf;

use clap::{Args, Parser, Subcommand, ValueEnum};
use haldir_sentinel_train::nn_train::TrainConfig;
use haldir_sentinel_train::quantize::CalibrationMetrics;

#[derive(Debug, Parser)]
#[command(name = "haldir-sentinel-train", about = "Offline pure-Rust trainer, Caddy log extractor, INT8 calibrator, and ML-DSA-65 signer")]
pub struct Cli {
    #[command(subcommand)]
    pub cmd: Command,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum CliExtractMode {
    Benign,
    Attack,
}

#[derive(Debug, Args)]
pub struct TrainArgs {
    #[arg(long = "benign")]
    pub benign: Vec<PathBuf>,
    #[arg(long = "attacks")]
    pub attacks: Vec<PathBuf>,
    #[arg(long)]
    pub sim: PathBuf,
    #[arg(long)]
    pub sk: PathBuf,
    #[arg(long)]
    pub out: PathBuf,
    #[arg(long, default_value_t = 12)]
    pub epochs: usize,
    #[arg(long, default_value_t = 32)]
    pub batch_size: usize,
    #[arg(long, default_value_t = 0.002)]
    pub lr: f32,
    #[arg(long, default_value_t = 42)]
    pub seed: u64,
    #[arg(long, default_value_t = 0)]
    pub threads: usize,
    #[arg(long, default_value_t = 6)]
    pub min_window_events: u8,
    #[arg(long, default_value_t = 4)]
    pub eval_stride: u8,
    #[arg(long, default_value_t = 0.25)]
    pub ae_oe_weight: f32,
    #[arg(long, default_value_t = 2.0)]
    pub ae_oe_margin: f32,
    #[arg(long, default_value_t = 0.02)]
    pub trim_fraction: f32,
    #[arg(long, default_value_t = 3)]
    pub qat_epochs: usize,
    #[arg(long, default_value_t = 0.05)]
    pub dro_eta: f32,
    #[arg(long, default_value_t = false)]
    pub no_augment: bool,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Generate a FIPS 204 ML-DSA-65 signing keypair (.pk + 0600 .sk).
    Keygen { #[arg(long)] out_dir: PathBuf },
    /// Stream plain, .gz, or '-' (stdin) Caddy JSON logs into a zero-PII .hds dataset.
    ExtractCaddy {
        /// Log to read; repeat it for each one, oldest first.
        #[arg(long = "log", required = true)]
        logs: Vec<String>,
        #[arg(long)]
        out: PathBuf,
        #[arg(long, default_value_t = 6)]
        min_events: usize,
        #[arg(long)]
        max_windows: Option<usize>,
        #[arg(long, value_enum, default_value_t = CliExtractMode::Benign)]
        mode: CliExtractMode,
    },
    /// Stream Haldir compressed behavioral KV logs (.kv, .kv.gz, or '-') into closed-loop
    /// .hds Sentinel training sets and/or Action|Reaction embedding JSONL(.gz) datasets.
    ExtractKv {
        /// Behavioral KV log to read; repeat oldest first.
        #[arg(long = "log", required = true)]
        logs: Vec<String>,
        #[arg(long)]
        out_benign: Option<PathBuf>,
        #[arg(long)]
        out_attacks: Option<PathBuf>,
        #[arg(long)]
        out_embeddings: Option<PathBuf>,
        #[arg(long, default_value_t = 6)]
        min_events: usize,
        #[arg(long)]
        max_windows: Option<usize>,
        /// Promote pseudonymous session ID (`16-hex`) into benign training set (repeatable).
        #[arg(long = "hard-benign-sid")]
        hard_benign_sids: Vec<String>,
        /// Promote pseudonymous IP hash (`12-hex`, from `haldir bans hard-benign`) into benign set.
        #[arg(long = "hard-benign-ip")]
        hard_benign_ips: Vec<String>,
        /// Newline-delimited file of `sid=<hex>` / `ip=<hex>` hard-benign overrides (repeatable).
        #[arg(long = "hard-benign-file")]
        hard_benign_files: Vec<PathBuf>,
    },
    /// Generate deterministic synthetic behavioral windows across all 4 classes.
    GenSim {
        #[arg(long)]
        out: PathBuf,
        #[arg(long, default_value_t = 42)]
        seed: u64,
        #[arg(long, default_value_t = 8000)]
        windows: usize,
    },
    /// Train from scratch, quantize to INT8, calibrate FPR thresholds, and sign .hmdl v1.
    Train(TrainArgs),
    /// Verify an ML-DSA-65-signed .hmdl v1 model file against a raw .pk public key.
    VerifyHmdl { #[arg(long)] model: PathBuf, #[arg(long)] pk: PathBuf },
}

pub fn build_train_config(args: &TrainArgs) -> TrainConfig {
    let defaults = TrainConfig::default();
    let (status_dropout, proxy_header_jitter, timing_jitter, shortcut_dropout) =
        if args.no_augment {
            (0.0, false, false, 0.0)
        } else {
            (defaults.status_dropout, defaults.proxy_header_jitter, defaults.timing_jitter, defaults.shortcut_dropout)
        };
    TrainConfig {
        epochs: args.epochs,
        batch_size: args.batch_size,
        lr: args.lr,
        ae_oe_weight: args.ae_oe_weight,
        ae_oe_margin: args.ae_oe_margin,
        status_dropout,
        proxy_header_jitter,
        timing_jitter,
        shortcut_dropout,
        dro_eta: args.dro_eta,
        trim_fraction: args.trim_fraction,
        qat_epochs: args.qat_epochs,
        seed: args.seed,
        threads: args.threads,
        ..defaults
    }
}

pub fn fmt_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(s, "{b:02x}");
    }
    s
}

pub fn print_metrics(m: &CalibrationMetrics) {
    let names = ["benign_human", "stealth_ai", "evasive_scrp", "slow_attack"];
    println!("Validation confusion matrix (rows=truth, cols=pred):");
    println!("  {:14} {:>8} {:>8} {:>8} {:>8} {:>8}", "", names[0], names[1], names[2], names[3], "recall");
    for (r, name) in names.iter().enumerate() {
        println!(
            "  {:14} {:>8} {:>8} {:>8} {:>8} {:>7.2}%",
            name, m.confusion[r][0], m.confusion[r][1], m.confusion[r][2], m.confusion[r][3], m.per_class_recall[r] * 100.0
        );
    }
    println!(
        "Calibrated (benign={} attack={} T={:.3} val_nll={:.4}->{:.4}):\n  tarpit  (>= {} / {:.4}): benign_fpr={:.4}% attack_recall={:.2}%\n  shadow  (>= {} / {:.4}): benign_fpr={:.4}% attack_recall={:.2}%\n  anomaly_mse_q16={} ({:.4})",
        m.benign_count, m.attack_count, m.temperature, m.val_nll_before, m.val_nll_after,
        m.tarpit_prob_q16, f32::from(m.tarpit_prob_q16) / 65_535.0, m.tarpit_benign_fpr * 100.0, m.tarpit_attack_recall * 100.0,
        m.shadow_prob_q16, f32::from(m.shadow_prob_q16) / 65_535.0, m.shadow_benign_fpr * 100.0, m.shadow_attack_recall * 100.0,
        m.anomaly_mse_q16, m.anomaly_mse_q16 as f64 / 65_536.0
    );
}
