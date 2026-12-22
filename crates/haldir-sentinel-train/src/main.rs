//! Standalone offline CLI binary `haldir-sentinel-train`.
#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used, clippy::panic))]

use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use clap::{Parser, Subcommand, ValueEnum};
use haldir_sentinel_train::caddy_extract::{ExtractMode, ExtractOptions, extract_caddy_logs};
use haldir_sentinel_train::dataset::{DatasetSample, read_hds, split_grouped, write_hds};
use haldir_sentinel_train::error::TrainError;
use haldir_sentinel_train::export::{
    keygen_to_dir, validate_sk_file, validate_window_header_args, verify_hmdl_file,
    write_signed_hmdl,
};
use haldir_sentinel_train::nn_train::{TrainConfig, train_model};
use haldir_sentinel_train::quantize::{CalibrationMetrics, calibrate_and_quantize};
use haldir_sentinel_train::sim_gen::generate_sim_windows;

#[derive(Debug, Parser)]
#[command(
    name = "haldir-sentinel-train",
    about = "Offline pure-Rust trainer, Caddy log extractor, INT8 calibrator, and ML-DSA-65 signer"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Command,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum CliExtractMode {
    Benign,
    Attack,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Generate a FIPS 204 ML-DSA-65 signing keypair (.pk + 0600 .sk).
    Keygen {
        #[arg(long)]
        out_dir: PathBuf,
    },
    /// Stream plain, .gz, or '-' (stdin) Caddy JSON logs into a zero-PII .hds dataset.
    ExtractCaddy {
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
    Train {
        #[arg(long = "benign")]
        benign: Vec<PathBuf>,
        #[arg(long = "attacks")]
        attacks: Vec<PathBuf>,
        #[arg(long)]
        sim: PathBuf,
        #[arg(long)]
        sk: PathBuf,
        #[arg(long)]
        out: PathBuf,
        #[arg(long, default_value_t = 12)]
        epochs: usize,
        #[arg(long, default_value_t = 32)]
        batch_size: usize,
        #[arg(long, default_value_t = 0.002)]
        lr: f32,
        #[arg(long, default_value_t = 42)]
        seed: u64,
        #[arg(long, default_value_t = 0)]
        threads: usize,
        #[arg(long, default_value_t = 6)]
        min_window_events: u8,
        #[arg(long, default_value_t = 4)]
        eval_stride: u8,
    },
    /// Verify an ML-DSA-65-signed .hmdl v1 model file against a raw .pk public key.
    VerifyHmdl {
        #[arg(long)]
        model: PathBuf,
        #[arg(long)]
        pk: PathBuf,
    },
}

fn fmt_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(s, "{b:02x}");
    }
    s
}

fn print_metrics(m: &CalibrationMetrics) {
    let names = ["benign_human", "stealth_ai", "evasive_scrp", "slow_attack"];
    println!("Validation confusion matrix (rows=truth, cols=pred):");
    println!("  {:14} {:>8} {:>8} {:>8} {:>8} {:>8}", "", names[0], names[1], names[2], names[3], "recall");
    for (r, name) in names.iter().enumerate() {
        println!(
            "  {:14} {:>8} {:>8} {:>8} {:>8} {:>7.2}%",
            name,
            m.confusion[r][0],
            m.confusion[r][1],
            m.confusion[r][2],
            m.confusion[r][3],
            m.per_class_recall[r] * 100.0
        );
    }
    println!(
        "Calibrated (benign={} attack={} T={:.3} val_nll={:.4}->{:.4}):\n  tarpit  (>= {} / {:.4}): benign_fpr={:.4}% attack_recall={:.2}%\n  shadow  (>= {} / {:.4}): benign_fpr={:.4}% attack_recall={:.2}%\n  anomaly_mse_q16={} ({:.4})",
        m.benign_count,
        m.attack_count,
        m.temperature,
        m.val_nll_before,
        m.val_nll_after,
        m.tarpit_prob_q16,
        f32::from(m.tarpit_prob_q16) / 65_535.0,
        m.tarpit_benign_fpr * 100.0,
        m.tarpit_attack_recall * 100.0,
        m.shadow_prob_q16,
        f32::from(m.shadow_prob_q16) / 65_535.0,
        m.shadow_benign_fpr * 100.0,
        m.shadow_attack_recall * 100.0,
        m.anomaly_mse_q16,
        m.anomaly_mse_q16 as f64 / 65_536.0
    );
}

fn run(cli: Cli) -> Result<(), TrainError> {
    match cli.cmd {
        Command::Keygen { out_dir } => {
            let (pk, sk) = keygen_to_dir(&out_dir)?;
            println!("Generated ML-DSA-65 keypair:");
            println!("  public key: {}", pk.display());
            println!("  secret key: {} (mode 0600)", sk.display());
        }
        Command::ExtractCaddy {
            logs,
            out,
            min_events,
            max_windows,
            mode,
        } => {
            let ext_mode = match mode {
                CliExtractMode::Benign => ExtractMode::Benign,
                CliExtractMode::Attack => ExtractMode::Attack,
            };
            let stats = extract_caddy_logs(
                &logs,
                &out,
                ExtractOptions {
                    min_events,
                    max_windows,
                    mode: ext_mode,
                },
            )?;
            println!(
                "Extracted {} zero-PII windows to {} (lines={} kept={} filtered={} parse_errors={})",
                stats.windows_emitted,
                out.display(),
                stats.lines_read,
                stats.events_kept,
                stats.events_filtered,
                stats.parse_errors
            );
        }
        Command::GenSim { out, seed, windows } => {
            let samples = generate_sim_windows(seed, windows);
            write_hds(&out, &samples)?;
            println!("Wrote {} synthetic windows (seed={seed}) to {}", samples.len(), out.display());
        }
        Command::Train {
            benign,
            attacks,
            sim,
            sk,
            out,
            epochs,
            batch_size,
            lr,
            seed,
            threads,
            min_window_events,
            eval_stride,
        } => {
            validate_window_header_args(min_window_events, eval_stride)?;
            validate_sk_file(&sk)?;
            let mut all_samples: Vec<DatasetSample> = read_hds(&sim)?;
            for path in &benign {
                let real = read_hds(path)?;
                println!("Loaded {} real benign windows from {}", real.len(), path.display());
                all_samples.extend(real);
            }
            for path in &attacks {
                let real = read_hds(path)?;
                println!("Loaded {} real attack windows from {}", real.len(), path.display());
                all_samples.extend(real);
            }
            if all_samples.is_empty() {
                return Err(TrainError::EmptyDataset("no samples loaded"));
            }
            let (train_set, val_set) = split_grouped(&all_samples, 0.2, seed);
            println!(
                "Dataset total={} -> grouped split train={} val={} (zero session overlap)",
                all_samples.len(),
                train_set.len(),
                val_set.len()
            );
            let cfg = TrainConfig {
                epochs,
                batch_size,
                lr,
                seed,
                threads,
                ..TrainConfig::default()
            };
            let (params, history) = train_model(&train_set, &cfg)?;
            for ep in &history {
                println!(
                    "epoch {:>2}/{epochs} lr={:.5} cls_loss={:.4} ae_loss={:.4} train_acc={:.2}%",
                    ep.epoch,
                    ep.lr,
                    ep.cls_loss,
                    ep.ae_loss,
                    ep.train_acc * 100.0
                );
            }
            let (qmodel, metrics) = calibrate_and_quantize(&params, &val_set);
            print_metrics(&metrics);
            let now_secs = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            let hdr = write_signed_hmdl(
                &qmodel,
                &metrics,
                &sk,
                &out,
                min_window_events,
                eval_stride,
                now_secs,
            )?;
            println!(
                "Signed .hmdl v1 written to {} (model_id={} params={} payload_len={})",
                out.display(),
                fmt_hex(&hdr.model_id),
                hdr.param_count,
                hdr.payload_len
            );
        }
        Command::VerifyHmdl { model, pk } => {
            let hdr = verify_hmdl_file(&model, &pk)?;
            println!(
                "VERIFIED {} (model_id={} arch={} params={} tensors={} tarpit_q16={} shadow_q16={} anomaly_mse_q16={} min_win={} stride={})",
                model.display(),
                fmt_hex(&hdr.model_id),
                hdr.arch_id,
                hdr.param_count,
                hdr.tensor_count,
                hdr.tarpit_prob_q16,
                hdr.shadow_prob_q16,
                hdr.anomaly_mse_q16,
                hdr.min_window_events,
                hdr.eval_stride
            );
        }
    }
    Ok(())
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}
