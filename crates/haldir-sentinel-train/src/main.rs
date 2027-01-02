//! Standalone offline CLI binary `haldir-sentinel-train`.
#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used, clippy::panic))]

mod cli_args;

use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use clap::Parser;
use cli_args::{Cli, CliExtractMode, Command, build_train_config, fmt_hex, print_metrics};
use haldir_sentinel_train::caddy_extract::{ExtractMode, ExtractOptions, extract_caddy_logs};
use haldir_sentinel_train::dataset::{DatasetSample, read_hds, split_grouped, write_hds};
use haldir_sentinel_train::error::TrainError;
use haldir_sentinel_train::export::{
    keygen_to_dir, validate_sk_file, validate_window_header_args, verify_hmdl_file,
    write_signed_hmdl,
};
use haldir_sentinel_train::kv_extract::{KvExtractOptions, extract_behavior_kv};
use haldir_sentinel_train::kv_overrides::HardBenignOverrides;
use haldir_sentinel_train::nn_train::{train_model, validate_train_config};
use haldir_sentinel_train::quantize::calibrate_and_quantize;
use haldir_sentinel_train::sim_gen::generate_sim_windows;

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
        Command::ExtractKv {
            logs,
            out_benign,
            out_attacks,
            out_embeddings,
            min_events,
            max_windows,
            hard_benign_sids,
            hard_benign_ips,
            hard_benign_files,
        } => {
            let hard_benign =
                HardBenignOverrides::load(&hard_benign_sids, &hard_benign_ips, &hard_benign_files)?;
            let stats = extract_behavior_kv(
                &logs,
                KvExtractOptions {
                    min_events,
                    max_windows,
                    out_benign,
                    out_attacks,
                    out_embeddings,
                    hard_benign,
                },
            )?;
            println!(
                "Extracted behavioral KV dataset: sessions={} benign_windows={} (hard_benign={}) attack_windows={} embedding_rows={} (lines={} parse_errors={})",
                stats.sessions_seen,
                stats.benign_windows,
                stats.hard_benign_windows,
                stats.attack_windows,
                stats.embedding_rows,
                stats.lines_read,
                stats.parse_errors
            );
        }
        Command::GenSim { out, seed, windows } => {
            let samples = generate_sim_windows(seed, windows);
            write_hds(&out, &samples)?;
            println!("Wrote {} synthetic windows (seed={seed}) to {}", samples.len(), out.display());
        }
        Command::Train(args) => {
            validate_window_header_args(args.min_window_events, args.eval_stride)?;
            let cfg = build_train_config(&args);
            validate_train_config(&cfg)?;
            validate_sk_file(&args.sk)?;
            let mut all_samples: Vec<DatasetSample> = read_hds(&args.sim)?;
            for path in &args.benign {
                let real = read_hds(path)?;
                println!("Loaded {} real benign windows from {}", real.len(), path.display());
                all_samples.extend(real);
            }
            for path in &args.attacks {
                let real = read_hds(path)?;
                println!("Loaded {} real attack windows from {}", real.len(), path.display());
                all_samples.extend(real);
            }
            if all_samples.is_empty() {
                return Err(TrainError::EmptyDataset("no samples loaded"));
            }
            let (train_set, val_set) = split_grouped(&all_samples, 0.2, args.seed);
            println!(
                "Dataset total={} -> grouped split train={} val={} (zero session overlap)",
                all_samples.len(),
                train_set.len(),
                val_set.len()
            );
            let (params, history) = train_model(&train_set, &cfg)?;
            for ep in &history {
                println!(
                    "epoch {:>2}/{} lr={:.5} cls_loss={:.4} ae_loss={:.4} oe_loss={:.4} trim={} qat={} max_q={:.2} train_acc={:.2}%",
                    ep.epoch,
                    args.epochs,
                    ep.lr,
                    ep.cls_loss,
                    ep.ae_loss,
                    ep.oe_loss,
                    ep.trimmed_benign,
                    ep.qat_active,
                    ep.max_domain_weight,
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
                &args.sk,
                &args.out,
                args.min_window_events,
                args.eval_stride,
                now_secs,
            )?;
            println!(
                "Signed .hmdl v1 written to {} (model_id={} params={} payload_len={})",
                args.out.display(),
                fmt_hex(&hdr.model_id),
                hdr.param_count,
                hdr.payload_len
            );
            println!("  {}", hdr.tarpit_threshold_advice());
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
            println!("  {}", hdr.tarpit_threshold_advice());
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
