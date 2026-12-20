#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used, clippy::panic))]

use std::fs;
use std::path::Path;
use std::process::ExitCode;

use clap::Parser;
use haldir_cli::init::run_init_with_profile;
use haldir_cli::report::{ReportOptions, run_report};
use haldir_cli::top::{TopOptions, run_top};
use haldir_cli::{
    CanaryAction, Cli, CliError, Commands, HaldirRuntime, RuntimeOptions, generate_canary,
    init_tracing, load_secrets_for_config, revoke_canary, run_until_shutdown_with_reload,
};
use haldir_core::{DeploymentMode, HaldirConfig};
use haldir_sim::{ChaosConfig, SimConfig, run_honeyval_benchmark, run_multi_seed, run_simulation};

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    match dispatch(cli).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}

async fn dispatch(cli: Cli) -> Result<(), CliError> {
    match cli.command {
        Commands::Init {
            output,
            data_dir,
            force,
            profile,
        } => {
            let _ = run_init_with_profile(&output, &data_dir, force, profile)?;
            Ok(())
        }
        Commands::ValidateConfig { config } => {
            let cfg = load_config(&config)?;
            println!(
                "valid config: mode={:?} shadow_mode={} http={} ssh={} tetragon={}",
                cfg.mode, cfg.shadow_mode, cfg.http.enabled, cfg.ssh.enabled, cfg.tetragon.enabled
            );
            Ok(())
        }
        Commands::Run { config, quiet } => {
            let cfg = load_config(&config)?;
            init_tracing(&cfg.observability)?;
            let secrets = load_secrets_for_config(&cfg)?;
            let runtime = HaldirRuntime::start(
                cfg,
                secrets,
                RuntimeOptions {
                    quiet,
                    install_metrics: true,
                },
            )
            .await?
            .with_config_path(&config);
            run_until_shutdown_with_reload(&runtime, &config).await;
            runtime.shutdown().await
        }
        Commands::Canary { action } => match action {
            CanaryAction::Generate {
                kind,
                config,
                pubkey,
            } => {
                let cfg = load_config(&config)?;
                let out = generate_canary(kind, &cfg, pubkey.as_deref())?;
                println!("{}", serde_json::to_string_pretty(&out)?);
                Ok(())
            }
            CanaryAction::Revoke { id, config } => {
                let cfg = load_config(&config)?;
                let out = revoke_canary(&id, &cfg)?;
                println!("{}", serde_json::to_string_pretty(&out)?);
                Ok(())
            }
        },
        Commands::Sim {
            seeds,
            ticks,
            seed,
            mode,
        } => run_sim_command(seeds, ticks, seed, mode.map(DeploymentMode::from)),
        Commands::Eval { seed } => {
            let report = run_honeyval_benchmark(seed).map_err(|err| CliError::Sim(err.to_string()))?;
            println!("{report}");
            Ok(())
        }
        Commands::Top {
            config,
            metrics_url,
            sqlite_path,
            interval_ms,
            once,
            demo,
            demo_steps,
        } => {
            run_top(TopOptions {
                config_path: config,
                metrics_url,
                sqlite_path,
                interval_ms,
                once,
                demo,
                demo_steps,
            })
            .await
        }
        Commands::Report {
            config,
            sqlite_path,
            actor,
            format,
            since_hours,
            limit,
            output,
        } => {
            let output_path = output.clone();
            let rendered = run_report(ReportOptions {
                config_path: config,
                sqlite_path,
                actor_filter: actor,
                format,
                since_hours,
                limit,
                output,
            })?;
            match output_path {
                Some(path) => println!("wrote forensic report to {}", path.display()),
                None => print!("{rendered}"),
            }
            Ok(())
        }
    }
}

fn load_config(path: &Path) -> Result<HaldirConfig, CliError> {
    let text = fs::read_to_string(path).map_err(|err| CliError::io(path, err))?;
    HaldirConfig::from_toml(&text).map_err(|err| CliError::Config(err.to_string()))
}

fn run_sim_command(
    seeds: u64,
    ticks: u64,
    start_seed: u64,
    mode_override: Option<DeploymentMode>,
) -> Result<(), CliError> {
    match mode_override {
        None => {
            let summary = run_multi_seed(start_seed, seeds, ticks)
                .map_err(|err| CliError::Sim(err.to_string()))?;
            println!("{}", serde_json::to_string_pretty(&summary)?);
        }
        Some(mode) => {
            let mut events = 0u64;
            let mut delivered = 0u64;
            let mut restarts = 0u64;
            for offset in 0..seeds {
                let report = run_simulation(SimConfig {
                    seed: start_seed.saturating_add(offset),
                    ticks,
                    mode,
                    chaos: ChaosConfig::default(),
                })
                .map_err(|err| CliError::Sim(err.to_string()))?;
                events = events.saturating_add(report.events_processed);
                delivered = delivered.saturating_add(report.outbox_delivered);
                restarts = restarts.saturating_add(report.restarts);
            }
            let out = serde_json::json!({
                "start_seed": start_seed,
                "seeds_run": seeds,
                "ticks_per_seed": ticks,
                "mode": mode,
                "total_events": events,
                "total_restarts": restarts,
                "total_outbox_delivered": delivered,
            });
            println!("{}", serde_json::to_string_pretty(&out)?);
        }
    }
    Ok(())
}
