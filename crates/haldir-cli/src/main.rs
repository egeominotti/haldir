#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used, clippy::panic))]

use std::fs;
use std::net::IpAddr;
use std::path::Path;
use std::process::ExitCode;

use clap::Parser;
use haldir_cli::init::run_init_with_profile;
use haldir_cli::report::{ReportOptions, run_report};
use haldir_cli::top::{TopOptions, run_top};
use haldir_cli::{
    BaitFormat, BansAction, CanaryAction, Cli, CliError, Commands, HaldirRuntime, RuntimeOptions,
    apply_runtime_sandbox, emit_bait, format_bans_table, format_canaries_table,
    format_check_output, format_dead_letters_table, generate_canary, init_tracing, list_bans_cmd,
    list_canaries_at, list_dead_letters_cmd, load_secrets_for_config, plant_canaries,
    requeue_dead_letters_cmd, resolve_sqlite_path_for_config, revoke_canary, run_check_dry_run,
    run_until_shutdown_with_reload, test_alert_cmd, unban_ip_cmd,
};
use haldir_core::{DeploymentMode, HaldirConfig};
use haldir_sim::{ChaosConfig, SimConfig, run_honeyval_benchmark, run_multi_seed, run_simulation};

fn main() -> ExitCode {
    let cli = Cli::parse();
    match dispatch(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}

fn run_with_runtime<T, F: std::future::Future<Output = Result<T, CliError>>>(
    fut: F,
) -> Result<T, CliError> {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|err| CliError::TaskJoin(format!("failed to build tokio runtime: {err}")))?;
    rt.block_on(fut)
}

fn dispatch(cli: Cli) -> Result<(), CliError> {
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
            // Enforce Linux Landlock while single-threaded BEFORE spawning Tokio workers so
            // every runtime and blocking thread inherits the sandbox domain atomically.
            let _ = apply_runtime_sandbox(&cfg, Some(&config));
            run_with_runtime(async move {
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
            })
        }
        Commands::Canary { action } => match action {
            CanaryAction::Generate { kind, config, pubkey } => {
                let out = generate_canary(kind, &load_config(&config)?, pubkey.as_deref())?;
                println!("{}", serde_json::to_string_pretty(&out)?);
                Ok(())
            }
            CanaryAction::Revoke { id, config } => {
                let out = revoke_canary(&id, &load_config(&config)?)?;
                println!("{}", serde_json::to_string_pretty(&out)?);
                Ok(())
            }
            CanaryAction::List { config, json } => {
                let rows = list_canaries_at(&resolve_sqlite_path_for_config(&config, &load_config(&config)?))?;
                if json { println!("{}", serde_json::to_string_pretty(&rows)?); } else { print!("{}", format_canaries_table(&rows)); }
                Ok(())
            }
            CanaryAction::Plant { config, dir, tetragon_out, force } => {
                let out = plant_canaries(&config, &load_config(&config)?, &dir, tetragon_out.as_deref(), force)?;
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
        } => run_with_runtime(run_top(TopOptions {
            config_path: config,
            metrics_url,
            sqlite_path,
            interval_ms,
            once,
            demo,
            demo_steps,
        })),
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
        Commands::Bans { action } => run_with_runtime(dispatch_bans(action)),
        Commands::Unban { ip, config, json } => run_with_runtime(dispatch_unban(&config, ip, json)),
        Commands::Check {
            config,
            uri,
            headers,
            ip,
            json,
        } => {
            let cfg = load_config(&config)?;
            let out = run_check_dry_run(&config, &cfg, &uri, &headers, ip)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&out)?);
            } else {
                print!("{}", format_check_output(&out));
            }
            Ok(())
        }
        Commands::TestAlert { config } => {
            let cfg = load_config(&config)?;
            let out = run_with_runtime(test_alert_cmd(&cfg))?;
            println!(
                "alert delivered (HTTP {}, format={})",
                out.http_status, out.format
            );
            Ok(())
        }
        Commands::EmitWpPlugin { config, output } => {
            dispatch_emit_bait(&config, BaitFormat::Wordpress, output.as_deref())
        }
        Commands::EmitBait { format, config, output } => {
            dispatch_emit_bait(&config, format, output.as_deref())
        }
    }
}

fn dispatch_emit_bait(config: &Path, format: BaitFormat, output: Option<&Path>) -> Result<(), CliError> {
    let cfg = load_config(config)?;
    let snippet = emit_bait(config, &cfg, format, output)?;
    match output {
        Some(path) => println!("wrote {format:?} canary bait snippet to {}", path.display()),
        None => print!("{snippet}"),
    }
    Ok(())
}

async fn dispatch_bans(action: BansAction) -> Result<(), CliError> {
    match action {
        BansAction::List { config, json } => {
            let out = list_bans_cmd(&config, &load_config(&config)?).await?;
            if json { println!("{}", serde_json::to_string_pretty(&out)?); } else { print!("{}", format_bans_table(&out)); }
            Ok(())
        }
        BansAction::Unban { ip, config, json } => dispatch_unban(&config, ip, json).await,
        BansAction::DeadLetters { config, limit, json } => {
            let rows = list_dead_letters_cmd(&config, &load_config(&config)?, limit)?;
            if json { println!("{}", serde_json::to_string_pretty(&rows)?); } else { print!("{}", format_dead_letters_table(&rows)); }
            Ok(())
        }
        BansAction::RequeueDeadLetters { config } => {
            let out = requeue_dead_letters_cmd(&config, &load_config(&config)?)?;
            println!("requeued {} dead-letter outbox row(s)", out.requeued);
            Ok(())
        }
    }
}

async fn dispatch_unban(config: &Path, ip: IpAddr, json: bool) -> Result<(), CliError> {
    let cfg = load_config(config)?;
    let out = unban_ip_cmd(config, &cfg, ip).await?;
    if json {
        println!("{}", serde_json::to_string_pretty(&out)?);
    } else {
        println!(
            "unbanned {} (memory_removed={}, storage_removed={}, live_daemon_notified={})",
            out.ip, out.memory_removed, out.storage_removed, out.live_daemon_notified
        );
    }
    Ok(())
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
