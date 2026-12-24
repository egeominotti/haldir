#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used, clippy::panic))]

use std::path::Path;
use std::process::ExitCode;

use clap::Parser;
use haldir_cli::config_lookup::load_located_config;
use haldir_cli::init::run_init_auto;
use haldir_cli::ops_dispatch::{
    dispatch_bans, dispatch_doctor, dispatch_emit_bait, dispatch_eval, dispatch_peer,
    dispatch_reload, dispatch_sandbox, dispatch_sim, dispatch_status, dispatch_tetragon,
    dispatch_unban, dispatch_update, load_config_file,
};
use haldir_cli::report::{ReportOptions, fleet::run_fleet_report, run_report};
use haldir_cli::top::{TopOptions, run_top};
use haldir_cli::{
    BaitFormat, CanaryAction, Cli, CliError, Commands, HaldirRuntime, RuntimeOptions,
    UpdateOptions, apply_runtime_sandbox, format_canaries_table, format_check_output,
    generate_canary, init_tracing, list_canaries, load_secrets_for_config, plant_canaries,
    resolve_sqlite_path_for_config, revoke_canary, run_check_dry_run_full,
    run_until_shutdown_with_reload, test_alert_cmd,
};
use haldir_core::{DeploymentMode, HaldirConfig};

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

/// Loads the configuration with a relative database path resolved next to the configuration file.
fn load_with_database(config: Option<&Path>) -> Result<HaldirConfig, CliError> {
    let (path, mut cfg) = load_located_config(config)?;
    cfg.storage.sqlite_path = resolve_sqlite_path_for_config(&path, &cfg).to_string_lossy().into_owned();
    Ok(cfg)
}

fn dispatch(cli: Cli) -> Result<(), CliError> {
    match cli.command {
        Commands::Init { output, data_dir, force, profile, auto } => {
            let _ = run_init_auto(&output, &data_dir, force, profile, auto)?;
            Ok(())
        }
        Commands::ValidateConfig { config } => {
            let (_, cfg) = load_located_config(config.as_deref())?;
            println!(
                "valid config: mode={:?} shadow_mode={} http={} ssh={} tetragon={}",
                cfg.mode, cfg.shadow_mode, cfg.http.enabled, cfg.ssh.enabled, cfg.tetragon.enabled
            );
            Ok(())
        }
        Commands::Run { config, quiet } => {
            let cfg = load_config_file(&config)?;
            init_tracing(&cfg.observability)?;
            let secrets = load_secrets_for_config(&cfg)?;
            // Enforce Linux Landlock while single-threaded BEFORE spawning Tokio workers so
            // every runtime and blocking thread inherits the sandbox domain atomically.
            let _ = apply_runtime_sandbox(&cfg, Some(&config));
            run_with_runtime(async move {
                let runtime = HaldirRuntime::start(
                    cfg,
                    secrets,
                    RuntimeOptions { quiet, install_metrics: true },
                )
                .await?
                .with_config_path(&config);
                run_until_shutdown_with_reload(&runtime, &config).await;
                runtime.shutdown().await
            })
        }
        Commands::Canary { action } => match action {
            CanaryAction::Generate { kind, config, pubkey } => {
                let out = generate_canary(kind, &load_with_database(config.as_deref())?, pubkey.as_deref())?;
                println!("{}", serde_json::to_string_pretty(&out)?);
                Ok(())
            }
            CanaryAction::Revoke { id, config } => {
                let out = revoke_canary(&id, &load_with_database(config.as_deref())?)?;
                println!("{}", serde_json::to_string_pretty(&out)?);
                Ok(())
            }
            CanaryAction::List { config, json } => {
                let rows = list_canaries(&load_with_database(config.as_deref())?)?;
                if json { println!("{}", serde_json::to_string_pretty(&rows)?); } else { print!("{}", format_canaries_table(&rows)); }
                Ok(())
            }
            CanaryAction::Plant { config, dir, tetragon_out, force } => {
                let (config, cfg) = load_located_config(config.as_deref())?;
                let out = plant_canaries(&config, &cfg, &dir, tetragon_out.as_deref(), force)?;
                println!("{}", serde_json::to_string_pretty(&out)?);
                Ok(())
            }
        },
        Commands::Sim { seeds, ticks, seed, mode } => {
            dispatch_sim(seeds, ticks, seed, mode.map(DeploymentMode::from))
        }
        Commands::Eval { seed } => dispatch_eval(seed),
        Commands::Top { config, metrics_url, sqlite_path, interval_ms, once, demo, demo_steps } => {
            run_with_runtime(run_top(TopOptions {
                config_path: config, metrics_url, sqlite_path, interval_ms, once, demo, demo_steps,
            }))
        }
        Commands::Report { config, sqlite_path, actor, format, since_hours, limit, output, fleet } => {
            let output_path = output.clone();
            let opts = ReportOptions {
                config_path: config, sqlite_path, actor_filter: actor, format, since_hours, limit, output,
            };
            let rendered = if fleet {
                run_with_runtime(run_fleet_report(opts))?
            } else {
                run_report(opts)?
            };
            match output_path {
                Some(path) => println!("wrote forensic report to {}", path.display()),
                None => print!("{rendered}"),
            }
            Ok(())
        }
        Commands::Bans { action } => run_with_runtime(dispatch_bans(action)),
        Commands::Unban { target, config, cluster, json } => {
            run_with_runtime(dispatch_unban(config.as_deref(), &target, cluster, json))
        }
        Commands::Check { config, method, uri, headers, body, response_body, ip, json } => {
            let (config, cfg) = load_located_config(config.as_deref())?;
            let out = run_check_dry_run_full(
                &config, &cfg, &method, &uri, &headers,
                body.as_deref().map(str::as_bytes),
                response_body.as_deref().map(str::as_bytes),
                ip,
            )?;
            if json { println!("{}", serde_json::to_string_pretty(&out)?); } else { print!("{}", format_check_output(&out)); }
            Ok(())
        }
        Commands::Update {
            version, check, rollback, offline_dir, libc, base_url, target_bin, restart_systemd,
            dry_run, force, json,
        } => run_with_runtime(dispatch_update(
            UpdateOptions {
                version, check_only: check, rollback, offline_dir, libc, base_url, target_bin,
                restart_systemd, dry_run, force,
            },
            json,
        )),
        Commands::Doctor { config, json } => run_with_runtime(dispatch_doctor(config.as_deref(), json)),
        Commands::Status { config, json } => run_with_runtime(dispatch_status(config.as_deref(), json)),
        Commands::Reload { config, pid, json } => run_with_runtime(dispatch_reload(config.as_deref(), pid, json)),
        Commands::TestAlert { config } => {
            let (_, cfg) = load_located_config(config.as_deref())?;
            let out = run_with_runtime(test_alert_cmd(&cfg))?;
            println!("alert delivered (HTTP {}, format={})", out.http_status, out.format);
            Ok(())
        }
        Commands::EmitWpPlugin { config, output } => {
            dispatch_emit_bait(config.as_deref(), BaitFormat::Wordpress, output.as_deref())
        }
        Commands::EmitBait { format, config, output } => {
            dispatch_emit_bait(config.as_deref(), format, output.as_deref())
        }
        Commands::Tetragon { action } => dispatch_tetragon(action),
        Commands::Peer { action } => run_with_runtime(dispatch_peer(action)),
        Commands::Sandbox(args) => dispatch_sandbox(args),
    }
}
