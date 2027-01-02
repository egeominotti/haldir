#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used, clippy::panic))]

use std::path::Path;
use std::process::ExitCode;
use std::time::Duration;

use clap::Parser;
use haldir_cli::config_lookup::load_located_config;
use haldir_cli::init::run_init_auto;
use haldir_cli::ops_cmd::resolve_daemon_sqlite_path;
use haldir_cli::ops_dispatch::{
    dispatch_bans, dispatch_doctor, dispatch_emit_bait, dispatch_eval, dispatch_peer,
    dispatch_reload, dispatch_sandbox, dispatch_sim, dispatch_status, dispatch_tetragon,
    dispatch_unban, dispatch_update, load_config_file,
};
use haldir_cli::report::{ReportOptions, fleet::run_fleet_report, run_report};
use haldir_cli::stdout::{print_json, print_text};
use haldir_cli::top::{TopOptions, run_top};
use haldir_cli::{
    BaitFormat, CanaryAction, Cli, CliError, Commands, HaldirRuntime, ReloadSignal, RuntimeOptions,
    UpdateOptions, Watchdog, apply_runtime_sandbox, format_canaries_table, format_check_output,
    generate_canary, init_tracing, list_canaries, load_secrets_for_config, plant_canaries,
    resolve_sqlite_path_for_config, revoke_canary, run_check_dry_run_full,
    run_until_shutdown_with_reload, test_alert_cmd,
};
use haldir_core::{DeploymentMode, HaldirConfig};

/// That of musl has a single lock, and all threads waited for it. Its settings are in `.cargo/config.toml`.
#[cfg(target_os = "linux")]
#[global_allocator]
static MEMORY: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() -> ExitCode {
    // Linux gives 2 MiB at a time where less was asked for: under siege that was a third of the memory that the service may
    // have. Older kernels may not know this, and it changes nothing else.
    #[cfg(target_os = "linux")]
    let _ = rustix::thread::disable_transparent_huge_pages(true);
    let cli = Cli::parse();
    match dispatch(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}

/// Threads for the work of the daemon. Each processor gets one, and on a machine with very many that was more
/// than the service may start (`TasksMax=256` of the unit, `pids_limit: 128` of `docker-compose.yml`): it
/// ended at each start. Below half of the smaller limit, so that there is room for the other threads.
const MAX_WORKERS: usize = 60;

/// `None` leaves it to Tokio, which reads `TOKIO_WORKER_THREADS`: who sets that has a reason.
fn worker_threads(processors: usize, chosen: bool) -> Option<usize> {
    (processors > MAX_WORKERS && !chosen).then_some(MAX_WORKERS)
}

fn run_with_runtime<T, F: std::future::Future<Output = Result<T, CliError>>>(
    fut: F,
) -> Result<T, CliError> {
    let mut builder = tokio::runtime::Builder::new_multi_thread();
    let processors = std::thread::available_parallelism().map_or(1, usize::from);
    if let Some(workers) = worker_threads(processors, std::env::var_os("TOKIO_WORKER_THREADS").is_some()) {
        builder.worker_threads(workers);
    }
    let rt = builder
        .enable_all()
        .build()
        .map_err(|err| CliError::TaskJoin(format!("failed to build tokio runtime: {err}")))?;
    let done = rt.block_on(fut);
    // Dropping it would wait without limit for a call that does not return, such as one to a name
    // server or a network disk. Nothing that matters is left to do here.
    rt.shutdown_timeout(Duration::from_secs(2));
    done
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
            print_text(&format!(
                "valid config: mode={:?} shadow_mode={} http={} ssh={} tetragon={}\n",
                cfg.mode, cfg.shadow_mode, cfg.http.enabled, cfg.ssh.enabled, cfg.tetragon.enabled
            ))
        }
        Commands::Run { config, quiet } => {
            let reload = ReloadSignal::install();
            let mut cfg = load_config_file(&config)?;
            let log = init_tracing(&cfg.observability)?;
            cfg.storage.sqlite_path = resolve_daemon_sqlite_path(&config, &cfg);
            let secrets = load_secrets_for_config(&cfg)?;
            // Enforce Linux Landlock while single-threaded BEFORE spawning Tokio workers so
            // every runtime and blocking thread inherits the sandbox domain atomically.
            let _ = haldir_cli::memory_limit::memory_limit();
            let _ = apply_runtime_sandbox(&cfg, Some(&config));
            log.start().map_err(|err| CliError::TaskJoin(format!("failed to start the log thread: {err}")))?;
            let watched_log = log.clone();
            let ended = run_with_runtime(async move {
                let reload = reload.listen();
                tracing::info!(version = env!("CARGO_PKG_VERSION"), "haldir runtime is starting");
                let runtime = HaldirRuntime::start(
                    cfg,
                    secrets,
                    RuntimeOptions { quiet, install_metrics: true },
                )
                .await?
                .with_config_path(&config);
                let watchdog = Watchdog::start(&runtime, watched_log)?;
                let ended = run_until_shutdown_with_reload(&runtime, &config, reload).await;
                drop(watchdog);
                runtime.shutdown().await.and(ended)
            });
            log.finish();
            ended
        }
        Commands::Canary { action } => match action {
            CanaryAction::Generate { kind, config, pubkey } => {
                let out = generate_canary(kind, &load_with_database(config.as_deref())?, pubkey.as_deref())?;
                print_json(&out)?;
                Ok(())
            }
            CanaryAction::Revoke { id, config } => {
                let out = revoke_canary(&id, &load_with_database(config.as_deref())?)?;
                print_json(&out)?;
                Ok(())
            }
            CanaryAction::List { config, json } => {
                let rows = list_canaries(&load_with_database(config.as_deref())?)?;
                if json { print_json(&rows)?; } else { print_text(&format_canaries_table(&rows))?; }
                Ok(())
            }
            CanaryAction::Plant { config, dir, tetragon_out, force } => {
                let (config, cfg) = load_located_config(config.as_deref())?;
                let out = plant_canaries(&config, &cfg, &dir, tetragon_out.as_deref(), force)?;
                print_json(&out)?;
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
        Commands::Report { config, sqlite_path, actor, format, since_hours, limit, output, fleet, bundle } => {
            let output_path = output.clone();
            let opts = ReportOptions {
                config_path: config, sqlite_path, actor_filter: actor, format, since_hours, limit, output,
            };
            if let Some(bundle_dir) = bundle {
                let summary = haldir_cli::report::bundle::export_signed_bundle(&opts, &bundle_dir)?;
                return print_json(&summary);
            }
            let rendered = if fleet {
                run_with_runtime(run_fleet_report(opts))?
            } else {
                run_report(opts)?
            };
            match output_path {
                Some(path) => print_text(&format!("wrote forensic report to {}\n", path.display())),
                None => print_text(&rendered),
            }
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
            if json { print_json(&out)?; } else { print_text(&format_check_output(&out))?; }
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
            print_text(&format!("alert delivered (HTTP {}, format={})\n", out.http_status, out.format))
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
        Commands::Watch(args) => {
            let as_json = args.json;
            let summary = run_with_runtime(haldir_cli::run_watch(args))?;
            if as_json {
                print_json(&summary)
            } else {
                print_text(&format!(
                    "watch complete: lines={} parsed={} threats={} bans={} shadow={} allowlisted={}\n",
                    summary.lines_read,
                    summary.lines_parsed,
                    summary.threats_detected,
                    summary.bans_enqueued,
                    summary.shadow_audits,
                    summary.allowlisted_skipped,
                ))
            }
        }
        Commands::Mcp(args) => haldir_cli::run_mcp_cli(args),
        Commands::VerifyBundle(args) => {
            let summary = haldir_cli::report::bundle::verify_signed_bundle_with_pubkey(
                &args.dir,
                args.pubkey.as_deref(),
            )?;
            if args.json {
                print_json(&summary)
            } else {
                print_text(&format!(
                    "VERIFIED ({}, events={}, tip={})\n",
                    summary.pq_algorithm, summary.event_count, summary.chain_tip_hex
                ))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn very_many_processors_do_not_get_a_thread_each_unless_the_operator_says_so() {
        for (processors, chosen, workers) in
            [(1, false, None), (60, false, None), (61, false, Some(60)), (384, false, Some(60)), (384, true, None)]
        {
            assert_eq!(worker_threads(processors, chosen), workers, "{processors} processors, chosen: {chosen}");
        }
    }
}
