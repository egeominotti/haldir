use std::fs;
use std::path::Path;

use haldir_core::{DeploymentMode, HaldirConfig};
use haldir_sim::{ChaosConfig, SimConfig, run_honeyval_benchmark, run_multi_seed, run_simulation};

use crate::bait_emit::{BaitFormat, emit_bait};
use crate::config_lookup::load_located_config;
use crate::cli::{BansAction, PeerAction, SandboxArgs, TetragonAction};
use crate::peer_dispatch::dispatch_peer_action;
use crate::doctor_cmd::{format_doctor_report, run_doctor};
use crate::error::CliError;
use crate::ops_cidr::{ban_cidr_cmd, unban_target_cluster_cmd, unban_target_cmd};
use crate::ops_cmd::{
    format_bans_table, format_dead_letters_table, list_bans_cmd, list_dead_letters_cmd,
    requeue_dead_letters_cmd,
};
use crate::sandbox_exec::{
    BackendSandboxOptions, build_backend_sandbox_plan, exec_backend_sandbox,
    format_backend_sandbox_plan,
};
use crate::status_reload_cmd::{
    format_reload_output, format_status_output, run_reload_cmd, run_status,
};
use crate::tetragon_policy::{AntiRcePolicyOptions, emit_anti_rce_policy};
use crate::update_cmd::{UpdateOptions, format_update_output, run_update};

pub fn load_config_file(path: &Path) -> Result<HaldirConfig, CliError> {
    let text = fs::read_to_string(path).map_err(|err| CliError::io(path, err))?;
    HaldirConfig::from_toml(&text).map_err(|err| CliError::Config(err.to_string()))
}

pub fn dispatch_emit_bait(
    config: Option<&Path>,
    format: BaitFormat,
    output: Option<&Path>,
) -> Result<(), CliError> {
    let (config, cfg) = load_located_config(config)?;
    let snippet = emit_bait(&config, &cfg, format, output)?;
    match output {
        Some(path) => println!("wrote {format:?} canary bait snippet to {}", path.display()),
        None => print!("{snippet}"),
    }
    Ok(())
}

pub async fn dispatch_bans(action: BansAction) -> Result<(), CliError> {
    match action {
        BansAction::List { config, json } => {
            let (config, cfg) = load_located_config(config.as_deref())?;
            let out = list_bans_cmd(&config, &cfg).await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&out)?);
            } else {
                print!("{}", format_bans_table(&out));
            }
            Ok(())
        }
        BansAction::Unban { target, config, cluster, json } => {
            dispatch_unban(config.as_deref(), &target, cluster, json).await
        }
        BansAction::BanCidr { cidr, ttl_secs, config, json } => {
            let (config, cfg) = load_located_config(config.as_deref())?;
            let out = ban_cidr_cmd(&config, &cfg, cidr, ttl_secs)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&out)?);
            } else {
                println!("enqueued CIDR ban {} (ttl={}s)", out.target, ttl_secs);
            }
            Ok(())
        }
        BansAction::DeadLetters { config, limit, json } => {
            let (config, cfg) = load_located_config(config.as_deref())?;
            let rows = list_dead_letters_cmd(&config, &cfg, limit)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&rows)?);
            } else {
                print!("{}", format_dead_letters_table(&rows));
            }
            Ok(())
        }
        BansAction::RequeueDeadLetters { config } => {
            let (config, cfg) = load_located_config(config.as_deref())?;
            let out = requeue_dead_letters_cmd(&config, &cfg)?;
            println!("requeued {} dead-letter outbox row(s)", out.requeued);
            Ok(())
        }
    }
}

pub async fn dispatch_unban(
    config: Option<&Path>,
    target: &str,
    cluster: bool,
    json: bool,
) -> Result<(), CliError> {
    let (config, cfg) = load_located_config(config)?;
    if cluster {
        let out = unban_target_cluster_cmd(&config, &cfg, target).await?;
        if json {
            println!("{}", serde_json::to_string_pretty(&out)?);
        } else {
            println!(
                "cluster-unbanned {} (local_mem={}, local_storage={}, peers_ok={}, peers_failed={})",
                out.local.ip, out.local.memory_removed, out.local.storage_removed,
                out.peers_notified, out.peers_failed
            );
            for p in &out.peer_results {
                println!("  peer {} -> {} ({})", p.peer_url, if p.ok { "OK" } else { "FAIL" }, p.detail);
            }
        }
        if out.peers_failed > 0 {
            return Err(CliError::Config(format!(
                "cluster unban failed on {} peer(s)",
                out.peers_failed
            )));
        }
        return Ok(());
    }
    let out = unban_target_cmd(&config, &cfg, target).await?;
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

pub async fn dispatch_update(opts: UpdateOptions, json: bool) -> Result<(), CliError> {
    let out = run_update(opts).await?;
    if json {
        println!("{}", serde_json::to_string_pretty(&out)?);
    } else {
        print!("{}", format_update_output(&out));
    }
    Ok(())
}

pub async fn dispatch_doctor(config: Option<&Path>, json: bool) -> Result<(), CliError> {
    let report = run_doctor(config).await?;
    if json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        print!("{}", format_doctor_report(&report));
    }
    if !report.healthy {
        return Err(CliError::Config("haldir doctor detected failing checks".to_owned()));
    }
    Ok(())
}

pub async fn dispatch_status(config: Option<&Path>, json: bool) -> Result<(), CliError> {
    let out = run_status(config).await?;
    if json {
        println!("{}", serde_json::to_string_pretty(&out)?);
    } else {
        print!("{}", format_status_output(&out));
    }
    Ok(())
}

pub async fn dispatch_reload(
    config: Option<&Path>,
    pid: Option<u32>,
    json: bool,
) -> Result<(), CliError> {
    let out = run_reload_cmd(config, pid).await?;
    if json {
        println!("{}", serde_json::to_string_pretty(&out)?);
    } else {
        print!("{}", format_reload_output(&out));
    }
    Ok(())
}

pub fn dispatch_sim(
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
            let (mut events, mut delivered, mut restarts) = (0u64, 0u64, 0u64);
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

pub fn dispatch_eval(seed: u64) -> Result<(), CliError> {
    let report = run_honeyval_benchmark(seed).map_err(|err| CliError::Sim(err.to_string()))?;
    println!("{report}");
    Ok(())
}

pub fn dispatch_tetragon(action: TetragonAction) -> Result<(), CliError> {
    match action {
        TetragonAction::EmitRcePolicy {
            mode, backend_binaries, app_dirs, deny_egress, auto_detect, output,
        } => {
            let opts = AntiRcePolicyOptions {
                mode, backend_binaries, app_dirs, deny_egress, auto_detect,
            };
            let yaml = emit_anti_rce_policy(&opts, output.as_deref())?;
            match output {
                Some(path) => println!("wrote Tetragon anti-RCE TracingPolicy to {}", path.display()),
                None => print!("{yaml}"),
            }
            Ok(())
        }
    }
}

pub async fn dispatch_peer(action: PeerAction) -> Result<(), CliError> {
    dispatch_peer_action(action).await
}

pub fn dispatch_sandbox(args: SandboxArgs) -> Result<(), CliError> {
    let opts = BackendSandboxOptions {
        ro_paths: args.ro_paths,
        rw_paths: args.rw_paths,
        exec_dirs: args.exec_dirs,
        include_default_sys: !args.no_default_sys,
        strict: args.strict,
        command: args.command,
    };
    if args.dry_run {
        let plan = build_backend_sandbox_plan(&opts)?;
        if args.json {
            println!("{}", serde_json::to_string_pretty(&plan)?);
        } else {
            print!("{}", format_backend_sandbox_plan(&plan));
        }
        return Ok(());
    }
    exec_backend_sandbox(&opts)
}
