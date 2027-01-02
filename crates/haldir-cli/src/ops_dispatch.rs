use std::fmt::Write as _;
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
use crate::ops_cidr::{allowlisted_inside_notice, ban_cidr_cmd, unban_target_cluster_cmd, unban_target_cmd};
use crate::ops_cmd::{
    UnbanOutput, format_bans_table, format_dead_letters_table, list_bans_cmd, list_dead_letters_cmd,
    requeue_dead_letters_cmd,
};
use crate::sandbox_exec::{
    BackendSandboxOptions, build_backend_sandbox_plan, exec_backend_sandbox,
    format_backend_sandbox_plan,
};
use crate::reload_cmd::{format_reload_output, run_reload_cmd};
use crate::status_reload_cmd::{format_status_output, run_status};
use crate::stdout::{print_json, print_text};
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
        Some(path) => print_text(&format!("wrote {format:?} canary bait snippet to {}\n", path.display())),
        None => print_text(&snippet),
    }
}

pub async fn dispatch_bans(action: BansAction) -> Result<(), CliError> {
    match action {
        BansAction::List { config, json } => {
            let (config, cfg) = load_located_config(config.as_deref())?;
            let out = list_bans_cmd(&config, &cfg).await?;
            if json { print_json(&out)?; } else { print_text(&format_bans_table(&out))?; }
            Ok(())
        }
        BansAction::Unban { target, config, cluster, json } => {
            dispatch_unban(config.as_deref(), &target, cluster, json).await
        }
        BansAction::BanCidr { cidr, ttl_secs, config, json } => {
            let (config, cfg) = load_located_config(config.as_deref())?;
            let out = ban_cidr_cmd(&config, &cfg, cidr, ttl_secs)?;
            if let Some(notice) = allowlisted_inside_notice(&cfg, cidr) { eprintln!("warning: {notice}"); }
            if json { print_json(&out)?; } else { print_text(&format!("enqueued CIDR ban {} (ttl={ttl_secs}s)\n", out.target))?; }
            Ok(())
        }
        BansAction::DeadLetters { config, limit, json } => {
            let (config, cfg) = load_located_config(config.as_deref())?;
            let rows = list_dead_letters_cmd(&config, &cfg, limit)?;
            if json { print_json(&rows)?; } else { print_text(&format_dead_letters_table(&rows))?; }
            Ok(())
        }
        BansAction::RequeueDeadLetters { config } => {
            let (config, cfg) = load_located_config(config.as_deref())?;
            let out = requeue_dead_letters_cmd(&config, &cfg)?;
            print_text(&format!("requeued {} dead-letter outbox row(s)\n", out.requeued))
        }
        BansAction::HardBenign { config, limit } => {
            let (config, cfg) = load_located_config(config.as_deref())?;
            let lines = crate::ops_hard_benign::export_hard_benign_cmd(&config, &cfg, limit)?;
            let mut text = String::new();
            for line in lines { let _ = writeln!(text, "{line}"); }
            print_text(&text)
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
            print_json(&out)?;
        } else {
            let mut text = format!(
                "cluster-{} {} (local_mem={}, local_storage={}, peers_ok={}, peers_failed={})\n",
                out.local.status, out.local.ip, out.local.memory_removed, out.local.storage_removed,
                out.peers_notified, out.peers_failed
            );
            for p in &out.peer_results {
                let result = if p.ok { "OK" } else { "FAIL" };
                let _ = writeln!(text, "  peer {} -> {result} ({})", p.peer_url, p.detail);
            }
            print_text(&text)?;
            print_bans_inside(&out.local)?;
        }
        let failed = (out.peers_failed > 0)
            .then(|| format!("cluster unban failed on {} peer(s)", out.peers_failed));
        return unban_result(&out.local, failed);
    }
    let out = unban_target_cmd(&config, &cfg, target).await?;
    if json {
        print_json(&out)?;
    } else {
        print_text(&format!(
            "{} {} (memory_removed={}, storage_removed={}, live_daemon_notified={})\n",
            out.status, out.ip, out.memory_removed, out.storage_removed, out.live_daemon_notified
        ))?;
        print_bans_inside(&out)?;
    }
    unban_result(&out, None)
}

/// A network without a ban of its own is an error instead, see [`unban_result`].
fn print_bans_inside(out: &UnbanOutput) -> Result<(), CliError> {
    if out.status != "unbanned" || out.bans_inside == 0 { return Ok(()); }
    print_text(&format!(
        "note: {} ban(s) on addresses or smaller networks inside {} still apply, see `haldir bans list`\n",
        out.bans_inside, out.ip
    ))
}

/// An unban is a failure as long as something keeps blocking the target, or `peers_failed`.
fn unban_result(out: &UnbanOutput, peers_failed: Option<String>) -> Result<(), CliError> {
    let blocked = if !out.still_covered_by.is_empty() {
        let lift: Vec<String> =
            out.still_covered_by.iter().map(|net| format!("`haldir unban {net}`")).collect();
        Some(format!(
            "{} is still blocked by {}; to lift it for the whole network run {}",
            out.ip, out.still_covered_by.join(", "), lift.join(" and ")
        ))
    } else if out.status == "not_banned" && out.bans_inside > 0 {
        Some(format!(
            "{} itself was not banned; {} ban(s) inside it still apply, see `haldir bans list`",
            out.ip, out.bans_inside
        ))
    } else {
        None
    };
    let kept: Vec<String> = out.not_lifted.iter().map(|n| format!("{} ({})", n.driver, n.reason)).collect();
    let kept = (!kept.is_empty())
        .then(|| format!("{} may still be blocked until the daemon lifts the ban in {}", out.ip, kept.join(", ")));
    let reasons: Vec<String> = peers_failed.into_iter().chain(blocked).chain(kept).collect();
    if reasons.is_empty() { Ok(()) } else { Err(CliError::Unban(reasons.join("; "))) }
}

pub async fn dispatch_update(opts: UpdateOptions, json: bool) -> Result<(), CliError> {
    let out = run_update(opts).await?;
    if json {
        print_json(&out)?;
    } else {
        print_text(&format_update_output(&out))?;
    }
    Ok(())
}

pub async fn dispatch_doctor(config: Option<&Path>, json: bool) -> Result<(), CliError> {
    let report = run_doctor(config).await?;
    if json {
        print_json(&report)?;
    } else {
        print_text(&format_doctor_report(&report))?;
    }
    if !report.healthy {
        return Err(CliError::Config("haldir doctor detected failing checks".to_owned()));
    }
    Ok(())
}

pub async fn dispatch_status(config: Option<&Path>, json: bool) -> Result<(), CliError> {
    let out = run_status(config).await?;
    if json {
        print_json(&out)?;
    } else {
        print_text(&format_status_output(&out))?;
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
        print_json(&out)?;
    } else {
        print_text(&format_reload_output(&out))?;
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
            print_json(&summary)?;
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
            print_json(&out)?;
        }
    }
    Ok(())
}

pub fn dispatch_eval(seed: u64) -> Result<(), CliError> {
    let report = run_honeyval_benchmark(seed).map_err(|err| CliError::Sim(err.to_string()))?;
    print_text(&format!("{report}\n"))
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
                Some(path) => {
                    print_text(&format!("wrote Tetragon anti-RCE TracingPolicy to {}\n", path.display()))
                }
                None => print_text(&yaml),
            }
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
            print_json(&plan)?;
        } else {
            print_text(&format_backend_sandbox_plan(&plan))?;
        }
        return Ok(());
    }
    exec_backend_sandbox(&opts)
}
