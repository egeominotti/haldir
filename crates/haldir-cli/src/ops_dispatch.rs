use std::fs;
use std::path::Path;

use haldir_core::{DeploymentMode, HaldirConfig};
use haldir_sim::{ChaosConfig, SimConfig, run_honeyval_benchmark, run_multi_seed, run_simulation};

use crate::bait_emit::{BaitFormat, emit_bait};
use crate::cli::{BansAction, PeerAction, SandboxArgs, TetragonAction};
use crate::peer_pki::{
    PeerInitTlsOptions, PeerIssueCertOptions, parse_node_spec, run_peer_init_tls,
    run_peer_issue_cert,
};
use crate::doctor_cmd::{format_doctor_report, run_doctor};
use crate::error::CliError;
use crate::ops_cidr::{ban_cidr_cmd, unban_target_cmd};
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
    config: &Path,
    format: BaitFormat,
    output: Option<&Path>,
) -> Result<(), CliError> {
    let cfg = load_config_file(config)?;
    let snippet = emit_bait(config, &cfg, format, output)?;
    match output {
        Some(path) => println!("wrote {format:?} canary bait snippet to {}", path.display()),
        None => print!("{snippet}"),
    }
    Ok(())
}

pub async fn dispatch_bans(action: BansAction) -> Result<(), CliError> {
    match action {
        BansAction::List { config, json } => {
            let out = list_bans_cmd(&config, &load_config_file(&config)?).await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&out)?);
            } else {
                print!("{}", format_bans_table(&out));
            }
            Ok(())
        }
        BansAction::Unban { target, config, json } => dispatch_unban(&config, &target, json).await,
        BansAction::BanCidr { cidr, ttl_secs, config, json } => {
            let out = ban_cidr_cmd(&config, &load_config_file(&config)?, cidr, ttl_secs)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&out)?);
            } else {
                println!("enqueued CIDR ban {} (ttl={}s)", out.target, ttl_secs);
            }
            Ok(())
        }
        BansAction::DeadLetters { config, limit, json } => {
            let rows = list_dead_letters_cmd(&config, &load_config_file(&config)?, limit)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&rows)?);
            } else {
                print!("{}", format_dead_letters_table(&rows));
            }
            Ok(())
        }
        BansAction::RequeueDeadLetters { config } => {
            let out = requeue_dead_letters_cmd(&config, &load_config_file(&config)?)?;
            println!("requeued {} dead-letter outbox row(s)", out.requeued);
            Ok(())
        }
    }
}

pub async fn dispatch_unban(config: &Path, target: &str, json: bool) -> Result<(), CliError> {
    let cfg = load_config_file(config)?;
    let out = unban_target_cmd(config, &cfg, target).await?;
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
            mode, backend_binaries, app_dirs, deny_egress, output,
        } => {
            let opts = AntiRcePolicyOptions { mode, backend_binaries, app_dirs, deny_egress };
            let yaml = emit_anti_rce_policy(&opts, output.as_deref())?;
            match output {
                Some(path) => println!("wrote Tetragon anti-RCE TracingPolicy to {}", path.display()),
                None => print!("{yaml}"),
            }
            Ok(())
        }
    }
}

pub fn dispatch_peer(action: PeerAction) -> Result<(), CliError> {
    match action {
        PeerAction::InitTls { out_dir, nodes, days, with_secret, force, json } => {
            let mut specs = Vec::with_capacity(nodes.len());
            for raw in &nodes {
                specs.push(parse_node_spec(raw)?);
            }
            let out = run_peer_init_tls(&PeerInitTlsOptions {
                out_dir, nodes: specs, days, generate_secret: with_secret, force,
            })?;
            if json {
                println!("{}", serde_json::to_string_pretty(&out)?);
            } else {
                println!("initialized Haldir PQ-TLS/mTLS Mesh CA: {}", out.ca_cert_path);
                for n in &out.nodes {
                    println!("  node {}: {} (SANs: {})", n.name, n.cert_path, n.sans.join(", "));
                }
                if let Some(sec) = &out.peer_secret_path {
                    println!("  shared HMAC key (0600): {sec}");
                }
            }
            Ok(())
        }
        PeerAction::IssueCert { ca_cert, ca_key, name, sans, out_dir, days, force, json } => {
            let out = run_peer_issue_cert(&PeerIssueCertOptions {
                ca_cert_path: ca_cert, ca_key_path: ca_key, name, sans, out_dir, days, force,
            })?;
            if json {
                println!("{}", serde_json::to_string_pretty(&out)?);
            } else {
                println!("issued peer cert {}: {} (SANs: {})", out.name, out.cert_path, out.sans.join(", "));
            }
            Ok(())
        }
    }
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
