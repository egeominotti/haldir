use std::path::Path;

use haldir_core::{CanaryEngine, HaldirConfig};
use haldir_enforce::OutboundSecrets;
use haldir_http::ReloadDiff;
use tracing::{info, warn};

use crate::error::CliError;
use crate::ops_cmd::resolve_daemon_sqlite_path;
use crate::rehydrate::load_canaries;
use crate::runtime::HaldirRuntime;
use crate::secrets::{LoadedSecrets, load_secrets_for_config};

/// Structured summary returned after a successful zero-downtime configuration reload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReloadSummary {
    pub allowlist_count: usize,
    pub canary_count: usize,
    pub shadow_mode: bool,
    pub restart_required: Vec<&'static str>,
}

pub(crate) async fn reload_from_path_impl(
    runtime: &HaldirRuntime,
    config_path: &Path,
) -> Result<ReloadSummary, CliError> {
    let loaded = load_config_and_secrets(config_path).await;
    match loaded {
        Ok((new_cfg, secrets)) => reload_config_impl(runtime, new_cfg, secrets).await,
        Err(err) => {
            record_reload_failure(&err, Some(config_path));
            Err(err)
        }
    }
}

async fn load_config_and_secrets(
    config_path: &Path,
) -> Result<(HaldirConfig, LoadedSecrets), CliError> {
    let text = tokio::fs::read_to_string(config_path)
        .await
        .map_err(|err| CliError::io(config_path, err))?;
    let mut new_cfg = HaldirConfig::from_toml(&text).map_err(|err| CliError::Config(err.to_string()))?;
    new_cfg.storage.sqlite_path = resolve_daemon_sqlite_path(config_path, &new_cfg);
    let secrets = load_secrets_for_config(&new_cfg)?;
    Ok((new_cfg, secrets))
}

pub(crate) async fn reload_config_impl(
    runtime: &HaldirRuntime,
    new_cfg: HaldirConfig,
    secrets: LoadedSecrets,
) -> Result<ReloadSummary, CliError> {
    let startup_policy = runtime.startup_policy.lock().await;
    match try_commit_reload(runtime, &startup_policy, new_cfg, secrets).await {
        Ok(summary) => {
            metrics::counter!("haldir_config_reloads_total").increment(1);
            if !summary.restart_required.is_empty() {
                warn!(
                    fields = ?summary.restart_required,
                    "listener/subsystem settings require restart; hot-reloaded policy/allowlist/canaries/secrets"
                );
            }
            info!(
                allowlist_count = summary.allowlist_count,
                canary_count = summary.canary_count,
                shadow_mode = summary.shadow_mode,
                restart_required_count = summary.restart_required.len(),
                "hot-reloaded haldir configuration"
            );
            Ok(summary)
        }
        Err(err) => {
            record_reload_failure(&err, None);
            Err(err)
        }
    }
}

async fn try_commit_reload(
    runtime: &HaldirRuntime,
    startup_policy: &HaldirConfig,
    new_cfg: HaldirConfig,
    secrets: LoadedSecrets,
) -> Result<ReloadSummary, CliError> {
    new_cfg
        .validate()
        .map_err(|err| CliError::Config(err.to_string()))?;

    let canaries = load_canaries(&runtime.store).await?;
    let canary_count = canaries.len();
    let engine = CanaryEngine::new(secrets.keyring, canaries);
    let allowlist_count = new_cfg.allowlist_cidrs.len();
    let shadow_mode = new_cfg.shadow_mode;
    let allowlist = new_cfg.allowlist_cidrs.clone();

    // Apply HTTP state (including TLS certs) first so any error fails closed without partial updates.
    let http_diff = if let Some(http_reload) = runtime.http_reload.as_ref() {
        Some(http_reload.apply_with_all_secrets(
            new_cfg.clone(),
            engine.clone(),
            secrets.ingest_secret,
            secrets.peer_secret.clone(),
            secrets.sentinel_secret,
        )?)
    } else {
        None
    };

    if let Some(ssh_reload) = runtime.ssh_reload.as_ref() {
        ssh_reload.apply(new_cfg.clone(), engine.clone());
    }
    if let Some(decoy_reload) = runtime.decoy_reload.as_ref() {
        decoy_reload.apply(new_cfg.clone(), engine);
    }
    if let Some(tetragon_reload) = runtime.tetragon_reload.as_ref() {
        tetragon_reload.apply(new_cfg.clone());
    }

    runtime.ban_table.replace_allowlist(allowlist.clone());
    let outbound = OutboundSecrets {
        peer: secrets.peer_secret.as_deref(),
        webhook: secrets.webhook_secret.as_deref(),
        ml_dsa: secrets.ml_dsa_keypair.as_ref(),
    };
    for enforcer in &runtime.final_enforcers {
        enforcer.replace_secrets(outbound);
    }
    if let Some(client) = runtime.peer_client.as_ref() {
        client.replace_secrets(outbound);
    }
    let enforcers = runtime.final_enforcers.clone();
    tokio::task::spawn_blocking(move || {
        for enforcer in &enforcers {
            enforcer.replace_allowlist(&allowlist);
        }
    })
    .await
    .map_err(|err| CliError::TaskJoin(err.to_string()))?;
    let restart_required = collect_restart_required(startup_policy, &new_cfg, http_diff.as_ref());
    if let Some(notice) = new_cfg.classifier.scanner_threshold_warning() { warn!("{notice}"); }

    Ok(ReloadSummary { allowlist_count, canary_count, shadow_mode, restart_required })
}

fn collect_restart_required(
    prev: &HaldirConfig,
    next: &HaldirConfig,
    http_diff: Option<&ReloadDiff>,
) -> Vec<&'static str> {
    let mut fields = match http_diff {
        Some(diff) => diff.restart_required.clone(),
        None => {
            let mut f = Vec::new();
            if prev.mode != next.mode { f.push("mode"); }
            if prev.http.enabled != next.http.enabled { f.push("http.enabled"); }
            if prev.sentinel.enabled != next.sentinel.enabled { f.push("sentinel.enabled"); }
            if prev.sentinel.socket_path != next.sentinel.socket_path { f.push("sentinel.socket_path"); }
            if prev.sentinel.secret_env != next.sentinel.secret_env { f.push("sentinel.secret_env"); }
            if prev.sentinel.queue_capacity != next.sentinel.queue_capacity { f.push("sentinel.queue_capacity"); }
            f
        }
    };
    if ssh_requires_restart(&prev.ssh, &next.ssh) { fields.push("ssh"); }
    if prev.router != next.router { fields.push("router"); }
    if prev.storage != next.storage { fields.push("storage"); }
    if prev.llm != next.llm { fields.push("llm"); }
    if prev.enforce != next.enforce { fields.push("enforce"); }
    if prev.tetragon != next.tetragon { fields.push("tetragon"); }
    if prev.decoy_services != next.decoy_services { fields.push("decoy_services"); }
    if prev.observability != next.observability { fields.push("observability"); }
    fields
}

fn ssh_requires_restart(prev: &haldir_core::SshConfig, next: &haldir_core::SshConfig) -> bool {
    prev.enabled != next.enabled
        || prev.listen_addr != next.listen_addr
        || prev.banner != next.banner
        || prev.host_key_path != next.host_key_path
        || prev.proxy_protocol_v2 != next.proxy_protocol_v2
        || prev.ssh_tarpit_permits != next.ssh_tarpit_permits
        || prev.max_session_duration_secs != next.max_session_duration_secs
}

fn record_reload_failure(err: &CliError, path: Option<&Path>) {
    metrics::counter!("haldir_config_reload_failed_total").increment(1);
    match path {
        Some(p) => warn!(path = %p.display(), error = %err, "config reload failed; keeping active configuration"),
        None => warn!(error = %err, "config reload failed; keeping active configuration"),
    }
}

/// Awaits `SIGINT`/`SIGTERM` while servicing zero-downtime Unix `SIGHUP` config reloads.
pub async fn run_until_shutdown_with_reload(runtime: &HaldirRuntime, config_path: &Path) {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut sighup = signal(SignalKind::hangup())
            .map_err(|err| warn!(error = %err, "failed to install SIGHUP handler; hot-reload disabled"))
            .ok();
        let shutdown = crate::runtime_wiring::wait_for_shutdown_signal();
        tokio::pin!(shutdown);
        loop {
            tokio::select! {
                () = &mut shutdown => break,
                received = recv_sighup(&mut sighup) => {
                    if !received {
                        sighup = None;
                        continue;
                    }
                    if let Err(err) = runtime.reload_from_path(config_path).await {
                        warn!(path = %config_path.display(), error = %err, "SIGHUP reload rejected; continuing with active config");
                    }
                }
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (runtime, config_path);
        crate::runtime_wiring::wait_for_shutdown_signal().await;
    }
}

#[cfg(unix)]
async fn recv_sighup(sig: &mut Option<tokio::signal::unix::Signal>) -> bool {
    match sig.as_mut() {
        Some(stream) => stream.recv().await.is_some(),
        None => std::future::pending::<bool>().await,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn restart_required_allows_live_policy_and_ssh_auth_reload_across_subsystems() {
        let mut prev = HaldirConfig::default();
        prev.ssh.enabled = true;
        prev.tetragon.enabled = true;
        prev.decoy_services.enabled = true;
        let mut next = prev.clone();
        next.allowlist_cidrs = vec!["10.0.0.0/8".parse().expect("cidr")];
        next.shadow_mode = !prev.shadow_mode;
        next.trusted_proxies = vec!["127.0.0.1/32".parse().expect("cidr")];
        next.ssh.allow_any_publickey = !prev.ssh.allow_any_publickey;
        next.ssh.reject_first_n_auth_attempts = prev.ssh.reject_first_n_auth_attempts + 1;

        let fields = collect_restart_required(&prev, &next, None);
        assert!(
            fields.is_empty(),
            "live-reloaded policy/allowlist/shadow/ssh-auth should not require restart: {fields:?}"
        );

        next.ssh.listen_addr = "127.0.0.1:2223".to_owned();
        next.decoy_services.max_connections = prev.decoy_services.max_connections + 1;
        let structural = collect_restart_required(&prev, &next, None);
        assert!(structural.contains(&"ssh"));
        assert!(structural.contains(&"decoy_services"));
    }

    #[test]
    fn restart_required_names_the_router_budgets_built_once_at_startup() {
        let prev = HaldirConfig::default();
        let mut next = prev.clone();
        next.router.max_concurrent_llm_tier1 = prev.router.max_concurrent_llm_tier1 + 1;
        assert_eq!(collect_restart_required(&prev, &next, None), ["router"]);
        assert_eq!(collect_restart_required(&prev, &next, Some(&ReloadDiff::default())), ["router"]);
    }
}
