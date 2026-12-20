use std::path::Path;

use haldir_core::{CanaryEngine, HaldirConfig};
use haldir_http::ReloadDiff;
use tracing::{info, warn};

use crate::error::CliError;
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
    let new_cfg = HaldirConfig::from_toml(&text).map_err(|err| CliError::Config(err.to_string()))?;
    let secrets = load_secrets_for_config(&new_cfg)?;
    Ok((new_cfg, secrets))
}

pub(crate) async fn reload_config_impl(
    runtime: &HaldirRuntime,
    new_cfg: HaldirConfig,
    secrets: LoadedSecrets,
) -> Result<ReloadSummary, CliError> {
    let mut policy_guard = runtime.current_policy.lock().await;
    match try_commit_reload(runtime, &mut policy_guard, new_cfg, secrets).await {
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
    current_policy: &mut HaldirConfig,
    new_cfg: HaldirConfig,
    secrets: LoadedSecrets,
) -> Result<ReloadSummary, CliError> {
    new_cfg
        .validate()
        .map_err(|err| CliError::Config(err.to_string()))?;

    let canaries = runtime.store.load_all_canaries_async().await?;
    let canary_count = canaries.len();
    let engine = CanaryEngine::new(secrets.keyring, canaries);
    let allowlist_count = new_cfg.allowlist_cidrs.len();
    let shadow_mode = new_cfg.shadow_mode;
    let allowlist = new_cfg.allowlist_cidrs.clone();

    // Apply HTTP state before BanTable so any error fails closed without partial updates.
    let http_diff = if let Some(http_reload) = runtime.http_reload.as_ref() {
        Some(http_reload.apply(new_cfg.clone(), engine, secrets.ingest_secret)?)
    } else {
        None
    };

    runtime.ban_table.replace_allowlist(allowlist.clone());
    let enforcers = runtime.final_enforcers.clone();
    tokio::task::spawn_blocking(move || {
        for enforcer in &enforcers {
            enforcer.replace_allowlist(&allowlist);
        }
    })
    .await
    .map_err(|err| CliError::TaskJoin(err.to_string()))?;
    let restart_required = collect_restart_required(current_policy, &new_cfg, http_diff.as_ref());
    *current_policy = new_cfg;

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
            f
        }
    };
    if prev.ssh != next.ssh { fields.push("ssh"); }
    if prev.storage != next.storage { fields.push("storage"); }
    if prev.llm != next.llm { fields.push("llm"); }
    if prev.enforce != next.enforce { fields.push("enforce"); }
    if prev.tetragon != next.tetragon { fields.push("tetragon"); }
    if prev.decoy_services != next.decoy_services { fields.push("decoy_services"); }
    if prev.observability != next.observability { fields.push("observability"); }
    let ssh_active = prev.ssh.enabled || next.ssh.enabled;
    let tetragon_active = prev.tetragon.enabled || next.tetragon.enabled;
    let decoy_active = prev.decoy_services.enabled || next.decoy_services.enabled;
    if (ssh_active || tetragon_active || decoy_active) && prev.allowlist_cidrs != next.allowlist_cidrs {
        fields.push("allowlist_cidrs (ssh/tetragon/decoy_services)");
    }
    if (ssh_active || tetragon_active || decoy_active) && prev.shadow_mode != next.shadow_mode {
        fields.push("shadow_mode (ssh/tetragon/decoy_services)");
    }
    if ssh_active && prev.trusted_proxies != next.trusted_proxies {
        fields.push("trusted_proxies (ssh)");
    }
    fields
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
    fn restart_required_reports_subsystem_policy_drift_only_when_enabled() {
        let mut prev = HaldirConfig::default();
        prev.ssh.enabled = false;
        prev.tetragon.enabled = false;
        prev.decoy_services.enabled = false;
        let mut next = prev.clone();
        next.allowlist_cidrs = vec!["10.0.0.0/8".parse().expect("cidr")];
        next.shadow_mode = !prev.shadow_mode;
        next.trusted_proxies = vec!["127.0.0.1/32".parse().expect("cidr")];

        let fields = collect_restart_required(&prev, &next, None);
        assert!(fields.is_empty(), "disabled subsystems should not flag restart: {fields:?}");

        prev.ssh.enabled = true;
        next.ssh.enabled = true;
        let ssh_fields = collect_restart_required(&prev, &next, None);
        assert!(ssh_fields.contains(&"allowlist_cidrs (ssh/tetragon/decoy_services)"));
        assert!(ssh_fields.contains(&"shadow_mode (ssh/tetragon/decoy_services)"));
        assert!(ssh_fields.contains(&"trusted_proxies (ssh)"));

        prev.ssh.enabled = false;
        next.ssh.enabled = false;
        prev.tetragon.enabled = true;
        next.tetragon.enabled = true;
        let tet_fields = collect_restart_required(&prev, &next, None);
        assert!(tet_fields.contains(&"allowlist_cidrs (ssh/tetragon/decoy_services)"));
        assert!(tet_fields.contains(&"shadow_mode (ssh/tetragon/decoy_services)"));
        assert!(!tet_fields.contains(&"trusted_proxies (ssh)"));

        prev.tetragon.enabled = false;
        next.tetragon.enabled = false;
        prev.decoy_services.enabled = true;
        next.decoy_services.enabled = true;
        next.decoy_services.max_connections = prev.decoy_services.max_connections + 1;
        let decoy_fields = collect_restart_required(&prev, &next, None);
        assert!(decoy_fields.contains(&"decoy_services"));
        assert!(decoy_fields.contains(&"allowlist_cidrs (ssh/tetragon/decoy_services)"));
        assert!(decoy_fields.contains(&"shadow_mode (ssh/tetragon/decoy_services)"));
        assert!(!decoy_fields.contains(&"trusted_proxies (ssh)"));
    }
}
