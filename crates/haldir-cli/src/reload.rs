use std::path::Path;

use haldir_core::{CanaryEngine, HaldirConfig};
use haldir_enforce::OutboundSecrets;
use haldir_http::ReloadDiff;
use tracing::{info, warn};

use crate::error::CliError;
use crate::ops_cmd::resolve_daemon_sqlite_path;
use crate::rehydrate::{apply_saved_bans, load_canaries};
use crate::runtime::HaldirRuntime;
use crate::runtime_wiring::now_unix_ms;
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
            // Before the counter: `haldir reload` reads both as soon as the counter has risen.
            metrics::gauge!("haldir_config_restart_required").set(summary.restart_required.len() as f64);
            metrics::gauge!("haldir_shadow_mode").set(f64::from(summary.shadow_mode));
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
    // SSH and the invented services get this engine as it is, so it has to know the keys that they give away.
    let mut engine = CanaryEngine::new(secrets.keyring, canaries);
    haldir_http::know_given_aws_keys(&mut engine, &secrets.node_secret);
    let allowlist_count = new_cfg.allowlist_cidrs.len();
    let shadow_mode = new_cfg.shadow_mode;
    let allowlist = new_cfg.allowlist_cidrs.clone();

    // Apply HTTP state (including TLS certs) first so any error fails closed without partial updates.
    let http_diff = if let Some(http_reload) = runtime.http_reload.as_ref() {
        Some(http_reload.apply_with_all_secrets_and_feed(
            new_cfg.clone(),
            engine.clone(),
            secrets.ingest_secret,
            secrets.peer_secret.clone(),
            secrets.sentinel_secret,
            secrets.blocklist_feed_token,
        )?)
    } else {
        None
    };
    if http_diff.is_some() { crate::site_certificate::publish_end_of_certificate(&new_cfg); }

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
    // A start with the longer allowlist has left out the bans of these addresses.
    if let Err(err) = apply_saved_bans(&runtime.store, &runtime.ban_table, now_unix_ms()).await {
        warn!(error = %err, "saved bans not read: those of addresses that have left the allowlist may be missing until a restart");
    }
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
    // Last, so that the bans it brings back are judged by the new allowlist.
    runtime.kernel_switch.set(!shadow_mode);
    let mut restart_required = collect_restart_required(startup_policy, &new_cfg, http_diff.as_ref());
    if let Some(path) = runtime.config_path().filter(|path| was_replaced(path)) {
        warn!(
            path = %path.display(),
            "the configuration file was replaced, and this mount of it still shows the old one: the new settings are NOT in force; restart the container, for example with `docker compose restart haldir`"
        );
        restart_required.push("configuration file");
    }
    for (_, notice) in new_cfg.notices() { warn!("{notice}"); }
    crate::shadow_bans::warn_of_bans_in_force(&new_cfg, &runtime.ban_table);

    Ok(ReloadSummary { allowlist_count, canary_count, shadow_mode, restart_required })
}

/// Whether no directory has the file at `path` any more. A mount of a single file, as in
/// `docker-compose.yml`, stays on it when an editor or `haldir peer revoke` puts a new one in its place.
/// No reason to refuse the reload: it also brings renewed certificates.
fn was_replaced(path: &Path) -> bool {
    #[cfg(unix)]
    return std::fs::metadata(path).is_ok_and(|file| std::os::unix::fs::MetadataExt::nlink(&file) == 0);
    #[cfg(not(unix))]
    return { let _ = path; false };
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
    if observability_requires_restart(&prev.observability, &next.observability) {
        fields.push("observability");
    }
    fields
}

fn observability_requires_restart(
    prev: &haldir_core::ObservabilityConfig,
    next: &haldir_core::ObservabilityConfig,
) -> bool {
    prev.log_format != next.log_format
        || prev.log_level != next.log_level
        || prev.metrics_enabled != next.metrics_enabled
        || prev.audit_jsonl_path != next.audit_jsonl_path
        || prev.audit_max_bytes != next.audit_max_bytes
        || prev.audit_max_backups != next.audit_max_backups
        || prev.behavior_kv_path != next.behavior_kv_path
        || prev.behavior_kv_max_bytes != next.behavior_kv_max_bytes
        || prev.behavior_kv_max_backups != next.behavior_kv_max_backups
        || prev.behavior_kv_queue_capacity != next.behavior_kv_queue_capacity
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
