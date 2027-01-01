use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use haldir_core::{FirewallBackend, HaldirConfig, derive_peer_node_id};
use haldir_enforce::{
    AlertFormat, AlertSinkEnforcer, AuditOnlyEnforcer, BanTable, CloudflareListEnforcer,
    CrowdSecLapiEnforcer, Enforcer, FirewallCommandEnforcer, LocalBanEnforcer, PeerSyncEnforcer,
    PeerTlsClientConfig, WebhookEnforcer, WebhookEnforcerConfig,
};

use crate::doctor_firewall::{NFT_SETUP_HINT, PF_SETUP_HINT};
use crate::error::CliError;
use crate::secrets::{LoadedSecrets, read_env_or_file};

/// Awaits `SIGINT` (and `SIGTERM` on Unix) for graceful daemon shutdown.
pub async fn wait_for_shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        match signal(SignalKind::terminate()) {
            Ok(mut sigterm) => {
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => {}
                    _ = sigterm.recv() => {}
                }
            }
            Err(_) => {
                let _ = tokio::signal::ctrl_c().await;
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

/// The drivers in the order in which a ban goes to them: the ban table, which the kernel drivers
/// read, then the kernel, and only then the services that may keep a ban waiting for their timeout.
pub(crate) async fn build_enforcers(
    cfg: &HaldirConfig,
    secrets: &LoadedSecrets,
    ban_table: &Arc<BanTable>,
) -> Result<Vec<Arc<dyn Enforcer>>, CliError> {
    let mut enforcers: Vec<Arc<dyn Enforcer>> =
        vec![Arc::new(LocalBanEnforcer::new(Arc::clone(ban_table)))];
    let mut remote: Vec<Arc<dyn Enforcer>> = Vec::new();
    let mut has_external = false;

    if let Some(url) = cfg.enforce.webhook_url.as_deref() {
        let Some(secret) = secrets.webhook_secret.clone() else {
            return Err(CliError::Secret(
                "enforce.webhook_url is set but webhook secret is missing".to_owned(),
            ));
        };
        let mut wh_cfg = WebhookEnforcerConfig::new(
            url,
            secret,
            Duration::from_millis(cfg.enforce.webhook_timeout_ms),
        )
        .with_send_unbans(cfg.enforce.webhook_send_unbans);
        if let Some(kp) = secrets.ml_dsa_keypair.as_ref() {
            wh_cfg = wh_cfg.with_shared_ml_dsa_keypair(Arc::clone(kp));
        }
        remote.push(Arc::new(WebhookEnforcer::new(wh_cfg)?));
        has_external = true;
    }

    push_optional_sinks(cfg, secrets, &mut remote, &mut has_external)?;

    if cfg.enforce.firewall_backend != FirewallBackend::None {
        let firewall = FirewallCommandEnforcer::new(
            cfg.enforce.firewall_backend,
            cfg.allowlist_cidrs.clone(),
            cfg.enforce.firewall_dry_run,
        )
        .with_ban_table(Arc::clone(ban_table));
        firewall.prepare().await.map_err(|err| {
            CliError::Config(format!(
                "enforce.firewall_backend = \"nftables\": cannot set up the table `inet haldir`: {err}. {NFT_SETUP_HINT}"
            ))
        })?;
        if cfg.enforce.firewall_backend == FirewallBackend::Pf && !cfg.enforce.firewall_dry_run
            && let Err(err) = firewall.check_prepared().await
        {
            tracing::warn!(error = %err, "pf may not block banned addresses. {PF_SETUP_HINT}");
        }
        enforcers.push(Arc::new(firewall));
        has_external = true;
    }

    if cfg.enforce.ebpf_enabled {
        #[cfg(all(target_os = "linux", feature = "ebpf"))]
        {
            let ifaces = cfg.enforce.resolved_ebpf_interfaces();
            let xdp = haldir_enforce::EbpfXdpEnforcer::open_or_load_many(
                &cfg.enforce.ebpf_pin_path,
                cfg.enforce.ebpf_program_path.as_deref().map(std::path::Path::new),
                &ifaces,
                cfg.allowlist_cidrs.clone(),
            )?
            .with_ban_table(Arc::clone(ban_table));
            enforcers.push(Arc::new(xdp));
            has_external = true;
        }
        #[cfg(not(all(target_os = "linux", feature = "ebpf")))]
        {
            return Err(CliError::Config(
                "enforce.ebpf_enabled = true requires Linux with `--features ebpf`".to_owned(),
            ));
        }
    }

    enforcers.append(&mut remote);
    if cfg.shadow_mode || !has_external {
        enforcers.push(Arc::new(AuditOnlyEnforcer));
    }

    Ok(enforcers)
}

fn push_optional_sinks(
    cfg: &HaldirConfig,
    secrets: &LoadedSecrets,
    enforcers: &mut Vec<Arc<dyn Enforcer>>,
    has_external: &mut bool,
) -> Result<(), CliError> {
    let e = &cfg.enforce;
    let any_cf = e.cloudflare_account_id.is_some()
        || e.cloudflare_list_id.is_some()
        || e.cloudflare_api_token_env.is_some()
        || e.cloudflare_api_base_url.is_some();
    if any_cf {
        let (Some(acct), Some(list), Some(token_env)) = (
            e.cloudflare_account_id.as_deref(),
            e.cloudflare_list_id.as_deref(),
            e.cloudflare_api_token_env.as_deref(),
        ) else {
            return Err(CliError::Config(
                "incomplete Cloudflare connector config: account_id, list_id, and api_token_env are all required".to_owned(),
            ));
        };
        let token = require_env_or_file(token_env, "enforce.cloudflare_api_token_env")?;
        let cf = CloudflareListEnforcer::new(acct, list, token, e.cloudflare_api_base_url.as_deref())?
            .with_allowlist(cfg.allowlist_cidrs.clone());
        enforcers.push(Arc::new(cf));
        *has_external = true;
    }

    if e.crowdsec_lapi_url.is_some() || e.crowdsec_api_key_env.is_some() {
        let (Some(lapi_url), Some(key_env)) = (
            e.crowdsec_lapi_url.as_deref(),
            e.crowdsec_api_key_env.as_deref(),
        ) else {
            return Err(CliError::Config(
                "incomplete CrowdSec connector config: crowdsec_lapi_url and crowdsec_api_key_env are both required".to_owned(),
            ));
        };
        let api_key = require_env_or_file(key_env, "enforce.crowdsec_api_key_env")?;
        let cs = CrowdSecLapiEnforcer::new(lapi_url, api_key)?
            .with_allowlist(cfg.allowlist_cidrs.clone());
        enforcers.push(Arc::new(cs));
        *has_external = true;
    }

    if let Some(sink) = build_alert_sink_enforcer(cfg)? {
        enforcers.push(Arc::new(sink));
        *has_external = true;
    }
    if !e.peer_urls.is_empty() {
        let Some(peer_secret) = secrets.peer_secret.clone() else {
            return Err(CliError::Secret(
                "enforce.peer_urls is configured but peer_secret is missing".to_owned(),
            ));
        };
        let peer_tls = PeerTlsClientConfig {
            ca_cert_path: e.peer_ca_cert_path.clone(),
            client_cert_path: e.peer_client_cert_path.clone(),
            client_key_path: e.peer_client_key_path.clone(),
        };
        let mut peer_sink = PeerSyncEnforcer::new_with_tls(
            &e.peer_urls, peer_secret, derive_peer_node_id(&secrets.node_secret),
            Duration::from_millis(e.peer_timeout_ms), &peer_tls,
        )?.with_allowlist(cfg.allowlist_cidrs.clone());
        if let Some(kp) = secrets.ml_dsa_keypair.as_ref() {
            peer_sink = peer_sink.with_shared_ml_dsa_keypair(Arc::clone(kp));
        }
        enforcers.push(Arc::new(peer_sink));
        *has_external = true;
    }
    Ok(())
}

/// Resolves the configured alert sink (`alert_webhook_url_env` with fallback to
/// `alert_webhook_url`, optional `alert_auth_header_env`, and `alert_format`).
pub(crate) fn build_alert_sink_enforcer(
    cfg: &HaldirConfig,
) -> Result<Option<AlertSinkEnforcer>, CliError> {
    let e = &cfg.enforce;
    let url = match e.alert_webhook_url_env.as_deref() {
        Some(url_env) => match read_env_or_file(url_env)? {
            Some(val) => Some(val),
            None => match e.alert_webhook_url.clone() {
                Some(fallback) => Some(fallback),
                None => {
                    let trimmed = url_env.trim();
                    return Err(CliError::Secret(format!(
                        "enforce.alert_webhook_url_env is configured but neither `{trimmed}` nor `{trimmed}_FILE` is set"
                    )));
                }
            },
        },
        None => e.alert_webhook_url.clone(),
    };
    let Some(url) = url else {
        return Ok(None);
    };
    let raw_fmt = e.alert_format.as_deref().ok_or_else(|| {
        CliError::Config(
            "enforce.alert_format is required when alert_webhook_url or alert_webhook_url_env is set"
                .to_owned(),
        )
    })?;
    let format = AlertFormat::parse(raw_fmt)?;
    let mut sink = AlertSinkEnforcer::new(url, format)?;
    if let Some(auth_env) = e.alert_auth_header_env.as_deref() {
        let auth_val = require_env_or_file(auth_env, "enforce.alert_auth_header_env")?;
        sink = sink.with_auth_header(auth_val);
    }
    Ok(Some(sink))
}

fn require_env_or_file(var_name: &str, field: &str) -> Result<String, CliError> {
    let name = var_name.trim();
    if name.is_empty() { return Err(CliError::Secret(format!("{field} must not be empty"))); }
    read_env_or_file(name)?.ok_or_else(|| CliError::Secret(format!("{field} is configured but neither `{name}` nor `{name}_FILE` is set")))
}

pub(crate) fn now_unix_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX)).unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use haldir_core::KeyRing;

    use super::*;

    /// A remote service that does not answer keeps the drivers after it waiting for its timeout.
    #[tokio::test]
    async fn the_kernel_drivers_come_before_the_remote_services() {
        let cfg = HaldirConfig::from_toml(
            "[enforce]\nwebhook_url = \"http://127.0.0.1:9/hook\"\nalert_webhook_url = \"http://127.0.0.1:9/alert\"\n\
             alert_format = \"slack\"\nfirewall_backend = \"nftables\"\nfirewall_dry_run = true\n",
        )
        .expect("config");
        let webhook_secret = Some(vec![7; 32]);
        let secrets = LoadedSecrets::from_parts(KeyRing::new(1, [1; 32], Vec::new()), [2; 32], None, webhook_secret, None);
        let enforcers = build_enforcers(&cfg, &secrets, &Arc::new(BanTable::new(Vec::new()))).await.expect("enforcers");
        let names: Vec<_> = enforcers.iter().map(|enforcer| enforcer.name()).collect();
        assert_eq!(names, ["local_ban", "firewall_nftables", "webhook", "alert_sink"]);
    }
}
