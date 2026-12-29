use std::fmt;
use std::net::{AddrParseError, IpAddr};
use std::path::Path;
use std::str::FromStr;
use std::time::Duration;

use haldir_core::{FirewallBackend, HaldirConfig, canonical_ip};
use haldir_enforce::{
    BanTable, HEADER_SIGNATURE_256, NotLifted, RemainingBans, compute_hmac_sha256_header,
};
use haldir_storage::{SqliteStore, StorageError};
use ipnet::IpNet;
use serde::Deserialize;

use crate::error::CliError;
use crate::ops_cmd::{UnbanOutput, open_sqlite_if_exists, resolve_sqlite_path_for_config};
use crate::runtime_wiring::now_unix_ms;
use crate::secrets::read_env_or_file;
use crate::top::client::http_post;
use crate::top::discovery::normalize_connect_host;

/// The daemon waits up to five seconds for its firewall and the services it reports bans to.
const UNBAN_TIMEOUT: Duration = Duration::from_secs(8);

/// What an operator can lift from the dashboard: one address or one network.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnbanTarget {
    Ip(IpAddr),
    Cidr(IpNet),
}

impl UnbanTarget {
    pub(crate) fn covers(self, ip: IpAddr) -> bool {
        match self {
            Self::Ip(own) => own == ip,
            Self::Cidr(net) => net.contains(&ip),
        }
    }

    fn network(self) -> IpNet {
        match self {
            Self::Ip(ip) => IpNet::from(ip),
            Self::Cidr(net) => net,
        }
    }
}

impl fmt::Display for UnbanTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ip(ip) => ip.fmt(f),
            Self::Cidr(net) => net.fmt(f),
        }
    }
}

impl FromStr for UnbanTarget {
    type Err = AddrParseError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        match raw.parse::<IpNet>() {
            Ok(net) => Ok(Self::Cidr(net.trunc())),
            Err(_) => raw.parse::<IpAddr>().map(|ip| Self::Ip(canonical_ip(ip))),
        }
    }
}

/// What the daemon said about an unban it did not refuse.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum DaemonAnswer {
    /// `remaining` is `None` when the daemon is too old to say what still applies.
    Lifted { active: usize, saved: usize, remaining: Option<RemainingBans>, not_lifted: Vec<NotLifted> },
    /// Nothing listens at this address, so nothing enforces the ban in memory either.
    NotRunning { addr: String },
}

#[derive(Debug, Deserialize)]
struct AdminUnbanResp {
    memory_removed: usize,
    storage_removed: usize,
    still_covered_by: Option<Vec<IpNet>>,
    #[serde(default)]
    bans_inside: usize,
    #[serde(default)]
    not_lifted: Vec<NotLifted>,
}

/// Asks the running daemon to lift every ban on `target`. It always goes before the saved bans,
/// because it is what enforces them: on an error the caller must leave those alone.
pub(crate) async fn ask_daemon(
    admin_base_url: &str,
    secret_env: Option<&str>,
    target: UnbanTarget,
) -> Result<DaemonAnswer, String> {
    let url = format!("{}/_haldir/admin/unban", admin_base_url.trim_end_matches('/'));
    let payload = match target {
        UnbanTarget::Ip(ip) => serde_json::json!({ "ip": ip.to_string() }),
        UnbanTarget::Cidr(net) => serde_json::json!({ "cidr": net.to_string() }),
    };
    let body = serde_json::to_vec(&payload).map_err(|e| format!("Unban not sent: {e}"))?;
    let (signature, unsigned_because) = sign(secret_env, &body);
    let headers: Vec<(&str, &str)> =
        signature.iter().map(|sig| (HEADER_SIGNATURE_256, sig.as_str())).collect();

    let resp = match http_post(&url, "application/json", &headers, &body, UNBAN_TIMEOUT).await {
        Ok(resp) => resp,
        Err(CliError::Connect { addr, source })
            if source.kind() == std::io::ErrorKind::ConnectionRefused =>
        {
            return Ok(DaemonAnswer::NotRunning { addr });
        }
        Err(err) => return Err(format!("Unban of {target} not confirmed, the daemon may still apply it: {err}")),
    };
    if !(200..300).contains(&resp.status) {
        let hint = match (resp.status, unsigned_because) {
            (401 | 403, Some(why)) => format!(" ({why})"),
            _ => String::new(),
        };
        let reason = resp.body.lines().next().unwrap_or_default().trim();
        return Err(format!("Unban of {target} refused: HTTP {} {reason}{hint}", resp.status));
    }
    let answer: AdminUnbanResp = serde_json::from_str(&resp.body)
        .map_err(|_| format!("Unban of {target} not confirmed: unexpected answer from {url}"))?;
    let inside = answer.bans_inside;
    Ok(DaemonAnswer::Lifted {
        active: answer.memory_removed,
        saved: answer.storage_removed,
        remaining: answer.still_covered_by.map(|covering| RemainingBans { covering, inside }),
        not_lifted: answer.not_lifted,
    })
}

/// Removes the bans saved up to `asked_at_ms`, when the operator asked for it. The daemon may have
/// taken seconds to answer, and a ban issued since then is a new one.
pub(crate) async fn unban_saved(
    store: &SqliteStore,
    target: UnbanTarget,
    asked_at_ms: u64,
) -> Result<usize, StorageError> {
    store.unban_at_async(target.network(), asked_at_ms).await
}

/// `haldir unban <ip>`: see [`unban_cmd`].
pub async fn unban_ip_cmd(
    config_path: &Path,
    cfg: &HaldirConfig,
    ip: IpAddr,
) -> Result<UnbanOutput, CliError> {
    unban_cmd(config_path, cfg, UnbanTarget::Ip(canonical_ip(ip))).await
}

/// `haldir unban <cidr>`: see [`unban_cmd`].
pub async fn unban_cidr_cmd(
    config_path: &Path,
    cfg: &HaldirConfig,
    cidr: IpNet,
) -> Result<UnbanOutput, CliError> {
    unban_cmd(config_path, cfg, UnbanTarget::Cidr(cidr.trunc())).await
}

/// Lifts the bans on `target` in the live daemon and its drivers, then in SQLite WAL. If the daemon refuses or
/// does not answer nothing is removed here; if none is running only the saved bans are.
async fn unban_cmd(
    config_path: &Path,
    cfg: &HaldirConfig,
    target: UnbanTarget,
) -> Result<UnbanOutput, CliError> {
    let db_path = resolve_sqlite_path_for_config(config_path, cfg);
    let store = open_sqlite_if_exists(db_path.clone()).await?;
    let base_url = format!("http://{}", normalize_connect_host(&cfg.http.admin_listen_addr));
    let asked_at_ms = now_unix_ms();
    let result = match ask_daemon(&base_url, Some(&cfg.canary.ingest_secret_env), target).await {
        Err(reason) => Err(CliError::Unban(reason)),
        Ok(DaemonAnswer::NotRunning { addr }) if store.is_none() => Err(CliError::Unban(format!(
            "Unban of {target} failed: the daemon is not running at {addr} and there is no database at `{}`",
            db_path.display()
        ))),
        Ok(answer) => finish_unban(store.as_ref(), cfg, target, asked_at_ms, answer).await,
    };
    if let Some(handle) = store {
        handle.close_async().await?;
    }
    result
}

/// Removes the saved bans on `target` and reports what was lifted and what still applies.
async fn finish_unban(
    store: Option<&SqliteStore>,
    cfg: &HaldirConfig,
    target: UnbanTarget,
    asked_at_ms: u64,
    answer: DaemonAnswer,
) -> Result<UnbanOutput, CliError> {
    let (active, saved, remaining, not_lifted, live) = match answer {
        DaemonAnswer::Lifted { active, saved, remaining, not_lifted } => {
            (active, saved, remaining, not_lifted, true)
        }
        DaemonAnswer::NotRunning { .. } => (0, 0, None, kept_without_daemon(cfg), false),
    };
    let local = match store {
        Some(handle) => unban_saved(handle, target, asked_at_ms).await?,
        None => 0,
    };
    let remaining = match (remaining, store) {
        (Some(known), _) => known,
        (None, Some(handle)) => saved_bans_remaining(handle, cfg, target).await?,
        (None, None) => RemainingBans::default(),
    };
    let storage_removed = local.saturating_add(saved);
    Ok(UnbanOutput {
        status: if active > 0 || storage_removed > 0 { "unbanned" } else { "not_banned" },
        ip: target.to_string(),
        memory_removed: active,
        storage_removed,
        live_daemon_notified: live,
        still_covered_by: remaining.covering.iter().map(ToString::to_string).collect(),
        bans_inside: remaining.inside,
        not_lifted,
    })
}

/// What goes on blocking a target while the daemon is stopped. The unban is saved, and the daemon
/// carries it out there when it starts. An XDP program that it loads itself is gone with it, one
/// that something else has attached goes on.
pub(crate) fn kept_without_daemon(cfg: &HaldirConfig) -> Vec<NotLifted> {
    let enforce = &cfg.enforce;
    let firewall = match enforce.firewall_backend {
        _ if enforce.firewall_dry_run => None,
        FirewallBackend::None => None,
        FirewallBackend::Nftables => Some("firewall_nftables"),
        FirewallBackend::Pf => Some("firewall_pf"),
    };
    let xdp = (enforce.ebpf_enabled && enforce.ebpf_program_path.is_none()).then_some("ebpf_xdp");
    let cloudflare = enforce.cloudflare_list_id.as_ref().map(|_| "cloudflare_waf_list");
    let crowdsec = enforce.crowdsec_lapi_url.as_ref().map(|_| "crowdsec_lapi");
    [firewall, xdp, cloudflare, crowdsec]
        .into_iter()
        .flatten()
        .map(|driver| NotLifted {
            driver: driver.to_owned(),
            reason: "the daemon is not running, it does so when it starts".to_owned(),
        })
        .collect()
}

/// What a daemon started now would still enforce against `target`.
async fn saved_bans_remaining(
    store: &SqliteStore,
    cfg: &HaldirConfig,
    target: UnbanTarget,
) -> Result<RemainingBans, StorageError> {
    let now_ms = now_unix_ms();
    let saved = store.list_active_enforcements_async(now_ms, usize::MAX).await?;
    let table = BanTable::with_max_entries(cfg.allowlist_cidrs.clone(), usize::MAX);
    table.apply_batch(&saved, now_ms);
    Ok(table.remaining_bans(target.network(), now_ms))
}

/// Signature for the request, or the reason why it is sent without one.
fn sign(secret_env: Option<&str>, body: &[u8]) -> (Option<String>, Option<String>) {
    let Some(env_name) = secret_env else {
        return (None, Some("pass --config so the request can be signed".to_owned()));
    };
    match read_env_or_file(env_name) {
        Ok(Some(secret)) => match compute_hmac_sha256_header(secret.as_bytes(), body) {
            Ok(sig) => (Some(sig), None),
            Err(err) => (None, Some(format!("cannot sign with {env_name}: {err}"))),
        },
        Ok(None) => (None, Some(format!("set {env_name} to sign the request"))),
        Err(err) => (None, Some(err.to_string())),
    }
}
