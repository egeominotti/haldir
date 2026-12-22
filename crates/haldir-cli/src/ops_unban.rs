use std::fmt;
use std::net::{AddrParseError, IpAddr};
use std::path::Path;
use std::str::FromStr;
use std::time::Duration;

use haldir_core::{HaldirConfig, canonical_ip};
use haldir_enforce::{HEADER_SIGNATURE_256, compute_hmac_sha256_header};
use haldir_storage::{SqliteStore, StorageError};
use ipnet::IpNet;
use serde::Deserialize;

use crate::error::CliError;
use crate::ops_cmd::{UnbanOutput, open_sqlite_if_exists, resolve_sqlite_path_for_config};
use crate::secrets::read_env_or_file;
use crate::top::client::http_post;
use crate::top::discovery::normalize_connect_host;

const UNBAN_TIMEOUT: Duration = Duration::from_secs(2);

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
    Lifted { active: usize, saved: usize },
    /// Nothing listens at this address, so nothing enforces the ban in memory either.
    NotRunning { addr: String },
}

#[derive(Debug, Deserialize)]
struct AdminUnbanResp {
    memory_removed: usize,
    storage_removed: usize,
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
    Ok(DaemonAnswer::Lifted { active: answer.memory_removed, saved: answer.storage_removed })
}

pub(crate) async fn unban_saved(store: &SqliteStore, target: UnbanTarget) -> Result<usize, StorageError> {
    match target {
        UnbanTarget::Ip(ip) => store.unban_ip_async(ip).await,
        UnbanTarget::Cidr(net) => store.unban_cidr_async(net).await,
    }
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

/// Lifts the bans on `target` in the live daemon, then in SQLite WAL. If the daemon refuses or
/// does not answer nothing is removed here; if none is running only the saved bans are.
async fn unban_cmd(
    config_path: &Path,
    cfg: &HaldirConfig,
    target: UnbanTarget,
) -> Result<UnbanOutput, CliError> {
    let db_path = resolve_sqlite_path_for_config(config_path, cfg);
    let store = open_sqlite_if_exists(db_path.clone()).await?;
    let base_url = format!("http://{}", normalize_connect_host(&cfg.http.admin_listen_addr));
    let result = match ask_daemon(&base_url, Some(&cfg.canary.ingest_secret_env), target).await {
        Err(reason) => Err(CliError::Unban(reason)),
        Ok(DaemonAnswer::NotRunning { addr }) if store.is_none() => Err(CliError::Unban(format!(
            "Unban of {target} failed: the daemon is not running at {addr} and there is no database at `{}`",
            db_path.display()
        ))),
        Ok(answer) => {
            let local = match &store {
                Some(handle) => unban_saved(handle, target).await,
                None => Ok(0),
            };
            local.map_err(CliError::from).map(|local| {
                let (active, saved, live) = match answer {
                    DaemonAnswer::Lifted { active, saved } => (active, saved, true),
                    DaemonAnswer::NotRunning { .. } => (0, 0, false),
                };
                UnbanOutput {
                    status: "unbanned",
                    ip: target.to_string(),
                    memory_removed: active,
                    storage_removed: local.saturating_add(saved),
                    live_daemon_notified: live,
                }
            })
        }
    };
    if let Some(handle) = store {
        handle.close_async().await?;
    }
    result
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
