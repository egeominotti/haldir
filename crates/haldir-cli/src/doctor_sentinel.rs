use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[cfg(unix)]
use haldir_core::HEARTBEAT_FRAME_LEN;
use haldir_core::{HaldirConfig, SentinelHeartbeatFrame};

use crate::doctor_cmd::DoctorCheck;
use crate::doctor_perms::{ServiceIdentity, can_identity_traverse_dir};
use crate::ops_cmd::resolve_sqlite_path_for_config;
use crate::secrets::SENTINEL_KEY_FILENAME;
use crate::secrets_sentinel::MIN_SENTINEL_SECRET_BYTES;

const PROBE_TIMEOUT: Duration = Duration::from_secs(2);

enum SecretSource {
    EnvValid(String),
    EnvInvalid(String),
    File(PathBuf),
}

fn resolve_sentinel_secret_source(cfg_path: &Path, cfg: &HaldirConfig) -> SecretSource {
    let var = cfg.sentinel.secret_env.trim();
    if let Ok(val) = env::var(var) {
        let trimmed = val.trim();
        if trimmed.is_empty() {
            return SecretSource::EnvInvalid(format!("environment variable `{var}` is set but empty"));
        }
        if trimmed.len() < MIN_SENTINEL_SECRET_BYTES {
            return SecretSource::EnvInvalid(format!(
                "environment variable `{var}` must contain at least {MIN_SENTINEL_SECRET_BYTES} non-whitespace bytes (found {})",
                trimmed.len()
            ));
        }
        return SecretSource::EnvValid(var.to_owned());
    }

    let file_var = format!("{var}_FILE");
    if let Ok(raw_path) = env::var(&file_var) {
        let trimmed_path = raw_path.trim();
        if trimmed_path.is_empty() {
            return SecretSource::EnvInvalid(format!("environment variable `{file_var}` is empty"));
        }
        return SecretSource::File(PathBuf::from(trimmed_path));
    }

    let db_path = resolve_sqlite_path_for_config(cfg_path, cfg);
    let data_dir = db_path.parent().unwrap_or_else(|| Path::new("."));
    SecretSource::File(data_dir.join(SENTINEL_KEY_FILENAME))
}

/// Resolves the sentinel secret file path that `load_sentinel_secret` will actually read,
/// returning `None` when disabled or when `{secret_env}` (or an empty `{secret_env}_FILE`)
/// short-circuits file lookup.
pub(crate) fn sentinel_secret_file_path(cfg_path: &Path, cfg: &HaldirConfig) -> Option<PathBuf> {
    if !cfg.sentinel.enabled {
        return None;
    }
    match resolve_sentinel_secret_source(cfg_path, cfg) {
        SecretSource::File(path) => Some(path),
        SecretSource::EnvValid(_) | SecretSource::EnvInvalid(_) => None,
    }
}

/// Pure POSIX write-bit check (`+w`) used for `AF_UNIX` `SOCK_STREAM` `connect()` permissions.
pub(crate) fn can_identity_write_file(
    file_uid: u32,
    file_gid: u32,
    file_mode: u32,
    svc: &ServiceIdentity,
) -> bool {
    if svc.uid == 0 {
        return true;
    }
    if file_uid == svc.uid {
        return (file_mode & 0o200) != 0;
    }
    if file_gid == svc.primary_gid || svc.supplementary_gids.contains(&file_gid) {
        return (file_mode & 0o020) != 0;
    }
    (file_mode & 0o002) != 0
}

/// Evaluates ancestor traversal (`+x`) and socket write permission (`+w`) for `connect()`.
pub(crate) fn evaluate_service_socket_access(
    label: &str,
    path: &Path,
    sock_uid: u32,
    sock_gid: u32,
    sock_mode: u32,
    parent: Option<(u32, u32, u32)>,
    svc: &ServiceIdentity,
) -> Option<String> {
    if let Some((p_uid, p_gid, p_mode)) = parent
        && !can_identity_traverse_dir(p_uid, p_gid, p_mode, svc)
    {
        let dir_d = path.parent().unwrap_or_else(|| Path::new(".")).display();
        return Some(format!(
            "{label} parent directory `{dir_d}` (mode {:04o}, uid={p_uid} gid={p_gid}) is NOT traversable by service user `{}` (uid={} gid={}); connect() will fail with EACCES — fix: chown {}:{} {dir_d} && chmod 0750 {dir_d}",
            p_mode & 0o777, svc.username, svc.uid, svc.primary_gid, svc.username, svc.username
        ));
    }
    if !can_identity_write_file(sock_uid, sock_gid, sock_mode, svc) {
        let p = path.display();
        return Some(format!(
            "{label} `{p}` (mode {:04o}, uid={sock_uid} gid={sock_gid}) is NOT writable by service user `{}` (uid={} gid={}); AF_UNIX connect() requires +w — fix: chown {}:{} {p} && chmod 0660 {p}",
            sock_mode & 0o777, svc.username, svc.uid, svc.primary_gid, svc.username, svc.username
        ));
    }
    None
}

/// Checks `[sentinel]` socket reachability (Unix connect + heartbeat echo) and secret health
/// matching `load_sentinel_secret` precedence (`env -> *_FILE -> <data_dir>/haldir-sentinel.key`).
pub(crate) async fn check_sentinel(
    cfg_path: &Path,
    cfg: &HaldirConfig,
    checks: &mut Vec<DoctorCheck>,
    healthy: &mut bool,
) {
    if !cfg.sentinel.enabled {
        return;
    }
    let mut notes = Vec::new();
    let mut status = "ok";

    match probe_sentinel_socket(&cfg.sentinel.socket_path).await {
        Ok(()) => notes.push(format!(
            "socket ok ({}, mode={})",
            cfg.sentinel.socket_path,
            cfg.sentinel.mode.as_str()
        )),
        Err(reason) => {
            status = "warn";
            notes.push(format!(
                "socket unreachable ({}): {reason}; haldir fails open until haldir-sentinel starts",
                cfg.sentinel.socket_path
            ));
        }
    }

    match resolve_sentinel_secret_source(cfg_path, cfg) {
        SecretSource::EnvValid(var) => {
            notes.push(format!("secret provided via env `{var}`"));
        }
        SecretSource::EnvInvalid(msg) => {
            status = "fail";
            *healthy = false;
            notes.push(msg);
        }
        SecretSource::File(key_path) => {
            check_secret_file(&key_path, cfg.sentinel.secret_env.trim(), &mut notes, &mut status, healthy);
        }
    }

    checks.push(DoctorCheck {
        name: "sentinel",
        status,
        detail: notes.join("; "),
    });
}

fn check_secret_file(
    key_path: &Path,
    secret_env: &str,
    notes: &mut Vec<String>,
    status: &mut &'static str,
    healthy: &mut bool,
) {
    let Ok(meta) = fs::symlink_metadata(key_path) else {
        *status = "fail";
        *healthy = false;
        notes.push(format!(
            "missing sentinel secret (checked `{secret_env}`, `{secret_env}_FILE`, and `{}`)",
            key_path.display()
        ));
        return;
    };
    if meta.file_type().is_symlink() {
        *status = "fail";
        *healthy = false;
        notes.push(format!("secret file `{}` is a symlink", key_path.display()));
        return;
    }
    #[cfg(unix)]
    let mode_opt = {
        use std::os::unix::fs::PermissionsExt;
        let mode = meta.permissions().mode() & 0o777;
        if mode & 0o007 != 0 {
            *status = "fail";
            *healthy = false;
            notes.push(format!(
                "secret file `{}` is world-accessible ({mode:04o}; recommend 0600 or 0640)",
                key_path.display()
            ));
        } else if mode & 0o137 != 0 {
            if *status == "ok" {
                *status = "warn";
            }
            notes.push(format!(
                "secret file `{}` has mode {mode:04o} (recommend 0600 or 0640)",
                key_path.display()
            ));
        }
        Some(mode)
    };
    #[cfg(not(unix))]
    let mode_opt: Option<u32> = None;

    match fs::read_to_string(key_path) {
        Ok(raw) => {
            let len = raw.trim().len();
            if len < MIN_SENTINEL_SECRET_BYTES {
                *status = "fail";
                *healthy = false;
                notes.push(format!(
                    "secret file `{}` must contain at least {MIN_SENTINEL_SECRET_BYTES} non-whitespace bytes (found {len})",
                    key_path.display()
                ));
            } else if *status != "fail" {
                match mode_opt {
                    Some(mode) if mode & 0o137 == 0 => {
                        notes.push(format!("secret ok (`{}`, mode {mode:04o})", key_path.display()));
                    }
                    None => notes.push(format!("secret ok (`{}`)", key_path.display())),
                    _ => {}
                }
            }
        }
        Err(err) => {
            *status = "fail";
            *healthy = false;
            notes.push(format!("secret file `{}` unreadable: {err}", key_path.display()));
        }
    }
}

#[cfg(unix)]
async fn probe_sentinel_socket(path: &str) -> Result<(), String> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut stream = tokio::time::timeout(PROBE_TIMEOUT, tokio::net::UnixStream::connect(path))
        .await
        .map_err(|_| "connect timed out".to_owned())?
        .map_err(|err| err.to_string())?;
    let ts_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0);
    let hb = SentinelHeartbeatFrame { ts_ms }.encode();
    tokio::time::timeout(PROBE_TIMEOUT, stream.write_all(&hb))
        .await
        .map_err(|_| "heartbeat write timed out".to_owned())?
        .map_err(|err| err.to_string())?;
    let mut reply = [0u8; HEARTBEAT_FRAME_LEN];
    tokio::time::timeout(PROBE_TIMEOUT, stream.read_exact(&mut reply))
        .await
        .map_err(|_| "heartbeat read timed out".to_owned())?
        .map_err(|err| err.to_string())?;
    SentinelHeartbeatFrame::decode(&reply).map_err(|err| format!("invalid heartbeat reply: {err:?}"))?;
    Ok(())
}

#[cfg(not(unix))]
async fn probe_sentinel_socket(_path: &str) -> Result<(), String> {
    let _ = (PROBE_TIMEOUT, SentinelHeartbeatFrame { ts_ms: 0 }, SystemTime::now().duration_since(UNIX_EPOCH));
    Err("Unix domain sockets are unavailable on this OS".to_owned())
}
