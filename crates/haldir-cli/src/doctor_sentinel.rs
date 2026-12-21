use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use haldir_core::{HaldirConfig, SentinelHeartbeatFrame};
#[cfg(unix)]
use haldir_core::HEARTBEAT_FRAME_LEN;

use crate::doctor_cmd::DoctorCheck;
use crate::ops_cmd::resolve_sqlite_path_for_config;
use crate::secrets::SENTINEL_KEY_FILENAME;

const PROBE_TIMEOUT: Duration = Duration::from_secs(2);

/// Resolves the sentinel secret file path if configured via `{secret_env}_FILE` or default fallback.
pub(crate) fn sentinel_secret_file_path(cfg_path: &Path, cfg: &HaldirConfig) -> Option<PathBuf> {
    if !cfg.sentinel.enabled {
        return None;
    }
    let file_var = format!("{}_FILE", cfg.sentinel.secret_env.trim());
    if let Ok(raw) = env::var(&file_var) {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            return Some(PathBuf::from(trimmed));
        }
    }
    let db_path = resolve_sqlite_path_for_config(cfg_path, cfg);
    let data_dir = db_path.parent().unwrap_or_else(|| Path::new("."));
    Some(data_dir.join(SENTINEL_KEY_FILENAME))
}

/// Checks `[sentinel]` socket reachability (Unix connect + heartbeat echo) and secret keyfile health.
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

    let env_set = env::var(cfg.sentinel.secret_env.trim())
        .is_ok_and(|v| !v.trim().is_empty());
    if let Some(key_path) = sentinel_secret_file_path(cfg_path, cfg) {
        if let Ok(meta) = fs::symlink_metadata(&key_path) {
            if meta.file_type().is_symlink() {
                status = "fail";
                *healthy = false;
                notes.push(format!("secret file `{}` is a symlink", key_path.display()));
            } else {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let mode = meta.permissions().mode() & 0o777;
                    if mode & 0o007 != 0 {
                        status = "fail";
                        *healthy = false;
                        notes.push(format!(
                            "secret file `{}` is world-accessible ({mode:04o}; recommend 0600 or 0640)",
                            key_path.display()
                        ));
                    } else if mode & 0o137 != 0 {
                        if status == "ok" {
                            status = "warn";
                        }
                        notes.push(format!(
                            "secret file `{}` has mode {mode:04o} (recommend 0600 or 0640)",
                            key_path.display()
                        ));
                    } else {
                        notes.push(format!("secret ok (`{}`, mode {mode:04o})", key_path.display()));
                    }
                }
                #[cfg(not(unix))]
                notes.push(format!("secret file present (`{}`)", key_path.display()));
            }
        } else if env_set {
            notes.push(format!("secret provided via env `{}`", cfg.sentinel.secret_env));
        } else {
            status = "fail";
            *healthy = false;
            notes.push(format!(
                "missing sentinel secret (checked `{}`, `{}_FILE`, and `{}`)",
                cfg.sentinel.secret_env,
                cfg.sentinel.secret_env,
                key_path.display()
            ));
        }
    }

    checks.push(DoctorCheck {
        name: "sentinel",
        status,
        detail: notes.join("; "),
    });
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
