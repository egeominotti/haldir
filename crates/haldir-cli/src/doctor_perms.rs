use std::fs;
use std::path::{Path, PathBuf};

use haldir_core::HaldirConfig;

use crate::doctor_cmd::DoctorCheck;
use crate::doctor_directories::{closed_directory_message, ssh_host_key_paths};
#[cfg(unix)]
use crate::doctor_directories::{discover_target_service_identity, first_closed_directory, has_access_list};
use crate::ops_cmd::{resolve_sqlite_path_for_config, sqlite_path_beside_config};
#[cfg(unix)]
use crate::secrets::{ENV_ML_DSA_SK_FILE, ML_DSA_SK_FILENAME, NODE_KEY_FILENAME};

/// Non-root POSIX service identity resolved from systemd unit / `/etc/passwd` / `/etc/group`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceIdentity {
    pub username: String,
    pub uid: u32,
    pub primary_gid: u32,
    pub supplementary_gids: Vec<u32>,
}

/// Parses `User=<name>` inside the `[Service]` section of a systemd unit file.
pub fn parse_systemd_service_user(unit_text: &str) -> Option<String> {
    let mut in_service = false;
    for raw in unit_text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') { continue; }
        if line.starts_with('[') && line.ends_with(']') {
            in_service = line == "[Service]";
            continue;
        }
        if in_service && let Some(val) = line.strip_prefix("User=") {
            let trimmed = val.trim();
            if !trimmed.is_empty() { return Some(trimmed.to_owned()); }
        }
    }
    None
}

/// Resolves `username` and its primary + supplementary GIDs from `/etc/passwd` & `/etc/group` text.
pub fn resolve_service_identity_from_etc(
    username: &str, passwd_text: &str, group_text: &str,
) -> Option<ServiceIdentity> {
    let target = username.trim();
    if target.is_empty() { return None; }
    let (uid, primary_gid) = passwd_text.lines().find_map(|line| {
        let mut p = line.split(':');
        if p.next()?.trim() != target { return None; }
        let _pw = p.next()?;
        Some((p.next()?.trim().parse::<u32>().ok()?, p.next()?.trim().parse::<u32>().ok()?))
    })?;
    let mut supplementary_gids = Vec::new();
    for line in group_text.lines() {
        let mut p = line.split(':');
        let (Some(_), Some(_), Some(gid_s), Some(members)) = (p.next(), p.next(), p.next(), p.next()) else { continue };
        let Ok(gid) = gid_s.trim().parse::<u32>() else { continue };
        if gid != primary_gid && members.split(',').any(|m| m.trim() == target) && !supplementary_gids.contains(&gid) {
            supplementary_gids.push(gid);
        }
    }
    supplementary_gids.sort_unstable();
    Some(ServiceIdentity { username: target.to_owned(), uid, primary_gid, supplementary_gids })
}

/// Pure POSIX file readability evaluation (`+r`) for `(file_uid, file_gid, file_mode)` against `svc`.
pub fn can_identity_read_file(file_uid: u32, file_gid: u32, file_mode: u32, svc: &ServiceIdentity) -> bool {
    check_posix_perm(file_uid, file_gid, file_mode, svc, 0o400, 0o040, 0o004)
}

/// Pure POSIX directory traversal evaluation (`+x`) against `svc`.
pub fn can_identity_traverse_dir(dir_uid: u32, dir_gid: u32, dir_mode: u32, svc: &ServiceIdentity) -> bool {
    check_posix_perm(dir_uid, dir_gid, dir_mode, svc, 0o100, 0o010, 0o001)
}

fn check_posix_perm(
    uid: u32, gid: u32, mode: u32, svc: &ServiceIdentity, owner_bit: u32, group_bit: u32, other_bit: u32,
) -> bool {
    if svc.uid == 0 { return true; }
    if uid == svc.uid { return (mode & owner_bit) != 0; }
    if gid == svc.primary_gid || svc.supplementary_gids.contains(&gid) { return (mode & group_bit) != 0; }
    (mode & other_bit) != 0
}

/// Evaluates parent directory traversal and file readability for a non-root service user,
/// returning an actionable remediation message when `SIGHUP` reload or startup would hit `EACCES`.
pub fn evaluate_service_file_access(
    label: &str, path: &Path, file_uid: u32, file_gid: u32, file_mode: u32,
    parent: Option<(u32, u32, u32)>, svc: &ServiceIdentity,
) -> Option<String> {
    if let Some((p_uid, p_gid, p_mode)) = parent && !can_identity_traverse_dir(p_uid, p_gid, p_mode, svc) {
        let dir = path.parent().unwrap_or_else(|| Path::new("."));
        return Some(closed_directory_message(label, dir, (p_uid, p_gid, p_mode), svc));
    }
    if !can_identity_read_file(file_uid, file_gid, file_mode, svc) {
        let p = path.display();
        return Some(format!(
            "{label} `{p}` (mode {:04o}, uid={file_uid} gid={file_gid}) is NOT readable by service user `{}` (uid={} gid={}); SIGHUP reload/restart will fail with EACCES — fix: chown root:{} {p} && chmod 0640 {p}",
            file_mode & 0o777, svc.username, svc.uid, svc.primary_gid, svc.username
        ));
    }
    None
}

pub(crate) fn check_key_and_db_permissions(
    cfg_path: &Path, cfg: &HaldirConfig, checks: &mut Vec<DoctorCheck>, healthy: &mut bool,
) {
    let db_path = resolve_sqlite_path_for_config(cfg_path, cfg);
    if let Some(beside) = sqlite_path_beside_config(cfg_path, cfg) {
        checks.push(DoctorCheck { name: "db_path", status: "warn", detail: format!(
            "storage.sqlite_path (`{}`) is relative: this means `{}`, but a daemon that already has a database in its working directory keeps using that one; set an absolute path",
            cfg.storage.sqlite_path, beside.display()
        ) });
    }
    let data_dir = db_path.parent().unwrap_or_else(|| Path::new("."));
    let mut targets = vec![
        data_dir.join("haldir-node.key"),
        data_dir.join("haldir-peer.key"),
        data_dir.join("haldir-mldsa65.sk"),
        db_path.clone(),
        PathBuf::from(format!("{}-wal", db_path.display())),
        PathBuf::from(format!("{}-shm", db_path.display())),
    ];
    if cfg.ssh.enabled {
        for p in ssh_host_key_paths(cfg) {
            if !targets.contains(&p) { targets.push(p); }
        }
    }
    if let Some(k) = cfg.http.peer_tls_key_path.as_deref() { targets.push(PathBuf::from(k)); }
    if let Some(k) = cfg.enforce.peer_client_key_path.as_deref() {
        let p = PathBuf::from(k);
        if !targets.contains(&p) { targets.push(p); }
    }
    let sentinel_key = crate::doctor_sentinel::sentinel_secret_file_path(cfg_path, cfg);
    if let Some(p) = sentinel_key.clone() && !targets.contains(&p) { targets.push(p); }
    let (mut checked, mut warnings) = (0usize, Vec::new());
    for path in &targets {
        let Ok(meta) = fs::symlink_metadata(path) else { continue };
        checked += 1;
        if meta.file_type().is_symlink() {
            warnings.push(format!("{} is a symlink", path.display()));
            continue;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = meta.permissions().mode() & 0o777;
            let is_sentinel = sentinel_key.as_ref().is_some_and(|p| p == path);
            if is_sentinel && (mode & 0o137 != 0) {
                warnings.push(format!("{} has mode {:04o} (recommend 0600 or 0640)", path.display(), mode));
            } else if !is_sentinel && (mode & 0o177 != 0) {
                warnings.push(format!("{} has mode {:04o} (recommend 0600)", path.display(), mode));
            }
        }
    }
    if let Ok(cfg_sym) = fs::symlink_metadata(cfg_path) {
        if cfg_sym.file_type().is_symlink() {
            warnings.push(format!("{} is a symlink", cfg_path.display()));
        } else {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = cfg_sym.permissions().mode() & 0o777;
                if mode & 0o002 != 0 {
                    warnings.push(format!("{} is world-writable ({:04o}; recommend 0640)", cfg_path.display(), mode));
                }
            }
        }
    }
    if checked == 0 && warnings.is_empty() {
        checks.push(DoctorCheck { name: "files", status: "ok", detail: format!("no key/SQLite files present yet in {}", data_dir.display()) });
    } else if warnings.is_empty() {
        checks.push(DoctorCheck { name: "files", status: "ok", detail: format!("{checked} sensitive key/SQLite file(s) symlink-safe & mode-0600") });
    } else {
        checks.push(DoctorCheck { name: "files", status: "warn", detail: warnings.join("; ") });
    }
    check_service_user_readability(cfg_path, &db_path, cfg, checks, healthy);
}

#[cfg(unix)]
fn check_service_user_readability(
    cfg_path: &Path, db_path: &Path, cfg: &HaldirConfig, checks: &mut Vec<DoctorCheck>, healthy: &mut bool,
) {
    use std::os::unix::fs::MetadataExt;
    let Ok(cfg_meta) = fs::metadata(cfg_path) else { return };
    let Some(svc) = discover_target_service_identity(cfg_path, db_path, cfg_meta.uid()) else { return };
    let mut errors = Vec::new();
    let check_path = |label: &str, path: &Path, errors: &mut Vec<String>| {
        let Ok(meta) = fs::metadata(path) else { return };
        if let Some((dir, owner)) = first_closed_directory(path, &svc) {
            errors.push(closed_directory_message(label, &dir, owner, &svc));
        } else if !has_access_list(path)
            && let Some(msg) = evaluate_service_file_access(label, path, meta.uid(), meta.gid(), meta.mode(), None, &svc)
        {
            errors.push(msg);
        }
    };
    check_path("config", cfg_path, &mut errors);
    let secret_var = cfg.canary.secret_env.trim();
    if std::env::var_os(secret_var).is_none() && std::env::var_os(format!("{secret_var}_FILE")).is_none() {
        check_path("node_key", &db_path.with_file_name(NODE_KEY_FILENAME), &mut errors);
    }
    let ml_dsa_sk = std::env::var(ENV_ML_DSA_SK_FILE)
        .ok()
        .map(|s| PathBuf::from(s.trim()))
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| db_path.with_file_name(ML_DSA_SK_FILENAME));
    check_path("ml_dsa_sk", &ml_dsa_sk, &mut errors);
    if cfg.ssh.enabled {
        for key in ssh_host_key_paths(cfg) { check_path("ssh_host_key", &key, &mut errors); }
    }
    for (lbl, opt) in [
        ("tls_cert", cfg.http.tls_cert_path.as_deref()), ("tls_key", cfg.http.tls_key_path.as_deref()),
        ("peer_tls_cert", cfg.http.peer_tls_cert_path.as_deref()), ("peer_tls_key", cfg.http.peer_tls_key_path.as_deref()),
        ("peer_tls_client_ca", cfg.http.peer_tls_client_ca_path.as_deref()), ("peer_ca_cert", cfg.enforce.peer_ca_cert_path.as_deref()),
        ("peer_client_cert", cfg.enforce.peer_client_cert_path.as_deref()), ("peer_client_key", cfg.enforce.peer_client_key_path.as_deref()),
    ] {
        if let Some(p) = opt { check_path(lbl, Path::new(p), &mut errors); }
    }
    if !cfg.enforce.peer_urls.is_empty() || cfg.http.peer_listen_addr.is_some() {
        check_path("peer_secret", &db_path.with_file_name("haldir-peer.key"), &mut errors);
    }
    for pk in &cfg.http.peer_ml_dsa_verify_keys {
        check_path("peer_ml_dsa_verify_key", Path::new(pk), &mut errors);
    }
    if cfg.sentinel.enabled {
        if let Some(sk) = crate::doctor_sentinel::sentinel_secret_file_path(cfg_path, cfg) {
            check_path("sentinel_key", &sk, &mut errors);
        }
        let sock = Path::new(&cfg.sentinel.socket_path);
        if let Ok(meta) = fs::metadata(sock) {
            if let Some((dir, owner)) = first_closed_directory(sock, &svc) {
                errors.push(closed_directory_message("sentinel_socket", &dir, owner, &svc));
            } else if !has_access_list(sock)
                && let Some(msg) = crate::doctor_sentinel::evaluate_service_socket_access(
                    "sentinel_socket", sock, meta.uid(), meta.gid(), meta.mode(), None, &svc,
                )
            {
                errors.push(msg);
            }
        }
    }
    if errors.is_empty() {
        checks.push(DoctorCheck {
            name: "svc_perms", status: "ok",
            detail: format!("config/TLS readable by service user `{}` (uid={} gid={})", svc.username, svc.uid, svc.primary_gid),
        });
    } else {
        *healthy = false;
        checks.push(DoctorCheck { name: "svc_perms", status: "fail", detail: errors.join("; ") });
    }
}

#[cfg(not(unix))]
fn check_service_user_readability(
    _cfg_path: &Path, _db_path: &Path, _cfg: &HaldirConfig, _checks: &mut Vec<DoctorCheck>, _healthy: &mut bool,
) {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::doctor_sentinel::{can_identity_write_file, evaluate_service_socket_access};
    #[test]
    fn sentinel_socket_requires_write_permission_not_read() {
        let svc = ServiceIdentity { username: "haldir".into(), uid: 999, primary_gid: 999, supplementary_gids: vec![] };
        let sock = Path::new("/run/haldir/sentinel.sock");
        assert!(!can_identity_write_file(0, 999, 0o640, &svc) && can_identity_write_file(0, 999, 0o660, &svc) && can_identity_write_file(0, 999, 0o620, &svc));
        assert!(evaluate_service_socket_access("sentinel_socket", sock, 0, 999, 0o640, Some((0, 999, 0o750)), &svc).is_some_and(|m| m.contains("chown haldir:haldir /run/haldir/sentinel.sock && chmod 0660 /run/haldir/sentinel.sock")));
        assert!(evaluate_service_socket_access("sentinel_socket", sock, 0, 999, 0o660, Some((0, 999, 0o750)), &svc).is_none());
        assert!(evaluate_service_socket_access("sentinel_socket", sock, 0, 999, 0o620, Some((0, 999, 0o750)), &svc).is_none());
        assert!(evaluate_service_socket_access("sentinel_socket", sock, 0, 999, 0o660, Some((0, 999, 0o740)), &svc).is_some_and(|m| m.contains("chown haldir:haldir /run/haldir && chmod 0750 /run/haldir")));
    }
}
