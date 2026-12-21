use std::fs;
use std::path::{Path, PathBuf};

use haldir_core::HaldirConfig;

use crate::doctor_cmd::DoctorCheck;
use crate::ops_cmd::resolve_sqlite_path_for_config;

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
        let dir_d = path.parent().unwrap_or_else(|| Path::new(".")).display();
        return Some(format!(
            "{label} parent directory `{dir_d}` (mode {:04o}, uid={p_uid} gid={p_gid}) is NOT traversable by service user `{}` (uid={} gid={}); SIGHUP reload/restart will fail with EACCES — fix: chown root:{} {dir_d} && chmod 0750 {dir_d}",
            p_mode & 0o777, svc.username, svc.uid, svc.primary_gid, svc.username
        ));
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
    let data_dir = db_path.parent().unwrap_or_else(|| Path::new("."));
    let mut targets = vec![
        data_dir.join("haldir-node.key"),
        data_dir.join("haldir-peer.key"),
        data_dir.join("haldir-mldsa65.sk"),
        data_dir.join("ssh_host_ed25519_key"),
        db_path.clone(),
        PathBuf::from(format!("{}-wal", db_path.display())),
        PathBuf::from(format!("{}-shm", db_path.display())),
    ];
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
        let parent = path.parent().filter(|p| !p.as_os_str().is_empty())
            .and_then(|p| fs::metadata(p).ok())
            .map(|m| (m.uid(), m.gid(), m.mode()));
        if let Some(msg) = evaluate_service_file_access(label, path, meta.uid(), meta.gid(), meta.mode(), parent, &svc) {
            errors.push(msg);
        }
    };
    check_path("config", cfg_path, &mut errors);
    for (lbl, opt) in [
        ("tls_cert", cfg.http.tls_cert_path.as_deref()), ("tls_key", cfg.http.tls_key_path.as_deref()),
        ("peer_tls_cert", cfg.http.peer_tls_cert_path.as_deref()), ("peer_tls_key", cfg.http.peer_tls_key_path.as_deref()),
        ("peer_tls_client_ca", cfg.http.peer_tls_client_ca_path.as_deref()), ("peer_ca_cert", cfg.enforce.peer_ca_cert_path.as_deref()),
        ("peer_client_cert", cfg.enforce.peer_client_cert_path.as_deref()), ("peer_client_key", cfg.enforce.peer_client_key_path.as_deref()),
    ] {
        if let Some(p) = opt { check_path(lbl, Path::new(p), &mut errors); }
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
            let parent = sock.parent().filter(|p| !p.as_os_str().is_empty())
                .and_then(|p| fs::metadata(p).ok()).map(|m| (m.uid(), m.gid(), m.mode()));
            if let Some(msg) = crate::doctor_sentinel::evaluate_service_socket_access(
                "sentinel_socket", sock, meta.uid(), meta.gid(), meta.mode(), parent, &svc,
            ) { errors.push(msg); }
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

#[cfg(unix)]
fn discover_target_service_identity(cfg_path: &Path, db_path: &Path, cfg_uid: u32) -> Option<ServiceIdentity> {
    use std::os::unix::fs::MetadataExt;
    let passwd = fs::read_to_string("/etc/passwd").unwrap_or_default();
    let group = fs::read_to_string("/etc/group").unwrap_or_default();
    let cfg_str = cfg_path.to_string_lossy();
    let is_sys_cfg = cfg_path == Path::new("/etc/haldir/haldir.toml");
    for unit_path in [
        "/etc/systemd/system/haldir.service",
        "/lib/systemd/system/haldir.service",
        "/usr/lib/systemd/system/haldir.service",
    ] {
        if let Ok(unit) = fs::read_to_string(unit_path)
            && (is_sys_cfg || unit.contains(cfg_str.as_ref()))
            && let Some(user) = parse_systemd_service_user(&unit)
            && user != "root"
            && let Some(svc) = resolve_service_identity_from_etc(&user, &passwd, &group)
            && svc.uid != 0
        {
            return Some(svc);
        }
    }
    let db_meta = fs::metadata(db_path).ok().or_else(|| db_path.parent().and_then(|p| fs::metadata(p).ok()))?;
    let db_uid = db_meta.uid();
    if db_uid == 0 || db_uid == cfg_uid { return None; }
    passwd.lines().find_map(|line| {
        let mut p = line.split(':');
        let name = p.next()?.trim();
        let _pw = p.next()?;
        (p.next()?.trim().parse::<u32>().ok()? == db_uid)
            .then(|| resolve_service_identity_from_etc(name, &passwd, &group))?
    }).or_else(|| Some(ServiceIdentity {
        username: format!("uid:{db_uid}"), uid: db_uid, primary_gid: db_meta.gid(), supplementary_gids: Vec::new(),
    }))
}

#[cfg(not(unix))]
fn check_service_user_readability(
    _cfg_path: &Path, _db_path: &Path, _cfg: &HaldirConfig, _checks: &mut Vec<DoctorCheck>, _healthy: &mut bool,
) {}

/// Returns `Some(true)` on Linux kernels `>= 5.14` supporting modern Tetragon `matchBinaries`.
pub fn linux_kernel_supports_tetragon_match_binaries(osrelease: &str) -> Option<bool> {
    let mut parts = osrelease.trim().split('.');
    let major: u32 = parts.next()?.parse().ok()?;
    let minor: u32 = parts.next()?.split(|c: char| !c.is_ascii_digit()).next()?.parse().ok()?;
    Some((major, minor) >= (5, 14))
}

pub(crate) fn check_tetragon_kernel_compat(cfg: &HaldirConfig, checks: &mut Vec<DoctorCheck>) {
    #[cfg(target_os = "linux")]
    if cfg.tetragon.enabled
        && let Ok(rel) = fs::read_to_string("/proc/sys/kernel/osrelease")
        && linux_kernel_supports_tetragon_match_binaries(&rel) == Some(false)
    {
        checks.push(DoctorCheck {
            name: "tetragon", status: "warn",
            detail: format!("Linux {} uses legacy bpf_generic_kprobe_v53 where Tetragon matchBinaries may not match; upgrade kernel to 6.1+ for reliable anti-RCE enforcement", rel.trim()),
        });
    }
    #[cfg(not(target_os = "linux"))]
    let _ = (cfg, checks);
}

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
