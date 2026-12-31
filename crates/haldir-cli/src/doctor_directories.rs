//! `haldir doctor`: whether the service user gets as far as a file, through every directory above it.

use std::path::{Path, PathBuf};

use haldir_core::HaldirConfig;

use crate::doctor_perms::ServiceIdentity;
#[cfg(unix)]
use crate::doctor_perms::{
    can_identity_traverse_dir, parse_systemd_service_user, resolve_service_identity_from_etc,
};

/// Derives the configured SSH host key path and its ECDSA/RSA siblings (matching `haldir-ssh`).
pub(crate) fn ssh_host_key_paths(cfg: &HaldirConfig) -> Vec<PathBuf> {
    let raw = cfg.ssh.host_key_path.trim();
    if raw.is_empty() {
        return Vec::new();
    }
    let base = PathBuf::from(raw);
    let name = base.file_name().map(|n| n.to_string_lossy()).unwrap_or_default();
    let sibling = |kind: &str| {
        let sib = if name.contains("ed25519") {
            name.replacen("ed25519", kind, 1)
        } else {
            format!("{name}_{kind}")
        };
        base.with_file_name(sib)
    };
    let mut paths = vec![base.clone()];
    for kind in ["ecdsa", "rsa"] {
        let p = sibling(kind);
        if !paths.contains(&p) {
            paths.push(p);
        }
    }
    paths
}

pub(crate) fn closed_directory_message(
    label: &str, dir: &Path, (uid, gid, mode): (u32, u32, u32), svc: &ServiceIdentity,
) -> String {
    let dir = dir.display();
    format!(
        "{label} parent directory `{dir}` (mode {:04o}, uid={uid} gid={gid}) is NOT traversable by service user `{}` (uid={} gid={}); SIGHUP reload/restart will fail with EACCES — fix: chown root:{} {dir} && chmod 0750 {dir}",
        mode & 0o777, svc.username, svc.uid, svc.primary_gid, svc.username
    )
}

/// The topmost directory that `svc` may not pass on the way to `path`, or to the file that `path` links to:
/// certbot keeps `live/` and `archive/` for root, and the directories below them open.
#[cfg(unix)]
pub(crate) fn first_closed_directory(path: &Path, svc: &ServiceIdentity) -> Option<(PathBuf, (u32, u32, u32))> {
    use std::os::unix::fs::MetadataExt;
    let target = std::fs::canonicalize(path).ok();
    [Some(path), target.as_deref()].into_iter().flatten().find_map(|file| {
        let mut above: Vec<&Path> = file.ancestors().skip(1).filter(|dir| !dir.as_os_str().is_empty()).collect();
        above.reverse();
        above.into_iter().find_map(|dir| {
            let meta = std::fs::metadata(dir).ok()?;
            let owner = (meta.uid(), meta.gid(), meta.mode());
            let closed = !can_identity_traverse_dir(owner.0, owner.1, owner.2, svc) && !has_access_list(dir);
            closed.then(|| (dir.to_path_buf(), owner))
        })
    })
}

/// With an access list (`setfacl`) the mode does not tell who may pass or read.
#[cfg(target_os = "linux")]
pub(crate) fn has_access_list(path: &Path) -> bool {
    let mut list = [0_u8; 1_024];
    matches!(
        rustix::fs::getxattr(path, "system.posix_acl_access", &mut list[..]),
        Ok(_) | Err(rustix::io::Errno::RANGE)
    )
}

#[cfg(all(unix, not(target_os = "linux")))]
pub(crate) fn has_access_list(_path: &Path) -> bool { false }

#[cfg(unix)]
pub(crate) fn discover_target_service_identity(
    cfg_path: &Path,
    db_path: &Path,
    cfg_uid: u32,
) -> Option<ServiceIdentity> {
    use std::os::unix::fs::MetadataExt;
    let passwd = std::fs::read_to_string("/etc/passwd").unwrap_or_default();
    let group = std::fs::read_to_string("/etc/group").unwrap_or_default();
    let cfg_str = cfg_path.to_string_lossy();
    let is_sys_cfg = cfg_path == Path::new("/etc/haldir/haldir.toml");
    for unit_path in [
        "/etc/systemd/system/haldir.service",
        "/lib/systemd/system/haldir.service",
        "/usr/lib/systemd/system/haldir.service",
    ] {
        if let Ok(unit) = std::fs::read_to_string(unit_path)
            && (is_sys_cfg || unit.contains(cfg_str.as_ref()))
            && let Some(user) = parse_systemd_service_user(&unit)
            && user != "root"
            && let Some(svc) = resolve_service_identity_from_etc(&user, &passwd, &group)
            && svc.uid != 0
        {
            return Some(svc);
        }
    }
    let db_meta = std::fs::metadata(db_path)
        .ok()
        .or_else(|| db_path.parent().and_then(|p| std::fs::metadata(p).ok()))?;
    let db_uid = db_meta.uid();
    if db_uid == 0 || db_uid == cfg_uid {
        return None;
    }
    passwd
        .lines()
        .find_map(|line| {
            let mut p = line.split(':');
            let name = p.next()?.trim();
            let _pw = p.next()?;
            (p.next()?.trim().parse::<u32>().ok()? == db_uid)
                .then(|| resolve_service_identity_from_etc(name, &passwd, &group))?
        })
        .or_else(|| {
            Some(ServiceIdentity {
                username: format!("uid:{db_uid}"),
                uid: db_uid,
                primary_gid: db_meta.gid(),
                supplementary_gids: Vec::new(),
            })
        })
}

#[cfg(all(test, unix))]
mod tests {
    use std::fs;
    use std::os::unix::fs::{PermissionsExt, symlink};

    use super::*;

    #[test]
    fn a_directory_further_up_that_is_closed_to_the_service_is_found_through_a_link_too() {
        let root = tempfile::tempdir_in("/tmp").expect("dir");
        let mode = |dir: &Path, mode| fs::set_permissions(dir, fs::Permissions::from_mode(mode)).expect("mode");
        mode(root.path(), 0o755);
        let base = root.path().canonicalize().expect("path");
        let (live, archive) = (base.join("live/site"), base.join("archive/site"));
        for dir in [&live, &archive] {
            fs::create_dir_all(dir).expect("dirs");
            mode(dir, 0o755);
            mode(dir.parent().expect("parent"), 0o755);
        }
        fs::write(archive.join("privkey1.pem"), "key").expect("write");
        symlink(archive.join("privkey1.pem"), live.join("privkey.pem")).expect("link");
        let key = live.join("privkey.pem");
        let service = ServiceIdentity { username: "haldir".into(), uid: 987_654, primary_gid: 987_654, supplementary_gids: vec![] };
        let closed = || first_closed_directory(&key, &service).map(|(dir, _)| dir);

        assert_eq!(closed(), None);
        mode(&base.join("archive"), 0o700);
        assert_eq!(closed(), Some(base.join("archive")), "only the file behind the link is out of reach");
        mode(&base.join("live"), 0o700);
        assert_eq!(closed(), Some(base.join("live")));
    }
}
