//! `haldir doctor`: whether the service user gets as far as a file, through every directory above it.

use std::path::Path;
#[cfg(unix)]
use std::path::PathBuf;

use crate::doctor_perms::ServiceIdentity;
#[cfg(unix)]
use crate::doctor_perms::can_identity_traverse_dir;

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

/// With an access list (`setfacl`) the mode does not tell who may pass.
#[cfg(target_os = "linux")]
fn has_access_list(dir: &Path) -> bool {
    let mut list = [0_u8; 1_024];
    matches!(
        rustix::fs::getxattr(dir, "system.posix_acl_access", &mut list[..]),
        Ok(_) | Err(rustix::io::Errno::RANGE)
    )
}

#[cfg(all(unix, not(target_os = "linux")))]
fn has_access_list(_dir: &Path) -> bool { false }

#[cfg(all(test, unix))]
mod tests {
    use std::fs;
    use std::os::unix::fs::{PermissionsExt, symlink};

    use super::*;

    #[test]
    fn a_directory_further_up_that_is_closed_to_the_service_is_found_through_a_link_too() {
        let root = tempfile::tempdir().expect("dir");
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
