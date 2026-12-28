//! File writes of `haldir peer apply` and `peer revoke`, which mostly run as root for a daemon that
//! runs as another user.

use std::fs::{self, File, Metadata};
use std::io::{ErrorKind, Write as _};
use std::path::{Path, PathBuf};

use tempfile::TempPath;

use crate::error::CliError;

/// User and group id.
pub(crate) type Owner = (u32, u32);

/// A complete file beside its target. It is removed again unless it is committed.
pub(crate) struct StagedFile {
    tmp: TempPath,
    target: PathBuf,
}

impl StagedFile {
    /// Puts the file in the place of its target in one step.
    pub(crate) fn commit(self) -> Result<(), CliError> {
        self.tmp.persist(&self.target).map_err(|err| CliError::io(&self.target, err.error))
    }
}

/// Writes `bytes` beside `target`. The file belongs to `owner`, or else to the owner of the file that
/// it replaces.
pub(crate) fn stage_file(target: &Path, bytes: &[u8], mode: u32, owner: Option<Owner>) -> Result<StagedFile, CliError> {
    let replaced = existing_target(target)?;
    let dir = target.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(dir).map_err(|err| CliError::io(dir, err))?;
    let mut tmp = tempfile::Builder::new()
        .prefix(".haldir.")
        .suffix(".tmp")
        .tempfile_in(dir)
        .map_err(|err| CliError::io(dir, err))?;
    set_owner_and_mode(tmp.as_file(), target, mode, owner, replaced.as_ref())?;
    tmp.write_all(bytes)
        .and_then(|()| tmp.as_file().sync_all())
        .map_err(|err| CliError::io(tmp.path(), err))?;
    Ok(StagedFile { tmp: tmp.into_temp_path(), target: target.to_owned() })
}

/// Works on the open file: its name is in a directory of the service user, who could exchange it.
#[cfg(unix)]
fn set_owner_and_mode(
    file: &File, target: &Path, mode: u32, owner: Option<Owner>, replaced: Option<&Metadata>,
) -> Result<(), CliError> {
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _, fchown};
    if let Some((uid, gid)) = owner.or_else(|| replaced.map(|meta| (meta.uid(), meta.gid())))
        && let Err(err) = fchown(file, Some(uid), Some(gid))
        // Only root can give files away. Anybody else sets up a daemon of their own.
        && owner.is_some()
        && uid != 0
        && file.metadata().is_ok_and(|meta| meta.uid() == 0)
    {
        return Err(CliError::Config(format!(
            "cannot give `{}` to uid {uid}, who owns the database and could not read it otherwise: {err}",
            target.display()
        )));
    }
    file.set_permissions(fs::Permissions::from_mode(mode)).map_err(|err| CliError::io(target, err))
}

#[cfg(not(unix))]
fn set_owner_and_mode(
    _file: &File, _target: &Path, _mode: u32, _owner: Option<Owner>, _replaced: Option<&Metadata>,
) -> Result<(), CliError> {
    Ok(())
}

/// Metadata of the file that a write to `target` replaces, refusing what a file cannot replace: a
/// symlink, a directory, or a path that leads through something else than directories.
pub(crate) fn existing_target(target: &Path) -> Result<Option<Metadata>, CliError> {
    match fs::symlink_metadata(target) {
        Ok(meta) if meta.file_type().is_symlink() => {
            Err(CliError::Config(format!("refusing to write through symlink `{}`", target.display())))
        }
        Ok(meta) if meta.is_dir() => {
            Err(CliError::Config(format!("cannot write `{}`: it is a directory", target.display())))
        }
        Ok(meta) => Ok(Some(meta)),
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(None),
        Err(err) => Err(CliError::io(target, err)),
    }
}

pub(crate) fn existing_file_mode(path: &Path) -> Option<u32> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::metadata(path).ok().map(|m| m.permissions().mode() & 0o777)
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        None
    }
}

/// The user that the daemon runs as: the owner of its database or, before the first start, of the
/// directory for it.
pub(crate) fn database_owner(db_path: &Path) -> Option<Owner> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        let meta = fs::metadata(db_path).or_else(|_| fs::metadata(db_path.parent().unwrap_or(db_path)));
        meta.ok().map(|m| (m.uid(), m.gid()))
    }
    #[cfg(not(unix))]
    {
        let _ = db_path;
        None
    }
}

/// Creates `dir` so that the daemon can enter it, whatever the umask of the operator. The keys in it
/// have mode `0600`. An existing directory stays as it is.
pub(crate) fn create_public_dir(dir: &Path) -> Result<(), CliError> {
    if dir.exists() { return Ok(()); }
    fs::create_dir_all(dir).map_err(|err| CliError::io(dir, err))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o755)).map_err(|err| CliError::io(dir, err))?;
    }
    Ok(())
}
