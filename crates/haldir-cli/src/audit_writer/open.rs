//! Safe audit file opening (refusing symlinks & non-regular targets without FIFO blocking).

use std::fs::{self, File};
use std::io;
use std::path::Path;

#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, PermissionsExt};

pub(super) type FileIdentity = (u64, u64);

pub(super) struct OpenedAuditFile {
    pub(super) file: File,
    pub(super) len: u64,
    pub(super) id: Option<FileIdentity>,
}

pub(super) fn non_regular_audit_error() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "refusing to write to symlink or non-regular audit file",
    )
}

pub(super) fn ensure_regular_if_exists(path: &Path) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(m) if m.file_type().is_symlink() => Err(non_regular_audit_error()),
        Ok(m) if !m.is_file() => Err(io::Error::other(format!("`{}` is not a file", path.display()))),
        Ok(_) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err),
    }
}

pub(super) fn open_audit_file(path: &Path, truncate_race: bool) -> io::Result<OpenedAuditFile> {
    ensure_regular_if_exists(path)?;
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let file = open_raw_audit_file(path)?;
    let fd_meta = file.metadata()?;
    let path_meta = fs::symlink_metadata(path)?;
    if path_meta.file_type().is_symlink()
        || !path_meta.is_file()
        || !fd_meta.is_file()
        || (cfg!(unix) && file_identity(&fd_meta) != file_identity(&path_meta))
    {
        return Err(non_regular_audit_error());
    }
    #[cfg(target_os = "linux")]
    clear_nonblock(&file)?;
    // Only if it has to be: nobody may do that to an append-only file.
    #[cfg(unix)]
    if fd_meta.permissions().mode() & 0o7777 != 0o600 {
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
    }
    if truncate_race {
        file.set_len(0)?;
    }
    Ok(OpenedAuditFile {
        file,
        len: if truncate_race { 0 } else { fd_meta.len() },
        id: file_identity(&fd_meta),
    })
}

#[cfg(target_os = "linux")]
fn open_raw_audit_file(path: &Path) -> io::Result<File> {
    use rustix::fs::{Mode, OFlags, open};
    use rustix::io::Errno;

    let flags = OFlags::WRONLY
        | OFlags::APPEND
        | OFlags::CREATE
        | OFlags::NOFOLLOW
        | OFlags::NONBLOCK
        | OFlags::CLOEXEC;
    let fd = open(path, flags, Mode::from_raw_mode(0o600)).map_err(|err| match err {
        Errno::LOOP | Errno::NXIO => non_regular_audit_error(),
        other => io::Error::from(other),
    })?;
    Ok(File::from(fd))
}

#[cfg(target_os = "linux")]
fn clear_nonblock(file: &File) -> io::Result<()> {
    use rustix::fs::{OFlags, fcntl_getfl, fcntl_setfl};

    let flags = fcntl_getfl(file).map_err(io::Error::from)?;
    if flags.contains(OFlags::NONBLOCK) {
        fcntl_setfl(file, flags & !OFlags::NONBLOCK).map_err(io::Error::from)?;
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn open_raw_audit_file(path: &Path) -> io::Result<File> {
    let mut opts = fs::OpenOptions::new();
    opts.create(true).write(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path)
}

#[cfg(unix)]
pub(super) fn file_identity(meta: &fs::Metadata) -> Option<FileIdentity> {
    Some((meta.dev(), meta.ino()))
}

#[cfg(not(unix))]
pub(super) fn file_identity(_meta: &fs::Metadata) -> Option<FileIdentity> {
    None
}
