//! Symlink-safe `0600` regular file opening and rotation path helpers for behavioral KV logs.

use std::fs::{self, File};
use std::io;
use std::path::{Path, PathBuf};

#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, PermissionsExt};

#[cfg(unix)]
pub(crate) type FileIdentity = (u64, u64);
#[cfg(not(unix))]
pub(crate) type FileIdentity = ();

pub(crate) struct OpenedRegularFile {
    pub(crate) file: File,
    pub(crate) len: u64,
    pub(crate) id: Option<FileIdentity>,
}

fn non_regular_error() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "refusing to write behavioral KV log to symlink or non-regular file",
    )
}

fn ensure_regular_if_exists(path: &Path) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(m) if m.file_type().is_symlink() || !m.is_file() => Err(non_regular_error()),
        Ok(_) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err),
    }
}

pub(crate) fn open_regular_file(path: &Path, truncate: bool) -> io::Result<OpenedRegularFile> {
    ensure_regular_if_exists(path)?;
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let file = open_raw_file(path)?;
    let fd_meta = file.metadata()?;
    let path_meta = fs::symlink_metadata(path)?;
    if path_meta.file_type().is_symlink()
        || !path_meta.is_file()
        || !fd_meta.is_file()
        || (cfg!(unix) && file_id(&fd_meta) != file_id(&path_meta))
    {
        return Err(non_regular_error());
    }
    #[cfg(target_os = "linux")]
    clear_nonblock(&file)?;
    #[cfg(unix)]
    if fd_meta.permissions().mode() & 0o7777 != 0o600 {
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
    }
    if truncate {
        file.set_len(0)?;
    }
    Ok(OpenedRegularFile {
        file,
        len: if truncate { 0 } else { fd_meta.len() },
        id: file_id(&fd_meta),
    })
}

#[cfg(target_os = "linux")]
fn open_raw_file(path: &Path) -> io::Result<File> {
    use rustix::fs::{Mode, OFlags, open};
    use rustix::io::Errno;

    let flags = OFlags::WRONLY
        | OFlags::APPEND
        | OFlags::CREATE
        | OFlags::NOFOLLOW
        | OFlags::NONBLOCK
        | OFlags::CLOEXEC;
    let fd = open(path, flags, Mode::from_raw_mode(0o600)).map_err(|err| match err {
        Errno::LOOP | Errno::NXIO => non_regular_error(),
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
fn open_raw_file(path: &Path) -> io::Result<File> {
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
fn file_id(meta: &fs::Metadata) -> Option<FileIdentity> {
    Some((meta.dev(), meta.ino()))
}

#[cfg(not(unix))]
fn file_id(_meta: &fs::Metadata) -> Option<FileIdentity> {
    None
}

pub(crate) fn rename_if_regular(src: &Path, dst: &Path) -> io::Result<bool> {
    ensure_regular_if_exists(src)?;
    ensure_regular_if_exists(dst)?;
    match fs::rename(src, dst) {
        Ok(()) => Ok(true),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(err),
    }
}

pub(crate) fn backup_path(base: &Path, index: usize) -> PathBuf {
    let mut os = base.as_os_str().to_os_string();
    os.push(format!(".{index}"));
    PathBuf::from(os)
}
