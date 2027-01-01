use std::path::Path;

use rusqlite::Connection;

use super::StorageError;

pub(super) fn configure_connection(conn: &Connection, busy_timeout_ms: u64) -> Result<(), StorageError> {
    let timeout_ms = busy_timeout_ms.clamp(1, i32::MAX as u64);
    conn.busy_timeout(std::time::Duration::from_millis(timeout_ms))?;
    conn.set_prepared_statement_cache_capacity(64);
    let mode: String = conn.query_row("PRAGMA journal_mode = WAL", [], |row| row.get(0))?;
    if !mode.eq_ignore_ascii_case("wal") && !mode.eq_ignore_ascii_case("memory") {
        return Err(StorageError::UnexpectedJournalMode { actual: mode });
    }
    conn.execute_batch(
        "PRAGMA synchronous = NORMAL;
         PRAGMA foreign_keys = ON;
         PRAGMA temp_store = MEMORY;",
    )?;
    Ok(())
}

fn is_memory_sqlite_path(path: &Path) -> bool {
    let raw = path.to_string_lossy();
    raw.is_empty() || raw == ":memory:" || raw.starts_with("file::memory:")
}

fn symlink_storage_error() -> StorageError {
    StorageError::Io(std::io::Error::new(
        std::io::ErrorKind::InvalidInput,
        "refusing to open symlink or non-regular sqlite path",
    ))
}

pub(super) fn sqlite_sidecar_paths(path: &Path) -> [std::ffi::OsString; 2] {
    ["-wal", "-shm"].map(|s| { let mut p = path.as_os_str().to_os_string(); p.push(s); p })
}

pub(super) fn check_regular_sqlite_path(path: &Path) -> Result<bool, StorageError> {
    match std::fs::symlink_metadata(path) {
        Ok(m) if m.file_type().is_symlink() || !m.is_file() => Err(symlink_storage_error()),
        Ok(_) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(StorageError::Io(e)),
    }
}

pub(super) fn precreate_private_db_file(path: &Path) -> Result<(), StorageError> {
    if is_memory_sqlite_path(path) {
        return Ok(());
    }
    let exists = check_regular_sqlite_path(path)?;
    for sidecar in sqlite_sidecar_paths(path) {
        check_regular_sqlite_path(Path::new(&sidecar))?;
    }
    if exists {
        return Ok(());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        match std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(path) {
            Ok(file) => { give_to_owner_of_directory(&file, path); Ok(()) }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => check_regular_sqlite_path(path).map(|_| ()),
            Err(e) => Err(StorageError::Io(e)),
        }
    }
    #[cfg(not(unix))]
    Ok(())
}

/// A command that root runs may come before the first start of the service, which has a user of its own.
/// SQLite gives the files beside the database the same owner. Where root may not do this, nothing changes.
#[cfg(unix)]
fn give_to_owner_of_directory(file: &std::fs::File, path: &Path) {
    use std::os::unix::fs::{MetadataExt, fchown};
    let dir = path.parent().filter(|dir| !dir.as_os_str().is_empty()).unwrap_or(Path::new("."));
    let (Ok(file_meta), Ok(dir_meta)) = (file.metadata(), std::fs::metadata(dir)) else { return };
    if file_meta.uid() == 0 && dir_meta.uid() != 0 {
        let _ = fchown(file, Some(dir_meta.uid()), Some(dir_meta.gid()));
    }
}

#[cfg(unix)]
pub(super) fn tighten_sqlite_file_permissions(path: &Path) -> Result<(), StorageError> {
    use std::io::ErrorKind::NotFound;
    use std::os::unix::fs::PermissionsExt;

    if is_memory_sqlite_path(path) {
        return Ok(());
    }
    let perms = std::fs::Permissions::from_mode(0o600);
    let [wal, shm] = sqlite_sidecar_paths(path);
    for (is_primary, candidate) in [(true, path), (false, Path::new(&wal)), (false, Path::new(&shm))] {
        let path_meta = match std::fs::symlink_metadata(candidate) {
            Ok(m) => m,
            Err(e) if e.kind() == NotFound => continue,
            Err(e) => return Err(StorageError::Io(e)),
        };
        if path_meta.file_type().is_symlink() || !path_meta.is_file() {
            if is_primary { return Err(symlink_storage_error()); }
            continue;
        }
        // CRITICAL POSIX INVARIANT: never open()+close() an open SQLite DB/WAL/SHM file here;
        // POSIX fcntl(F_SETLK) drops ALL locks on that inode on close(), letting CLI readers
        // unlink -wal/-shm out from under a live daemon. Use chmod(2) only when mode != 0600.
        if path_meta.permissions().mode() & 0o777 != 0o600 {
            match std::fs::set_permissions(candidate, perms.clone()) {
                Ok(()) => {}
                Err(e) if e.kind() == NotFound => continue,
                Err(e) => return Err(StorageError::Io(e)),
            }
        }
    }
    Ok(())
}

#[cfg(not(unix))]
pub(super) fn tighten_sqlite_file_permissions(_path: &Path) -> Result<(), StorageError> {
    Ok(())
}
