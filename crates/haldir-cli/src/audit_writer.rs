use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};

/// Thread-safe, size-rotating `0600` NDJSON audit log writer.
///
/// Rotates BEFORE writing a complete JSON event whenever appending it would exceed
/// `max_bytes` on a non-empty file, ensuring a JSON line is never split mid-record.
///
/// A file that cannot be renamed, such as a mount of a single file, does not end the log: it goes
/// on in the same file. This and lost events are reported once per file on stderr.
#[derive(Clone)]
pub struct RotatingAuditWriter(Arc<Mutex<RotatingAuditInner>>);

type FileIdentity = (u64, u64);

struct OpenedAuditFile {
    file: File,
    len: u64,
    id: Option<FileIdentity>,
}

struct RotatingAuditInner {
    path: PathBuf,
    file: File,
    current_bytes: u64,
    max_bytes: u64,
    max_backups: usize,
    file_id: Option<FileIdentity>,
    /// What was already said about the current file.
    said_not_replaced: bool,
    said_events_missing: bool,
}

impl RotatingAuditWriter {
    /// Opens or creates `path` with mode `0600` (on Unix), creating parent directories as needed.
    pub fn open(
        path: impl AsRef<Path>,
        max_bytes: u64,
        max_backups: usize,
    ) -> io::Result<Self> {
        if max_bytes == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "audit_max_bytes must be > 0",
            ));
        }
        let path = path.as_ref().to_path_buf();
        let opened = open_audit_file(&path, false)?;
        Ok(Self(Arc::new(Mutex::new(RotatingAuditInner {
            path,
            file: opened.file,
            current_bytes: opened.len,
            max_bytes,
            max_backups,
            file_id: opened.id,
            said_not_replaced: false,
            said_events_missing: false,
        }))))
    }
}

impl Write for RotatingAuditWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let mut inner = self.0.lock().unwrap_or_else(|e| e.into_inner());
        // The error itself goes nowhere: `tracing_subscriber` drops it.
        inner.append(buf).inspect_err(|err| inner.events_missing(err))?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        let mut inner = self.0.lock().unwrap_or_else(|e| e.into_inner());
        inner.file.flush()
    }
}

impl RotatingAuditInner {
    fn append(&mut self, buf: &[u8]) -> io::Result<()> {
        self.reconcile_external_state()?;
        self.make_room(buf.len() as u64)?;
        let mut rest = buf;
        while !rest.is_empty() {
            let err = match self.file.write(rest) {
                Ok(0) => io::ErrorKind::WriteZero.into(),
                Ok(written) => {
                    rest = rest.get(written..).unwrap_or_default();
                    continue;
                }
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(err) => err,
            };
            self.take_back(buf.len() - rest.len());
            return Err(err);
        }
        self.current_bytes = self.current_bytes.saturating_add(buf.len() as u64);
        Ok(())
    }

    /// Removes the beginning of an event that did not fit on the disk: the next one would be glued to it.
    fn take_back(&mut self, written: usize) {
        let Ok(meta) = self.file.metadata() else { return };
        let before = meta.len().saturating_sub(written as u64);
        self.current_bytes = if written > 0 && self.file.set_len(before).is_ok() { before } else { meta.len() };
    }

    fn reconcile_external_state(&mut self) -> io::Result<()> {
        match fs::symlink_metadata(&self.path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_file() {
                    return Err(non_regular_audit_error());
                }
                if cfg!(unix) && self.file_id != file_identity(&meta) {
                    return self.follow_path();
                }
                let disk_len = meta.len();
                if disk_len < self.current_bytes {
                    self.current_bytes = disk_len;
                }
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => return self.follow_path(),
            Err(_) => {}
        }
        Ok(())
    }

    /// Opens the file that is at the path now. While that is not possible, for example because
    /// logrotate has not created the new one yet, the log goes on in the file that is open.
    fn follow_path(&mut self) -> io::Result<()> {
        match self.reopen(false) {
            Err(err) if err.kind() != io::ErrorKind::InvalidInput => {
                self.not_replaced(&err);
                Ok(())
            }
            opened_or_refused => opened_or_refused,
        }
    }

    /// Rotates if the next `incoming` bytes are too many. If that fails, the log goes on in the
    /// same file until it has the size that all files together may have, and then starts it anew.
    fn make_room(&mut self, incoming: u64) -> io::Result<()> {
        let after = self.current_bytes.saturating_add(incoming);
        if self.current_bytes == 0 || after <= self.max_bytes {
            return Ok(());
        }
        let Err(err) = self.rotate() else { return Ok(()) };
        if err.kind() == io::ErrorKind::InvalidInput {
            return Err(err); // A symlink in place of a backup is refused like one in place of the log.
        }
        self.not_replaced(&err);
        if after > self.max_total_bytes() {
            self.file.set_len(0)?;
            self.current_bytes = 0;
        }
        Ok(())
    }

    fn max_total_bytes(&self) -> u64 {
        self.max_bytes.saturating_mul((self.max_backups as u64).saturating_add(1))
    }

    fn not_replaced(&mut self, err: &io::Error) {
        if !std::mem::replace(&mut self.said_not_replaced, true) {
            let limit = self.max_total_bytes();
            self.warn(&format!("cannot be rotated or opened again ({err}): the file that is open is used up to {limit} bytes and then emptied"));
        }
    }

    fn events_missing(&mut self, err: &io::Error) {
        if !std::mem::replace(&mut self.said_events_missing, true) {
            self.warn(&format!("does not take events, they are missing from it: {err}"));
        }
    }

    /// Not through `tracing`, which calls this. The thread waits for stderr in place of the log.
    fn warn(&self, trouble: &str) {
        let line = format!("warning: audit log `{}` {trouble}\n", self.path.display());
        let _ = std::thread::Builder::new().spawn(move || io::stderr().write_all(line.as_bytes()));
    }

    fn rotate(&mut self) -> io::Result<()> {
        self.file.flush()?;
        if self.max_backups == 0 {
            self.file.set_len(0)?;
            self.current_bytes = 0;
            return Ok(());
        }
        // Only up to the first free name, or every try that fails would drop one more backup.
        let is_free = |&idx: &usize| {
            fs::symlink_metadata(backup_path(&self.path, idx))
                .is_err_and(|err| err.kind() == io::ErrorKind::NotFound)
        };
        let last = (1..self.max_backups).find(is_free).unwrap_or(self.max_backups);
        for dst_idx in (2..=last).rev() {
            let src = backup_path(&self.path, dst_idx.saturating_sub(1));
            let dst = backup_path(&self.path, dst_idx);
            rename_if_exists(&src, &dst)?;
        }
        rename_if_exists(&self.path, &backup_path(&self.path, 1))?;
        self.reopen(true)
    }

    fn reopen(&mut self, truncate_race: bool) -> io::Result<()> {
        let opened = open_audit_file(&self.path, truncate_race)?;
        self.file = opened.file;
        self.current_bytes = opened.len;
        self.file_id = opened.id;
        self.said_not_replaced = false;
        self.said_events_missing = false;
        Ok(())
    }
}

fn non_regular_audit_error() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "refusing to write to symlink or non-regular audit file",
    )
}

fn ensure_regular_if_exists(path: &Path) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(m) if m.file_type().is_symlink() => Err(non_regular_audit_error()),
        Ok(m) if !m.is_file() => Err(io::Error::other(format!("`{}` is not a file", path.display()))),
        Ok(_) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err),
    }
}

fn open_audit_file(path: &Path, truncate_race: bool) -> io::Result<OpenedAuditFile> {
    ensure_regular_if_exists(path)?;
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let mut opts = OpenOptions::new();
    opts.create(true).write(true).append(true);
    #[cfg(unix)]
    opts.mode(0o600);
    let file = opts.open(path)?;
    let fd_meta = file.metadata()?;
    let path_meta = fs::symlink_metadata(path)?;
    if path_meta.file_type().is_symlink()
        || !path_meta.is_file()
        || !fd_meta.is_file()
        || (cfg!(unix) && file_identity(&fd_meta) != file_identity(&path_meta))
    {
        return Err(non_regular_audit_error());
    }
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

fn rename_if_exists(src: &Path, dst: &Path) -> io::Result<()> {
    ensure_regular_if_exists(src)?;
    ensure_regular_if_exists(dst)?;
    match fs::rename(src, dst) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err),
    }
}

fn backup_path(base: &Path, index: usize) -> PathBuf {
    let mut os = base.as_os_str().to_os_string();
    os.push(format!(".{index}"));
    PathBuf::from(os)
}

#[cfg(unix)]
fn file_identity(meta: &fs::Metadata) -> Option<FileIdentity> {
    Some((meta.dev(), meta.ino()))
}

#[cfg(not(unix))]
fn file_identity(_meta: &fs::Metadata) -> Option<FileIdentity> {
    None
}

#[cfg(test)]
mod tests;
