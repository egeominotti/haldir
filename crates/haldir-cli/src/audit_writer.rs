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
        }))))
    }
}

impl Write for RotatingAuditWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let mut inner = self.0.lock().unwrap_or_else(|e| e.into_inner());
        inner.reconcile_external_state()?;
        if inner.current_bytes > 0
            && inner.current_bytes.saturating_add(buf.len() as u64) > inner.max_bytes
        {
            inner.rotate()?;
        }
        if let Err(err) = inner.file.write_all(buf) {
            if let Ok(meta) = inner.file.metadata() {
                inner.current_bytes = meta.len();
            }
            return Err(err);
        }
        inner.current_bytes = inner.current_bytes.saturating_add(buf.len() as u64);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        let mut inner = self.0.lock().unwrap_or_else(|e| e.into_inner());
        inner.file.flush()
    }
}

impl RotatingAuditInner {
    fn reconcile_external_state(&mut self) -> io::Result<()> {
        match fs::symlink_metadata(&self.path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_file() {
                    return Err(non_regular_audit_error());
                }
                if cfg!(unix) && self.file_id != file_identity(&meta) {
                    self.reopen(false)?;
                    return Ok(());
                }
                let disk_len = meta.len();
                if disk_len < self.current_bytes {
                    self.current_bytes = disk_len;
                }
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                self.reopen(false)?;
            }
            Err(_) => {}
        }
        Ok(())
    }

    fn rotate(&mut self) -> io::Result<()> {
        self.file.flush()?;
        if self.max_backups == 0 {
            self.file.set_len(0)?;
            self.current_bytes = 0;
            return Ok(());
        }
        for dst_idx in (2..=self.max_backups).rev() {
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
        Ok(m) if m.file_type().is_symlink() || !m.is_file() => Err(non_regular_audit_error()),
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
    #[cfg(unix)]
    file.set_permissions(fs::Permissions::from_mode(0o600))?;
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
mod tests {
    use super::*;
    use serde_json::Value;
    use tempfile::tempdir;

    #[test]
    fn rotates_backups_preserves_complete_json_lines_and_enforces_0600() {
        let dir = tempdir().expect("tempdir");
        let path = dir.path().join("nested").join("audit.jsonl");
        let mut writer = RotatingAuditWriter::open(&path, 90, 2).expect("open writer");

        for seq in 0..8u32 {
            let line = format!("{{\"seq\":{seq},\"event_kind\":\"security_audit\"}}\n");
            writer.write_all(line.as_bytes()).expect("write line");
        }
        writer.flush().expect("flush");

        let b1 = backup_path(&path, 1);
        let b2 = backup_path(&path, 2);
        let b3 = backup_path(&path, 3);
        assert!(path.exists(), "active audit file must exist");
        assert!(b1.exists(), "backup .1 must exist");
        assert!(b2.exists(), "backup .2 must exist");
        assert!(!b3.exists(), "backup .3 must be dropped by max_backups=2");

        let mut seen = Vec::new();
        for file_path in [&b2, &b1, &path] {
            #[cfg(unix)]
            {
                let mode = fs::metadata(file_path).expect("meta").permissions().mode() & 0o777;
                assert_eq!(mode, 0o600, "expected 0600 on {}", file_path.display());
            }
            let content = fs::read_to_string(file_path).expect("read file");
            assert!(!content.is_empty());
            for line in content.lines() {
                let parsed: Value = serde_json::from_str(line).expect("complete valid JSON line");
                seen.push(parsed["seq"].as_u64().expect("seq"));
            }
        }
        // Oldest lines dropped, newest retained in strict order with zero split lines.
        assert_eq!(seen.last().copied(), Some(7));
        assert!(seen.windows(2).all(|w| w[1] == w[0] + 1));
        assert!(seen.len() < 8, "oldest records should have been rotated out");
    }

    #[test]
    fn zero_backups_truncates_in_place_and_recovers_after_external_unlink() {
        let dir = tempdir().expect("tempdir");
        let path = dir.path().join("audit.jsonl");
        let mut writer = RotatingAuditWriter::open(&path, 50, 0).expect("open writer");

        writer.write_all(b"{\"seq\":1,\"msg\":\"first-line-padding\"}\n").expect("w1");
        writer.write_all(b"{\"seq\":2,\"msg\":\"second-line-padding\"}\n").expect("w2");
        assert!(!backup_path(&path, 1).exists());
        let after_trunc = fs::read_to_string(&path).expect("read");
        assert_eq!(after_trunc.lines().count(), 1);
        assert_eq!(serde_json::from_str::<Value>(after_trunc.trim()).expect("json")["seq"], 2);

        fs::remove_file(&path).expect("external unlink");
        writer.write_all(b"{\"seq\":3,\"msg\":\"after-unlink\"}\n").expect("w3");
        let recreated = fs::read_to_string(&path).expect("read recreated");
        assert_eq!(serde_json::from_str::<Value>(recreated.trim()).expect("json")["seq"], 3);
        #[cfg(unix)]
        {
            let mode = fs::metadata(&path).expect("meta").permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
    }

    #[cfg(unix)]
    #[test]
    fn refuses_symlink_target_without_touching_permissions_or_contents() {
        let dir = tempdir().expect("tempdir");
        let target = dir.path().join("victim.txt");
        fs::write(&target, b"keep-me\n").expect("write target");
        fs::set_permissions(&target, fs::Permissions::from_mode(0o644)).expect("chmod 0644");
        let link = dir.path().join("audit.jsonl");
        std::os::unix::fs::symlink(&target, &link).expect("create symlink");
        let err = RotatingAuditWriter::open(&link, 1024, 2).err().expect("refuse symlink");
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert_eq!(fs::metadata(&target).expect("meta").permissions().mode() & 0o777, 0o644);
        assert_eq!(fs::read(&target).expect("read"), b"keep-me\n");
    }
}
