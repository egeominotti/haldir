//! The database of a daemon that cannot write to it, because the disk is full or read-only. The site
//! behind the daemon has to come up all the same, and with the bans that can still be read.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use rusqlite::{Connection, ErrorCode, OpenFlags};

use super::files::{configure_connection, precreate_private_db_file};
use super::open_existing::schema_version;
use super::{DEFAULT_STORE_QUEUE_CAPACITY, SqliteStore, StorageError, connect, unix_now_ms_i64};
use crate::migrations::{SCHEMA_VERSION, apply_migrations};

const TRY_AGAIN_AFTER: Duration = Duration::from_secs(10);
const REOPEN_PAUSE: Duration = Duration::from_millis(100);
const MAX_REOPEN_ATTEMPTS: usize = 2;

impl SqliteStore {
    /// [`Self::open_with_busy_timeout`] for the daemon. If the database can be read but not written, it
    /// is opened as far as that goes, and the reason is returned as well. Until there is room again,
    /// which is tried every 10 s, writes fail as they do on a disk that fills up later, and no other
    /// process can use the database. One that is damaged or not of Haldir is an error as always.
    pub fn open_to_enforce(
        path: &Path,
        busy_timeout_ms: u64,
    ) -> Result<(Self, Option<StorageError>), StorageError> {
        let (conn, reason) = connect_as_far_as_possible(path, busy_timeout_ms)?;
        let hindered = reason.is_some().then(|| Hindered {
            path: path.to_path_buf(),
            busy_timeout_ms,
            next_try: Instant::now() + TRY_AGAIN_AFTER,
            unavailable_reason: None,
        });
        Ok((Self::start(conn, DEFAULT_STORE_QUEUE_CAPACITY, hindered)?, reason))
    }
}

/// What the writer thread needs to open the database again as usual.
pub(super) struct Hindered {
    path: PathBuf,
    busy_timeout_ms: u64,
    next_try: Instant,
    unavailable_reason: Option<String>,
}

impl Hindered {
    pub(super) fn unavailable_error(&self) -> StorageError {
        StorageError::NotWritable {
            path: self.path.clone(),
            reason: self
                .unavailable_reason
                .clone()
                .unwrap_or_else(|| "database connection temporarily unavailable".to_owned()),
        }
    }
}

/// Opens the database of `conn` again if it is time to, and as usual if there is room by now.
/// Reopen retries are strictly bounded so the writer thread never deadlocks and remains responsive
/// to shutdown even if the database disappears or becomes inaccessible.
pub(super) fn try_again(conn: &mut Option<Connection>, hindered: &mut Option<Hindered>) {
    let Some(place) = hindered.as_mut().filter(|place| Instant::now() >= place.next_try) else {
        return;
    };
    // First, since an exclusive connection keeps everybody else out, this process too.
    drop(conn.take());
    let mut last_err = None;
    for attempt in 0..MAX_REOPEN_ATTEMPTS {
        // Another process may have been faster. It does not keep the database for long.
        match connect_as_far_as_possible(&place.path, place.busy_timeout_ms) {
            Ok((again, reason)) => {
                *conn = Some(again);
                place.next_try = Instant::now() + TRY_AGAIN_AFTER;
                place.unavailable_reason = None;
                if reason.is_none() {
                    *hindered = None;
                }
                return;
            }
            Err(err) => {
                last_err = Some(err.to_string());
                if attempt + 1 < MAX_REOPEN_ATTEMPTS {
                    std::thread::sleep(REOPEN_PAUSE);
                }
            }
        }
    }
    place.next_try = Instant::now() + TRY_AGAIN_AFTER;
    place.unavailable_reason = last_err;
}

/// The best connection there is, and why it is not the usual one.
fn connect_as_far_as_possible(
    path: &Path,
    busy_timeout_ms: u64,
) -> Result<(Connection, Option<StorageError>), StorageError> {
    let mut reason = None;
    for open in [connect, connect_alone, connect_to_read] {
        match open(path, busy_timeout_ms) {
            Ok(conn) => return Ok((conn, reason)),
            Err(err) if cannot_write(&err) => {
                reason.get_or_insert(err);
            }
            Err(err) => return Err(err),
        }
    }
    let reason = reason.map(|err| err.to_string()).unwrap_or_default();
    Err(StorageError::NotWritable { path: path.to_path_buf(), reason })
}

fn cannot_write(err: &StorageError) -> bool {
    use std::io::ErrorKind::{QuotaExceeded, ReadOnlyFilesystem, StorageFull};
    match err {
        StorageError::Io(err) => matches!(err.kind(), StorageFull | ReadOnlyFilesystem | QuotaExceeded),
        StorageError::Sqlite(err) => matches!(
            err.sqlite_error_code(),
            Some(ErrorCode::DiskFull | ErrorCode::SystemIoFailure | ErrorCode::CannotOpen | ErrorCode::ReadOnly)
        ),
        // Older, and there is no room to bring it up to date.
        StorageError::SchemaMismatch { found, expected } => found < expected,
        _ => false,
    }
}

/// Without the `-shm` file, for which a full disk has no room. SQLite then keeps in memory what it has
/// in there, reads the write-ahead log as always, and locks the database for itself.
fn connect_alone(path: &Path, busy_timeout_ms: u64) -> Result<Connection, StorageError> {
    precreate_private_db_file(path)?;
    let mut conn = Connection::open(path)?;
    conn.query_row("PRAGMA locking_mode = EXCLUSIVE", [], |_| Ok(()))?;
    configure_connection(&conn, busy_timeout_ms)?;
    apply_migrations(&mut conn, unix_now_ms_i64())?;
    Ok(conn)
}

/// On a read-only file system, where the database cannot change. SQLite does not look at a write-ahead
/// log there, so bans that a crash has left in it are missing.
fn connect_to_read(path: &Path, _busy_timeout_ms: u64) -> Result<Connection, StorageError> {
    let name = path.to_string_lossy().replace('%', "%25").replace('?', "%3f").replace('#', "%23");
    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_URI | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let conn = Connection::open_with_flags(format!("file:{name}?immutable=1"), flags)?;
    let found = schema_version(&conn)?;
    if found != SCHEMA_VERSION {
        return Err(StorageError::SchemaMismatch { found, expected: SCHEMA_VERSION });
    }
    conn.execute_batch("PRAGMA temp_store = MEMORY;")?;
    Ok(conn)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::msg::{Reply, StoreMsg};
    use crate::store::writer::writer_loop;
    use std::sync::mpsc;

    #[test]
    fn try_again_bounds_retries_marks_unavailable_and_recovers() {
        let dir = tempfile::TempDir::new().expect("tempdir");
        let missing = dir.path().join("nonexistent_dir").join("haldir.sqlite");
        // Pointing at a path whose parent cannot be created fails connect_as_far_as_possible.
        std::fs::write(dir.path().join("nonexistent_dir"), b"blocker").expect("file");
        let mut conn = Some(Connection::open_in_memory().expect("mem"));
        let mut hindered = Some(Hindered {
            path: missing.clone(),
            busy_timeout_ms: 50,
            next_try: Instant::now() - Duration::from_secs(1),
            unavailable_reason: None,
        });

        let started = Instant::now();
        try_again(&mut conn, &mut hindered);
        assert!(started.elapsed() < Duration::from_secs(2), "try_again must bound retries");
        assert!(conn.is_none(), "connection must be marked unavailable");
        let place = hindered.as_ref().expect("stays hindered");
        assert!(place.next_try > Instant::now());
        assert!(matches!(place.unavailable_error(), StorageError::NotWritable { .. }));

        // Restore a valid writable path and advance retry deadline -> recovers cleanly.
        std::fs::remove_file(dir.path().join("nonexistent_dir")).expect("rm blocker");
        hindered.as_mut().expect("hindered").next_try = Instant::now() - Duration::from_secs(1);
        try_again(&mut conn, &mut hindered);
        assert!(conn.is_some(), "recovered connection");
        assert!(hindered.is_none(), "cleared hindered state after writable reopen");
    }

    #[test]
    fn writer_loop_shutdown_skips_try_again_and_unavailable_ops_return_not_writable() {
        let dir = tempfile::TempDir::new().expect("tempdir");
        let blocker = dir.path().join("blocker");
        std::fs::write(&blocker, b"x").expect("blocker");
        let bad_path = blocker.join("haldir.sqlite");

        // 1. Shutdown with overdue Hindered must skip try_again and complete immediately.
        let (tx, rx) = mpsc::sync_channel(8);
        let hindered = Some(Hindered {
            path: bad_path.clone(),
            busy_timeout_ms: 50,
            next_try: Instant::now() - Duration::from_secs(1),
            unavailable_reason: None,
        });
        let conn = Connection::open_in_memory().expect("mem");
        let handle = std::thread::spawn(move || writer_loop(conn, rx, hindered));
        let (rtx, rrx) = mpsc::channel();
        tx.send(StoreMsg::Shutdown { reply: Reply::Sync(rtx) }).expect("send");
        assert!(rrx.recv_timeout(Duration::from_secs(1)).expect("shutdown").is_ok());
        handle.join().expect("join");

        // 2. Normal op fails with NotWritable after bounded reopen, then Shutdown succeeds.
        let (tx, rx) = mpsc::sync_channel(8);
        let hindered = Some(Hindered {
            path: bad_path,
            busy_timeout_ms: 50,
            next_try: Instant::now() - Duration::from_secs(1),
            unavailable_reason: None,
        });
        let conn = Connection::open_in_memory().expect("mem");
        let handle = std::thread::spawn(move || writer_loop(conn, rx, hindered));
        let (ctx, crx) = mpsc::channel();
        tx.send(StoreMsg::CountRows { reply: Reply::Sync(ctx) }).expect("send");
        let res = crx.recv_timeout(Duration::from_secs(2)).expect("count_rows");
        assert!(matches!(res, Err(StorageError::NotWritable { .. })), "got {res:?}");
        let (stx, srx) = mpsc::channel();
        tx.send(StoreMsg::Shutdown { reply: Reply::Sync(stx) }).expect("send shutdown");
        assert!(srx.recv_timeout(Duration::from_secs(1)).expect("shutdown").is_ok());
        handle.join().expect("join");
    }
}
