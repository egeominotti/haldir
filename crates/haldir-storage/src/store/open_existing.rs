use std::path::Path;
use std::time::Duration;

use rusqlite::{Connection, OpenFlags};

use crate::migrations::SCHEMA_VERSION;

use super::files::{
    check_regular_sqlite_path, configure_connection, sqlite_sidecar_paths,
    tighten_sqlite_file_permissions,
};
use super::{DEFAULT_BUSY_TIMEOUT_MS, DEFAULT_STORE_QUEUE_CAPACITY, SqliteStore, StorageError};

impl SqliteStore {
    /// Opens a database that another process owns: never creates the file and never migrates it.
    ///
    /// Fails with [`StorageError::SchemaMismatch`] when the schema is not the one this build uses,
    /// because upgrading it is the daemon's job.
    pub fn open_existing(path: &Path) -> Result<Self, StorageError> {
        if !check_regular_sqlite_path(path)? {
            return Err(StorageError::Io(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "database not found",
            )));
        }
        for sidecar in sqlite_sidecar_paths(path) {
            check_regular_sqlite_path(Path::new(&sidecar))?;
        }
        let flags = OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        let conn = Connection::open_with_flags(path, flags)?;
        conn.busy_timeout(Duration::from_millis(DEFAULT_BUSY_TIMEOUT_MS))?;
        let found = schema_version(&conn)?;
        if found != SCHEMA_VERSION {
            return Err(StorageError::SchemaMismatch { found, expected: SCHEMA_VERSION });
        }
        configure_connection(&conn, DEFAULT_BUSY_TIMEOUT_MS)?;
        tighten_sqlite_file_permissions(path)?;
        Self::start(conn, DEFAULT_STORE_QUEUE_CAPACITY, None)
    }
}

/// Highest applied migration, or `0` when the file holds no Haldir schema.
pub(super) fn schema_version(conn: &Connection) -> Result<u32, StorageError> {
    let known: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'schema_migrations')",
        [],
        |row| row.get(0),
    )?;
    if !known {
        return Ok(0);
    }
    let version: i64 =
        conn.query_row("SELECT COALESCE(MAX(version), 0) FROM schema_migrations", [], |row| row.get(0))?;
    Ok(u32::try_from(version).unwrap_or(u32::MAX))
}
