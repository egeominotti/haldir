#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used, clippy::panic))]

pub mod migrations;
pub mod store;

pub use migrations::{SCHEMA_VERSION, apply_migrations};
pub use store::{
    DeadLetterRow, DriverRelease, ENTRY_DRIVERS, OutboxRow, OutboxStatus, PruneStats, ReleaseResult,
    SavedRequest, SessionRecord, SqliteStore, StorageError, StoreCounts, TripToSave,
};
