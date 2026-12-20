#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used, clippy::panic))]

pub mod migrations;
pub mod store;

pub use migrations::{SCHEMA_VERSION, apply_migrations};
pub use store::{
    DeadLetterRow, OutboxRow, OutboxStatus, PruneStats, SessionRecord, SqliteStore, StorageError,
    StoreCounts,
};
