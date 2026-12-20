#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used, clippy::panic))]

//! Opt-in network deception service listeners (Redis RESP, MySQL v10, Elasticsearch HTTP).
//!
//! Seeds deterministic tracked cryptographic canaries into realistic wire-protocol decoys,
//! enforces passive-only output sanitization, and records durable SQLite WAL audit and
//! enforcement rows for cross-IP kill-chain correlation.

mod elastic;
mod mysql;
mod persist;
mod redis;
mod server;

pub use persist::{DecoyCanarySet, ServiceCanaries, register_decoy_canaries};
pub use server::{DecoyDeps, DecoyError, HaldirDecoyServer};
