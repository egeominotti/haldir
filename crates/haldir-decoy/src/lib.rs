#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used, clippy::panic))]

//! Opt-in network deception service listeners (Redis RESP, MySQL v10, PostgreSQL v3, Elasticsearch HTTP).
//!
//! Seeds deterministic tracked cryptographic canaries into realistic wire-protocol decoys,
//! enforces passive-only output sanitization, and records durable SQLite WAL audit and
//! enforcement rows for cross-IP kill-chain correlation.

mod closing;
#[cfg(test)]
mod clock_1970_tests;
mod elastic;
mod elastic_about;
mod elastic_cat;
mod elastic_data;
mod elastic_facts;
mod elastic_http;
mod elastic_reply;
mod elastic_search;
pub mod fuzz_api;
mod logins;
mod mysql;
mod mysql_catalog;
mod mysql_columns;
mod mysql_errors;
mod mysql_functions;
mod mysql_reply;
mod mysql_show;
mod mysql_status;
mod mysql_wire;
mod persist;
mod postgres;
mod postgres_catalog;
mod postgres_commands;
mod postgres_extended;
mod postgres_facts;
mod postgres_functions;
mod postgres_reply;
mod postgres_users;
mod postgres_wire;
mod record;
mod redis;
mod redis_data;
mod redis_expiry;
mod redis_info;
mod redis_reply;
mod redis_server;
mod redis_store;
mod redis_wire;
mod server;
mod sql_budget;
mod sql_data;
mod sql_functions;
mod sql_parse;
mod sql_run;
mod sql_secrets;
mod sql_table;
mod sql_words;
mod strangers;
mod visit;
mod words;

pub use persist::{DecoyCanarySet, DecoyReloadHandle, ServiceCanaries, register_decoy_canaries};
pub use server::{DecoyDeps, DecoyError, HaldirDecoyServer};
