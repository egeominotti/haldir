#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used, clippy::panic))]

//! Stateful post-quantum `russh 0.66` SSH honeypot, copy-on-write VFS persistence,
//! canary-driven enforcement, optional `PROXY protocol v2` preamble decoding, and
//! bulkhead-isolated RFC 4253 slow-banner tarpit.

mod algorithms;
mod auth_policy;
mod canary_scan;
mod closing;
pub mod config;
mod connection;
mod handler;
mod host_key;
mod lateral;
mod logins;
mod persist;
mod proxy_io;
mod server;
mod session_disk;
mod session_limits;
mod shell;
mod shell_parse;
mod shell_stage;
pub mod tarpit;
mod unnamed_client;

pub use algorithms::build_ssh_preferred;
pub use config::{
    SshDeps, SshEnvCanaries, SshError, SshServerConfig, register_ssh_env_canaries,
};
pub use persist::SshReloadHandle;
pub use server::HaldirSshServer;
