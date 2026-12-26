#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used, clippy::panic))]

//! Dual-mode HTTP/API/MCP surface, universal `/_haldir/check` sidecar endpoint,
//! `PROXY protocol v2` listener support, VLM visual-perceptual SVG cognitive traps,
//! and bulkhead-isolated cognitive tarpit streaming.

mod admin_guard;
pub mod admin_ops;
mod audit_log;
pub mod auth_check;
pub mod camouflage_probe;
mod conn;
mod context;
mod decisions;
pub mod discovery_bait;
mod header_text;
mod http3;
mod http_guards;
pub mod ingest;
mod inline_permit;
pub mod inline_proxy;
mod internal_api_bait;
pub mod listener;
mod llm_tarpit;
mod login_attempts;
pub mod mcp;
mod mcp_rpc;
mod nat_escalation;
mod peer_auth;
mod peer_guard;
mod peer_mesh;
mod peer_sync;
pub mod peer_tls_verify;
mod persist;
mod proxy_headers;
mod proxy_io;
pub mod recon_bait;
pub mod reload;
mod response_dlp;
mod sentinel_apply;
pub mod sentinel_client;
mod sentinel_hook;
mod sentinel_io;
pub mod standalone;
pub mod state;
pub mod stealth_bait;
pub mod tarpit_sink;
mod tarpit_sink_parse;
pub mod tarpit_stream;
mod tls;
mod unban;
mod upload_progress;
mod vlm_svg;
pub mod vlm_traps;
pub mod waf_bridge;
mod waf_enforce;
mod waf_log;
mod ws_proxy;
pub mod zero_rule_waf;

pub use internal_api_bait::is_wp_users_enum_request;
pub use listener::HaldirHttpServer;
pub use mcp::MCP_BAIT_TOOLS;
pub use peer_tls_verify::{inspect_pem_cert_serial_and_days, parse_x509_serial_and_not_after_unix};
pub use reload::{HttpReloadHandle, ReloadDiff};
pub use sentinel_client::{SentinelHandle, VerdictHandler, run_sentinel_bridge, spawn_sentinel_bridge};
pub use standalone::register_standalone_env_canary;
pub use state::{HttpDeps, HttpError, HttpServerConfig, MetricsRenderer, PeerInfo};
