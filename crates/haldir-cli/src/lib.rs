#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used, clippy::panic))]

//! Haldir Clean Architecture composition root wiring all workspace crates into one binary.

pub mod audit_writer;
pub mod bait_emit;
pub mod banner;
pub mod canary_cmd;
pub mod canary_plant;
pub mod check_cmd;
pub mod cli;
mod cli_args;
pub mod error;
pub mod init;
pub mod ops_cmd;
mod ops_format;
pub mod profiles;
pub mod reload;
pub mod report;
pub mod runtime;
mod runtime_wiring;
pub mod sandbox;
pub mod secrets;
pub mod telemetry;
pub mod top;
pub mod wp_plugin;

pub use audit_writer::RotatingAuditWriter;
pub use bait_emit::{BaitFormat, emit_bait, render_bait_snippet};
pub use banner::{HALDIR_BANNER, print_banner};
pub use canary_cmd::{
    GeneratedCanaryOutput, ListedCanaryOutput, RevokedCanaryOutput, format_canaries_table,
    generate_canary, list_canaries, list_canaries_at, revoke_canary,
};
pub use canary_plant::{PlantedCanariesOutput, plant_canaries};
pub use check_cmd::{CheckDryRunOutput, format_check_output, run_check_dry_run};
pub use cli::{
    BansAction, CanaryAction, CanaryKindArg, Cli, Commands, ReportFormatArg, SimModeArg,
};
pub use error::CliError;
pub use init::{InitSummary, run_init};
pub use ops_cmd::{
    BanListEntry, BansListOutput, RequeueOutput, TestAlertOutput, UnbanOutput, format_bans_table,
    format_dead_letters_table, list_bans_cmd, list_dead_letters_cmd, requeue_dead_letters_cmd,
    resolve_sqlite_path_for_config, test_alert_cmd, unban_ip_cmd,
};
pub use reload::{ReloadSummary, run_until_shutdown_with_reload};
pub use runtime::{HaldirRuntime, RuntimeOptions};
pub use runtime_wiring::wait_for_shutdown_signal;
pub use sandbox::{
    SandboxOutcome, SandboxPlan, apply_runtime_sandbox, build_sandbox_plan,
    last_sandbox_enforced_gauge,
};
pub use secrets::{LoadedSecrets, load_keyring_for_config, load_secrets_for_config};
pub use telemetry::{build_audit_json_layer, build_metrics_renderer, init_tracing};
pub use wp_plugin::{derive_wp_semantic_token, emit_wp_plugin, render_wp_mu_plugin};
