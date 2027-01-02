#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used, clippy::panic))]

//! Haldir Clean Architecture composition root wiring all workspace crates into one binary.

mod admin_auth;
pub mod audit_writer;
pub mod bait_emit;
pub mod banner;
pub mod canary_cmd;
pub mod canary_plant;
pub mod check_cmd;
pub mod cli;
mod cli_args;
pub mod config_lookup;
pub mod doctor_cmd;
mod doctor_directories;
mod doctor_peers;
mod site_certificate;
mod doctor_perms;
mod doctor_sentinel;
mod doctor_firewall;
mod doctor_kernel;
pub mod doctor_tetragon;
pub mod error;
pub mod init;
mod init_render;
mod log_queue;
pub mod mcp_cmd;
pub mod memory_limit;
pub mod metrics_persist;
pub mod ops_cidr;
pub mod ops_cmd;
pub mod ops_dispatch;
mod ops_format;
pub mod ops_hard_benign;
mod ops_unban;
mod peer_asn1;
pub mod peer_anti_entropy;
pub mod peer_apply;
pub mod peer_bundle;
mod peer_cli_args;
mod peer_dispatch;
mod peer_files;
pub mod peer_pki;
pub mod peer_revoke;
pub mod peer_status_cmd;
mod peer_toml_patch;
mod peer_unsaved;
mod planted_files;
pub mod planted_keys;
pub mod profiles;
mod rehydrate;
pub mod reload;
pub mod reload_cmd;
pub mod report;
pub mod runtime;
mod runtime_background;
mod runtime_shutdown;
mod runtime_wiring;
pub mod sandbox;
pub mod sandbox_exec;
mod sandbox_landlock;
pub mod secrets;
mod secrets_sentinel;
mod shadow_bans;
mod signals;
pub mod stack_detect;
pub mod status_reload_cmd;
pub mod stdout;
pub mod telemetry;
pub mod tetragon_detect;
pub mod tetragon_policy;
pub mod top;
pub mod update_cmd;
mod update_http;
mod update_install;
pub mod watch_cmd;
mod watch_detect;
mod watch_tail;
mod watchdog;
mod update_systemd;
pub mod wp_plugin;

pub use audit_writer::RotatingAuditWriter;
pub use bait_emit::{BaitFormat, emit_bait, render_bait_snippet};
pub use banner::{HALDIR_BANNER, print_banner};
pub use canary_cmd::{
    GeneratedCanaryOutput, ListedCanaryOutput, RevokedCanaryOutput, format_canaries_table,
    generate_canary, list_canaries, list_canaries_at, revoke_canary,
};
pub use canary_plant::{PlantedCanariesOutput, plant_canaries};
pub use check_cmd::{
    CheckDryRunOutput, format_check_output, run_check_dry_run, run_check_dry_run_full,
    run_check_dry_run_with_body,
};
pub use cli::{
    BansAction, CanaryAction, CanaryKindArg, Cli, Commands, PeerAction, ReportFormatArg,
    SandboxArgs, SimModeArg, TetragonAction, VerifyBundleArgs,
};
pub use doctor_cmd::{DoctorCheck, DoctorReport, format_doctor_report, run_doctor};
pub use error::CliError;
pub use init::{InitSummary, run_init, run_init_auto};
pub use mcp_cmd::{McpArgs, McpServerOptions, run_mcp_cli, run_mcp_stdio};
pub use ops_cidr::{ClusterUnbanOutput, allowlisted_inside_notice, ban_cidr_cmd, unban_target_cluster_cmd, unban_target_cmd};
pub use ops_cmd::{
    BanListEntry, BansListOutput, RequeueOutput, TestAlertOutput, UnbanOutput, format_bans_table,
    format_dead_letters_table, list_bans_cmd, list_dead_letters_cmd, requeue_dead_letters_cmd,
    resolve_sqlite_path_for_config, test_alert_cmd,
};
pub use ops_unban::{UnbanTarget, unban_cidr_cmd, unban_ip_cmd};
pub use peer_anti_entropy::{
    AntiEntropyPassStats, build_peer_mesh_client_for_config, run_anti_entropy_once,
};
pub use peer_apply::{PeerApplyOptions, PeerApplyOutput, run_peer_apply};
pub use peer_bundle::{
    MESH_TOKEN_PREFIX, PeerEnrollBundle, PeerMlDsaKeyEntry, PeerPackOptions, PeerPackOutput,
    decode_enroll_token, encode_enroll_token, render_stealth_nftables, run_peer_pack,
};
pub use peer_pki::{
    IssuedPeerNode, PeerInitTlsOptions, PeerInitTlsOutput, PeerIssueCertOptions, PeerNodeSpec,
    parse_node_spec, run_peer_init_tls, run_peer_issue_cert,
};
pub use peer_revoke::{PeerRevokeOptions, PeerRevokeOutput, run_peer_revoke};
pub use peer_unsaved::AntiEntropyMemory;
pub use peer_status_cmd::{
    PeerFleetStatusOutput, PeerStatusEntry, format_peer_status_table, run_peer_status,
};
pub use reload::ReloadSummary;
pub use reload_cmd::{ReloadCmdOutput, format_reload_output, run_reload_cmd};
pub use runtime::{HaldirRuntime, RuntimeOptions};
pub use runtime_wiring::wait_for_shutdown_signal;
pub use sandbox::{
    SandboxOutcome, SandboxPlan, apply_runtime_sandbox, build_sandbox_plan,
    last_sandbox_enforced_gauge,
};
pub use sandbox_exec::{
    BackendSandboxOptions, BackendSandboxPlan, build_backend_sandbox_plan, exec_backend_sandbox,
    format_backend_sandbox_plan,
};
pub use stack_detect::{DetectedProxy, StackDiscovery, discover_host_stack};
pub use tetragon_detect::{
    DetectedRuntimeBinaries, detect_runtime_binaries, expand_java_spawn_helpers,
};
pub use tetragon_policy::{
    AntiRcePolicyOptions, TetragonPolicyMode, emit_anti_rce_policy, render_anti_rce_policy,
    render_anti_rce_policy_with_unprivileged,
};
pub use signals::{ReloadSignal, run_until_shutdown_with_reload};
pub use secrets::{LoadedSecrets, load_keyring_for_config, load_secrets_for_config};
pub use status_reload_cmd::{StatusOutput, format_status_output, run_status};
pub use telemetry::{LogOutput, build_metrics_renderer, init_tracing};
pub use update_cmd::{LibcArg, UpdateOptions, UpdateOutput, format_update_output, run_update};
pub use watch_cmd::{WatchArgs, WatchFormatArg, WatchSummary, run_watch, run_watch_with_config};
pub use watchdog::Watchdog;
pub use wp_plugin::{derive_wp_semantic_token, emit_wp_plugin, render_wp_mu_plugin};
