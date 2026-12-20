#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used, clippy::panic))]

//! Haldir Clean Architecture composition root wiring all workspace crates into one binary.

pub mod banner;
pub mod canary_cmd;
pub mod cli;
pub mod error;
pub mod init;
pub mod profiles;
pub mod reload;
pub mod report;
pub mod runtime;
mod runtime_wiring;
pub mod secrets;
pub mod telemetry;
pub mod top;

pub use banner::{HALDIR_BANNER, print_banner};
pub use canary_cmd::{GeneratedCanaryOutput, RevokedCanaryOutput, generate_canary, revoke_canary};
pub use cli::{CanaryAction, CanaryKindArg, Cli, Commands, ReportFormatArg, SimModeArg};
pub use error::CliError;
pub use init::{InitSummary, run_init};
pub use reload::{ReloadSummary, run_until_shutdown_with_reload};
pub use runtime::{HaldirRuntime, RuntimeOptions};
pub use runtime_wiring::wait_for_shutdown_signal;
pub use secrets::{LoadedSecrets, load_keyring_for_config, load_secrets_for_config};
pub use telemetry::{build_metrics_renderer, init_tracing};
