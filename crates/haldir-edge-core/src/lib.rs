#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used, clippy::panic))]

//! Pure safe Sans-IO Edge orchestration engine backed by `haldir-core`.
//!
//! Keeps 100% of `@haldir/edge` business logic inside the Rust workspace under
//! `unsafe_code = "forbid"` so `crates/haldir-wasm` remains a minimal FFI bridge.

mod config;
mod inspect;
mod types;
mod waf_eval;
mod wp_decoy;

use haldir_core::{
    AdaptiveRateGuard, CanaryEngine, Company, KeyRing, LoginAttemptGuard, ScriptProbeGuard,
};

pub use config::{
    DEFAULT_EDGE_BAN_TTL_SECS, DEFAULT_EDGE_DLP_MAX_BYTES, DEFAULT_EDGE_MAX_TRACKED_IPS,
    EdgeConfig, EdgeError, HARD_MAX_EDGE_DLP_BYTES, HARD_MAX_EDGE_TRACKED_IPS,
};
pub use types::{EdgeBanAction, EdgeDecision, EdgeInspectOutput, EdgeRequest};

use config::ValidatedEdgeConfig;
use inspect::evaluate_edge_request;

/// Stateful, memory-bounded Haldir Edge security engine for serverless isolates and JS runtimes.
pub struct EdgeEngine {
    pub(crate) cfg: ValidatedEdgeConfig,
    pub(crate) company: Company,
    pub(crate) canary_engine: CanaryEngine,
    pub(crate) rate_guard: AdaptiveRateGuard,
    pub(crate) script_probe_guard: ScriptProbeGuard,
    pub(crate) login_guard: LoginAttemptGuard,
}

impl EdgeEngine {
    /// Constructs a validated `EdgeEngine` from JSON configuration (fail-closed on invalid config).
    pub fn new(config_json: &str) -> Result<Self, EdgeError> {
        let cfg = ValidatedEdgeConfig::from_json(config_json)?;
        let company = Company::of(&cfg.node_secret);
        let mut canary_engine =
            CanaryEngine::new(KeyRing::new(1, cfg.canary_secret, Vec::new()), Vec::new());
        canary_engine.set_aws_account(company.account);
        let cap = cfg.raw.max_tracked_ips;
        Ok(Self {
            rate_guard: AdaptiveRateGuard::with_max_tracked_ips(cap),
            script_probe_guard: ScriptProbeGuard::with_max_tracked_ips(cap),
            login_guard: LoginAttemptGuard::with_max_tracked_ips(cap),
            cfg,
            company,
            canary_engine,
        })
    }

    /// Inspects one incoming request serialized as JSON and returns a serialized
    /// [`EdgeInspectOutput`]. Fails open cleanly on malformed input JSON without panicking.
    pub fn inspect_json(&mut self, req_json: &str, now_ms: u64) -> String {
        let out = match serde_json::from_str::<EdgeRequest>(req_json) {
            Ok(req) => evaluate_edge_request(self, &req, now_ms),
            Err(_) => EdgeInspectOutput::fail_open("invalid_input_fail_open"),
        };
        serde_json::to_string(&out)
            .unwrap_or_else(|_| r#"{"decision":"allow","status":200,"headers":[],"body":null,"reason":"serialize_fail_open","banAction":null,"behaviorKvLine":null}"#.to_owned())
    }
}
