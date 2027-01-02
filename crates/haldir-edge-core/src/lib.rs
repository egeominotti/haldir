#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used, clippy::panic))]

//! Pure safe Sans-IO Edge orchestration engine backed by `haldir-core`.
//!
//! Keeps 100% of `@haldir/edge` business logic inside the Rust workspace under
//! `unsafe_code = "forbid"` so `crates/haldir-wasm` remains a minimal FFI bridge.

mod beacon;
mod behavior;
mod config;
mod dlp;
mod inspect;
mod sink_parse;
mod tarpit;
mod types;
mod waf_eval;
mod wp_decoy;

use haldir_core::{
    AdaptiveRateGuard, BehaviorSessionTracker, CanaryEngine, Company, KeyRing, LoginAttemptGuard,
    ScriptProbeGuard,
};

pub use config::{
    DEFAULT_EDGE_BAN_TTL_SECS, DEFAULT_EDGE_DLP_MAX_BYTES, DEFAULT_EDGE_MAX_TRACKED_IPS,
    EdgeConfig, EdgeError, HARD_MAX_EDGE_DLP_BYTES, HARD_MAX_EDGE_TRACKED_IPS,
};
pub use types::{
    EdgeBanAction, EdgeDecision, EdgeHttpResponse, EdgeInspectOutput, EdgeRequest,
};

use behavior::maybe_encode_behavior_kv;
use config::ValidatedEdgeConfig;
use dlp::scan_response_dlp as eval_response_dlp;
use inspect::evaluate_edge_request;
use tarpit::render_tarpit_response;

/// Stateful, memory-bounded Haldir Edge security engine for serverless isolates and JS runtimes.
pub struct EdgeEngine {
    pub(crate) cfg: ValidatedEdgeConfig,
    pub(crate) company: Company,
    pub(crate) canary_engine: CanaryEngine,
    pub(crate) rate_guard: AdaptiveRateGuard,
    pub(crate) script_probe_guard: ScriptProbeGuard,
    pub(crate) login_guard: LoginAttemptGuard,
    pub(crate) behavior_tracker: BehaviorSessionTracker,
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
            behavior_tracker: BehaviorSessionTracker::with_capacity(cap),
            cfg,
            company,
            canary_engine,
        })
    }

    /// Inspects one incoming request serialized as JSON and returns a serialized
    /// [`EdgeInspectOutput`]. Fails open cleanly on malformed input JSON without panicking.
    pub fn inspect_json(&mut self, req_json: &str, now_ms: u64) -> String {
        let out = match serde_json::from_str::<EdgeRequest>(req_json) {
            Ok(req) => {
                let mut out = evaluate_edge_request(self, &req, now_ms);
                out.behavior_kv_line = maybe_encode_behavior_kv(self, &req, &out, now_ms);
                out
            }
            Err(_) => EdgeInspectOutput::fail_open("invalid_input_fail_open"),
        };
        serde_json::to_string(&out)
            .unwrap_or_else(|_| r#"{"decision":"allow","status":200,"headers":[],"body":null,"reason":"serialize_fail_open","banAction":null,"behaviorKvLine":null}"#.to_owned())
    }

    /// Renders a sanitized deception/tarpit/adaptive-sink response for a trapped request.
    pub fn render_tarpit_json(&mut self, req_json: &str, now_ms: u64) -> String {
        let resp = match serde_json::from_str::<EdgeRequest>(req_json) {
            Ok(req) => render_tarpit_response(self, &req, now_ms),
            Err(_) => EdgeHttpResponse {
                status: 200,
                headers: vec![("content-type".to_owned(), "text/html; charset=utf-8".to_owned())],
                body: "<!doctype html><html><body>OK</body></html>\n".to_owned(),
                sink_stage: None,
            },
        };
        serde_json::to_string(&resp)
            .unwrap_or_else(|_| r#"{"status":200,"headers":[],"body":"","sinkStage":null}"#.to_owned())
    }

    /// Scans an upstream response slice for leaked secrets/files (skipping binary MIME types and
    /// strictly capping inspection at `dlpMaxScanBytes`).
    pub fn scan_response_dlp(&self, content_type: &str, body: &[u8]) -> Option<String> {
        eval_response_dlp(self, content_type, body)
    }
}
