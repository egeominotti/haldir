//! Pure Sans-IO Edge AI behavioral verdict validation and re-exported sidecar wire/feature types.

#[cfg(kani)]
mod kani_proofs;
mod verdict;

pub use haldir_sentinel_proto::{arch, features, hmdl_format, window_ring, wire};
pub use haldir_sentinel_proto::features::{
    BEACON_FLAGS_MASK, ExtractedStaticFeatures, FLAG_BEACON_ANOMALOUS_TIMING,
    FLAG_BEACON_CDP_AUTOMATION, FLAG_BEACON_DOM_CANARY, FLAG_BEACON_HEADLESS_RENDER,
    FLAG_BEACON_SYNTHETIC_INPUT, FLAG_BEACON_UA_MISMATCH, FLAG_BEACON_VERIFIED,
    FLAG_BEACON_WEBDRIVER, FLAG_HAS_QUERY, FLAG_MISSING_UA, FLAG_NON_GET_METHOD,
    FLAG_PATH_INVALID, FLAG_STATUS_4XX, FLAG_STATUS_404, FLAG_STATUS_AUTH_ERR,
    FLAG_UA_COHERENCE_MISMATCH, RawRequestView, STATUS_FLAGS_MASK, apply_response_status_flags,
    extract_static_features, status_flags_for_http_code,
};
pub use haldir_sentinel_proto::wire::{
    EVENT_FRAME_LEN, FRAME_KIND_EVENT, FRAME_KIND_HEARTBEAT, FRAME_KIND_VERDICT,
    HEARTBEAT_FRAME_LEN, MAC_LEN, SentinelClass, SentinelEventFrame, SentinelHeartbeatFrame,
    SentinelVerdictFrame, TargetScope, VERDICT_FRAME_LEN, VerdictTrigger, WIRE_MAGIC,
    WIRE_VERSION, WireError, sign_verdict_mac, verify_verdict_mac,
};
pub use verdict::{MAX_VERDICT_SKEW_MS, SentinelVerdictDecision, validate_sentinel_verdict};
