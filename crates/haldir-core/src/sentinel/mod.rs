//! Pure Sans-IO Edge AI behavioral verdict validation and re-exported sidecar wire/feature types.

#[cfg(kani)]
mod kani_proofs;
mod verdict;

pub use haldir_sentinel_proto::{arch, features, hmdl_format, window_ring, wire};
pub use haldir_sentinel_proto::features::{
    ExtractedStaticFeatures, FLAG_HAS_QUERY, FLAG_MISSING_UA, FLAG_NON_GET_METHOD,
    FLAG_PATH_INVALID, RawRequestView, extract_static_features,
};
pub use haldir_sentinel_proto::wire::{
    EVENT_FRAME_LEN, FRAME_KIND_EVENT, FRAME_KIND_HEARTBEAT, FRAME_KIND_VERDICT,
    HEARTBEAT_FRAME_LEN, MAC_LEN, SentinelClass, SentinelEventFrame, SentinelHeartbeatFrame,
    SentinelVerdictFrame, TargetScope, VERDICT_FRAME_LEN, VerdictTrigger, WIRE_MAGIC,
    WIRE_VERSION, WireError, sign_verdict_mac, verify_verdict_mac,
};
pub use verdict::{MAX_VERDICT_SKEW_MS, SentinelVerdictDecision, validate_sentinel_verdict};
