#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used, clippy::panic))]

pub mod actor;
pub mod canary;
pub mod canonical;
pub mod classifier;
mod company;
pub mod correlator;
mod correlator_classify;
pub mod decoys;
pub mod enforcement;
mod enforcement_de;
pub mod exploit_traps;
pub mod mcp_trap;
mod mcp_trap_cyclic;
mod moment;
pub mod policy;
pub mod proxy_v2;
pub mod router;
pub mod sentinel;
pub mod tarpit;
pub mod vfs;
pub mod waf;

pub use actor::{
    ActorKey, canonical_ip, canonical_net, compute_http_fingerprint, parse_forwarded_ip,
    resolve_client_ip, resolve_ja4, validate_ja4_trusted,
};
pub use canary::{
    CanaryEngine, CanaryId, CanaryKind, CanaryMatch, DEFAULT_AWS_SCOPE, DEFAULT_HTTP_API_KEY_SCOPE,
    DEFAULT_HTTP_BEARER_SCOPE, DEFAULT_HTTP_ROUTE_SCOPE, DEFAULT_HTTP_SEMANTIC_SCOPE, KeyRing,
    POLYMORPHIC_BAIT_BUCKET_SECS, ReaderKeys, RegisteredCanary, STEALTH_BAIT_FOLDERS,
    aws_canary_id,
    derive_polymorphic_canary_id, derive_ssh_default_credentials, derive_stealth_bait_prefix,
    format_stealth_bait_path, format_stealth_html_comment, format_stealth_link_header,
    archive_key_ids, is_outdated_bait, polymorphic_time_bucket, reader_bytes, reader_key_ids, stealth_anchor_label, stealth_hidden_link, stealth_hidden_style, stealth_json_ld, stealth_json_ld_metadata, stealth_json_names, stealth_link_rel,
};
pub use canonical::{
    AUDIT_PATH_REDACTED, CanonicalError, CanonicalPath, MAX_AUDIT_PATH_BYTES, MAX_DECODE_PASSES,
    MAX_PATH_BYTES, audit_safe_path, contains_encoded_or_raw_null, normalize_path,
    normalize_path_cow,
};
pub use classifier::{
    ActorClass, ActorState, ContainmentState, CoreEffect, MAX_PEER_AUDIT_EVENTS,
    MAX_PEER_SNAPSHOT_BANS, Observation, OffenseEscalation, OffenseLedger, OffenseRecord,
    PEER_AUDIT_PATH, PEER_HEALTH_PATH, PEER_SNAPSHOT_PATH,
    PEER_SYNC_VERSION, PEER_UNBAN_PATH, PeerAuditResponse, PeerHealthResponse,
    PeerSnapshotResponse, PeerSyncEnvelope, PeerUnbanRequest, PeerUnbanTarget, VirtualTimestamp,
    bound_peer_ban_lifetime, canonicalize_cidr, canonicalize_peer_action,
    canonicalize_peer_unban_target, derive_peer_node_id,
    drop_action_for_ip, evaluate, filter_snapshot_envelope, ipv6_prefix_cidr_for_ip,
    is_peer_cert_serial_revoked, is_peer_node_revoked, is_peer_sync_action_permitted,
    is_private_or_mesh_peer_ip, normalize_cert_serial_hex, tarpit_action_for_actor,
};
pub use company::{Company, Machine, Person};
pub use correlator::{
    CoordinatedCampaign, KillChainLayer, KillChainStage, classify_audit_event,
    correlate_audit_records, correlate_linked_records,
};
pub use enforcement::{
    AuditRecord, CanaryTripRecord, EnforcementAction, EnforcementCommand, compute_idempotency_key,
};
pub use exploit_traps::{
    ALL_EXPLOIT_TRAP_KINDS, ExploitDecoyResponse, ExploitTrapKind, detect_exploit_with_source,
    detect_exploit_with_source_iter, detect_high_confidence_exploit, is_suspicious_secret_path,
};
pub use decoys::{Story, render_exploit_decoy};
pub use mcp_trap::{
    MCP_BAIT_TOOL_NAMES, MCP_DECOY_PROMPTS, MCP_DECOY_RESOURCES, McpCanaryMaterial,
    McpSessionProgress, McpTrapOutput, advance_mcp_tool_call, advance_mcp_tool_call_with_sink,
    mcp_prompt_definitions_json, mcp_resource_definitions_json, mcp_tool_definitions_json,
    render_mcp_prompt_get, render_mcp_resource_read,
};
pub use moment::Moment;
pub use policy::{
    BlockedAiSink, CanaryConfig, ClassifierConfig, ConfigError, DecoyServicesConfig, MAX_OFFENSE_DECAY_SECS,
    DeploymentMode, EnforceConfig, FirewallBackend, HaldirConfig, HttpConfig, LlmConfig, LogFormat,
    ObservabilityConfig, RouterConfig, SentinelConfig, SentinelMode, SshConfig, StorageConfig,
    TetragonConfig, WafConfig, WafMode,
};
pub use proxy_v2::{ProxyV2Error, ProxyV2Parse, parse_proxy_v2_header};
pub use router::{LlmTier, ReservationId, RouterLimits, RouterState, try_allocate_budget};
pub use sentinel::{
    EVENT_FRAME_LEN, ExtractedStaticFeatures, HEARTBEAT_FRAME_LEN, MAX_VERDICT_SKEW_MS,
    RawRequestView, SentinelClass, SentinelEventFrame, SentinelHeartbeatFrame,
    SentinelVerdictDecision, SentinelVerdictFrame, TargetScope, VERDICT_FRAME_LEN,
    VerdictTrigger, WireError, apply_response_status_flags, extract_static_features,
    sign_verdict_mac, status_flags_for_http_code, validate_sentinel_verdict, verify_verdict_mac,
};
pub use tarpit::{
    CamouflageProfile, CognitiveTarpit, MazeTemplate, OverThinkPuzzle,
    PassiveOnlySanitizer, SafeDeceptionPayload, SanitizerViolation, SinkActorId, SinkPayload,
    SinkRender, SinkSubmission, StealthState, TETRIS_MAX_SCORE, TETRIS_TARGET_SCORE,
    SinkWords, TarpitResponse, TarpitSinkMode, TetrisState, decode_sink_token, derive_sink_actor_id,
    encode_sink_token, evaluate_tarpit_sink, generate_overthink_puzzle, step_stealth_sink,
    tetris_apply_move,
};
pub use vfs::{
    BuiltinResult, MAX_CHAIN_SEGMENTS, MAX_SHELL_OUTPUT_BYTES, MAX_VFS_FILE_BYTES, MAX_VFS_INODES,
    MAX_VFS_NAME_BYTES, MAX_VFS_OVERLAY_BYTES, MAX_VFS_PATH_BYTES, MAX_VFS_PATH_DEPTH, ScanBudget, ShellOutput, VfsDelta, VfsQuotaError,
    ShellHost, VirtualFs, Visit, detect_lateral_movement_command, validate_overlay_write,
};
pub use waf::{
    AdaptiveRateGuard, LoginAttemptGuard, LoginPathClass, MAX_FIELD_SCAN_BYTES,
    MAX_LOGIN_TRACKED_IPS, MAX_RATE_TRACKED_IPS, MAX_SCRIPT_PROBE_IPS, ResponseLeakFinding,
    ResponseLeakKind, ScriptProbeGuard, WafFinding, WafFindingKind, WafRequestView,
    classify_login_submission, detect_protocol_anomaly, inspect_request, inspect_response_leak,
    is_binary_mime, is_clean_static_asset_request, is_inline_404_probe_path, is_path_excluded,
    is_probeable_script_path, opens_json, script_probe_path_hash, script_probe_slot,
};
