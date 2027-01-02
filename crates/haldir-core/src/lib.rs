#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used, clippy::panic))]

pub mod actor;
mod actor_fp;
pub mod beacon;
mod beacon_js;
pub mod canary;
pub mod canonical;
pub mod classifier;
mod company;
pub mod correlator;
mod correlator_classify;
pub mod decoys;
pub mod edl;
pub mod enforcement;
mod enforcement_de;
pub mod exploit_traps;
pub mod ja4;
pub mod ledger;
pub mod mcp_defender;
pub mod mcp_defender_tools;
pub mod mitre;
mod moment;
pub mod policy;
pub mod proxy_v2;
pub mod router;
pub mod sentinel;
pub mod stix;
pub mod tarpit;
pub mod threat_intel;
pub mod vfs;
pub mod waf;
pub mod watch_log;

pub use actor::{
    ActorKey, canonical_ip, canonical_net, compute_http_fingerprint, parse_forwarded_ip,
    resolve_client_ip, resolve_ja4, validate_ja4_trusted,
};
pub use beacon::{
    BEACON_JS_MIN, BEACON_NONCE_WINDOW_MS, BeaconActionMode, BeaconError, BeaconEvaluation,
    BeaconReport, DEFAULT_BEACON_PATH_PREFIX, MAX_BEACON_PAYLOAD_BYTES, evaluate_beacon_payload,
    format_beacon_html_snippet, mint_beacon_nonce, verify_beacon_nonce,
};
pub use canary::{
    CanaryEngine, CanaryId, CanaryKind, CanaryMatch, DEFAULT_AWS_SCOPE, DEFAULT_HTTP_API_KEY_SCOPE,
    DEFAULT_HTTP_BEARER_SCOPE, DEFAULT_HTTP_ROUTE_SCOPE, DEFAULT_HTTP_SEMANTIC_SCOPE, KeyRing, KeySet,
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
pub use decoys::mcp::{
    MCP_BAIT_TOOL_NAMES, MCP_DECOY_RESOURCES, McpAnswer, McpCall, McpSdk, McpServer, McpSessionProgress, McpThing, McpTool, McpWord,
};
pub use decoys::{Story, render_exploit_decoy};
pub use edl::{
    EdlEntry, EdlFamily, EdlFormat, EdlQuery, EdlVerdictFilter, edl_entry_permitted,
    render_edl_feed,
};
pub use haldir_sentinel_proto::behavior_kv::{
    BEHAVIOR_IP_HASH_MASK, BEHAVIOR_KV_VERSION, BehaviorKvError, BehaviorKvRecord,
    BehaviorReaction, BehaviorSessionTracker, BehaviorSurface, MAX_BEHAVIOR_KV_LINE_BYTES,
    MAX_BEHAVIOR_TRACKED_SESSIONS, SinkSubmissionKind, behavior_sample_selected,
    derive_behavior_ip_hash, derive_behavior_sid, encode_behavior_kv_into,
    encode_behavior_kv_line, parse_behavior_kv_line, sanitize_kv_token,
};
pub use ja4::{JA4_LEN, parse_tls_client_hello_ja4};
pub use ledger::{
    AuditLedger, LEDGER_GENESIS_HEX, LedgerEntry, LedgerVerifyError, build_audit_ledger,
    verify_audit_ledger,
};
pub use mcp_defender::{
    ERR_ALLOWLIST_BLOCKED, ERR_INTERNAL, ERR_INVALID_PARAMS, ERR_INVALID_REQUEST,
    ERR_METHOD_NOT_FOUND, ERR_PARSE, ERR_WRITE_DISABLED, MAX_MCP_DEFENDER_LINE_BYTES,
    MCP_DEFENDER_PROTOCOL_VERSION, McpAccessPolicy, McpJsonRpcRequest, is_write_tool,
    mcp_error_response, mcp_initialize_result, mcp_ok_response, mcp_tool_text_result,
    parse_mcp_defender_request, validate_mcp_ban_cidr,
};
pub use mcp_defender_tools::{defender_resources_list, defender_tools_list};
pub use mitre::{
    MitreFramework, MitreRef, classify_action_mitre, classify_audit_mitre, classify_campaign_mitre,
};
pub use moment::Moment;
pub use policy::{
    AcmeConfig, BeaconConfig, BlockedAiSink, CanaryConfig, ClassifierConfig, ConfigError,
    DEFAULT_ACME_DIRECTORY_URL, DEFAULT_ACME_STORAGE_DIR, DecoyServicesConfig, DeploymentMode,
    EnforceConfig, FirewallBackend, HaldirConfig, HttpConfig, LlmConfig, LogFormat,
    MAX_OFFENSE_DECAY_SECS, MAX_PROXY_ROUTES, MAX_UPSTREAMS_PER_ROUTE, ObservabilityConfig,
    ProxyConfig, ProxyRouteConfig, RouterConfig, SentinelConfig, SentinelMode, SshConfig,
    StorageConfig, TetragonConfig, WafConfig, WafMode, match_proxy_route_index, normalize_vhost,
};
pub use proxy_v2::{ProxyV2Error, ProxyV2Parse, parse_proxy_v2_header};
pub use router::{LlmTier, ReservationId, RouterLimits, RouterState, try_allocate_budget};
pub use sentinel::{
    BEACON_FLAGS_MASK, EVENT_FRAME_LEN, ExtractedStaticFeatures, FLAG_BEACON_ANOMALOUS_TIMING,
    FLAG_BEACON_CDP_AUTOMATION, FLAG_BEACON_DOM_CANARY, FLAG_BEACON_HEADLESS_RENDER,
    FLAG_BEACON_SYNTHETIC_INPUT, FLAG_BEACON_UA_MISMATCH, FLAG_BEACON_VERIFIED,
    FLAG_BEACON_WEBDRIVER, HEARTBEAT_FRAME_LEN, MAX_VERDICT_SKEW_MS,
    RawRequestView, SentinelClass, SentinelEventFrame, SentinelHeartbeatFrame,
    SentinelVerdictDecision, SentinelVerdictFrame, TargetScope, VERDICT_FRAME_LEN,
    VerdictTrigger, WireError, apply_response_status_flags, extract_static_features,
    sign_verdict_mac, status_flags_for_http_code, validate_sentinel_verdict, verify_verdict_mac,
};
pub use stix::{StixBundleInput, render_stix_bundle};
pub use threat_intel::{
    MAX_THREAT_INTEL_BODY_BYTES, MAX_THREAT_INTEL_FEED_ENTRIES, MAX_THREAT_INTEL_FEEDS,
    ParsedThreatIntelFeed, ThreatIntelAction, ThreatIntelFeedConfig, parse_threat_intel_feed,
    validate_threat_intel_feeds,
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
    BuiltinResult, Login, MAX_CHAIN_SEGMENTS, MAX_SHELL_OUTPUT_BYTES, MAX_VFS_FILE_BYTES, MAX_VFS_INODES,
    MAX_VFS_NAME_BYTES, MAX_VFS_OVERLAY_BYTES, MAX_VFS_PATH_BYTES, MAX_VFS_PATH_DEPTH, ScanBudget, ShellOutput, VfsDelta, VfsQuotaError,
    ShellHost, VirtualFs, Visit, detect_lateral_movement_command, validate_overlay_write,
};
pub use waf::{
    AdaptiveRateGuard, AiGuardConfig, DEFAULT_AI_GUARD_MAX_SCAN_BYTES, LoginAttemptGuard,
    LoginPathClass, MAX_AI_GUARD_PATHS, MAX_AI_GUARD_SCAN_BYTES, MAX_FIELD_SCAN_BYTES,
    MAX_LOGIN_TRACKED_IPS, MAX_RATE_TRACKED_IPS, MAX_SCRIPT_PROBE_IPS, ResponseLeakFinding,
    ResponseLeakKind, ScriptProbeGuard, WafFinding, WafFindingKind, WafRequestView,
    classify_login_submission, detect_protocol_anomaly, inspect_ai_guard, inspect_request,
    inspect_request_checked, inspect_response_leak, is_binary_mime, is_clean_static_asset_request,
    is_inline_404_probe_path, is_path_excluded, is_probeable_script_path, matches_ai_guard_path,
    opens_json, script_probe_path_hash, script_probe_slot,
};
pub use watch_log::{ParsedAccessLog, WatchLogFormat, parse_access_log_line};
