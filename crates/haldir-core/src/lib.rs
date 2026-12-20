#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used, clippy::panic))]

pub mod actor;
pub mod canary;
pub mod canonical;
pub mod classifier;
pub mod enforcement;
pub mod exploit_traps;
pub mod policy;
pub mod proxy_v2;
pub mod router;
pub mod tarpit;
pub mod vfs;

pub use actor::{
    ActorKey, canonical_ip, compute_http_fingerprint, resolve_client_ip, resolve_ja4,
    validate_ja4_trusted,
};
pub use canary::{
    CanaryEngine, CanaryId, CanaryKind, CanaryMatch, DEFAULT_AWS_SCOPE, DEFAULT_HTTP_API_KEY_SCOPE,
    DEFAULT_HTTP_BEARER_SCOPE, DEFAULT_HTTP_ROUTE_SCOPE, DEFAULT_HTTP_SEMANTIC_SCOPE, KeyRing,
    RegisteredCanary,
};
pub use canonical::{
    CanonicalError, CanonicalPath, MAX_DECODE_PASSES, MAX_PATH_BYTES, normalize_path,
    normalize_path_cow,
};
pub use classifier::{
    ActorClass, ActorState, ContainmentState, CoreEffect, Observation, VirtualTimestamp, evaluate,
};
pub use enforcement::{
    AuditRecord, CanaryTripRecord, EnforcementAction, EnforcementCommand, compute_idempotency_key,
};
pub use exploit_traps::{
    ALL_EXPLOIT_TRAP_KINDS, ExploitDecoyResponse, ExploitTrapKind, detect_exploit_with_source,
    detect_high_confidence_exploit, render_exploit_decoy,
};
pub use policy::{
    BlockedAiSink, CanaryConfig, ClassifierConfig, ConfigError, DeploymentMode, EnforceConfig,
    FirewallBackend, HaldirConfig, HttpConfig, LlmConfig, LogFormat, ObservabilityConfig,
    RouterConfig, SshConfig, StorageConfig, TetragonConfig,
};
pub use proxy_v2::{ProxyV2Error, ProxyV2Parse, parse_proxy_v2_header};
pub use router::{LlmTier, ReservationId, RouterLimits, RouterState, try_allocate_budget};
pub use tarpit::{
    CognitiveTarpit, MazeTemplate, PassiveDirectiveKind, PassiveOnlySanitizer,
    SafeDeceptionPayload, SanitizerViolation, TarpitResponse,
};
pub use vfs::{
    BuiltinResult, MAX_VFS_FILE_BYTES, MAX_VFS_INODES, MAX_VFS_OVERLAY_BYTES, MAX_VFS_PATH_DEPTH,
    ShellOutput, VfsDelta, VfsQuotaError, VirtualFs, validate_overlay_write,
};
