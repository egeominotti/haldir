#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used, clippy::panic))]

pub mod actor;
pub mod canary;
pub mod canonical;
pub mod classifier;
pub mod enforcement;
pub mod policy;
pub mod proxy_v2;

pub use actor::{
    ActorKey, canonical_ip, compute_http_fingerprint, resolve_client_ip, resolve_ja4,
};
pub use canary::{
    CanaryEngine, CanaryId, CanaryKind, CanaryMatch, DEFAULT_AWS_SCOPE, DEFAULT_HTTP_API_KEY_SCOPE,
    DEFAULT_HTTP_BEARER_SCOPE, DEFAULT_HTTP_ROUTE_SCOPE, DEFAULT_HTTP_SEMANTIC_SCOPE, KeyRing,
    RegisteredCanary,
};
pub use canonical::{CanonicalError, CanonicalPath, MAX_DECODE_PASSES, MAX_PATH_BYTES, normalize_path};
pub use classifier::{
    ActorClass, ActorState, ContainmentState, CoreEffect, Observation, VirtualTimestamp, evaluate,
};
pub use enforcement::{
    AuditRecord, CanaryTripRecord, EnforcementAction, EnforcementCommand, compute_idempotency_key,
};
pub use policy::{
    BlockedAiSink, CanaryConfig, ClassifierConfig, ConfigError, DeploymentMode, EnforceConfig,
    FirewallBackend, HaldirConfig, HttpConfig, LlmConfig, LogFormat, ObservabilityConfig,
    RouterConfig, SshConfig, StorageConfig, TetragonConfig,
};
pub use proxy_v2::{ProxyV2Error, ProxyV2Parse, parse_proxy_v2_header};
