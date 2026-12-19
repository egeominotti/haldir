#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used, clippy::panic))]

pub mod actor;
pub mod canonical;
pub mod policy;
pub mod proxy_v2;

pub use actor::{
    ActorKey, canonical_ip, compute_http_fingerprint, resolve_client_ip, resolve_ja4,
};
pub use canonical::{CanonicalError, CanonicalPath, MAX_DECODE_PASSES, MAX_PATH_BYTES, normalize_path};
pub use policy::{
    BlockedAiSink, CanaryConfig, ClassifierConfig, ConfigError, DeploymentMode, EnforceConfig,
    FirewallBackend, HaldirConfig, HttpConfig, LlmConfig, LogFormat, ObservabilityConfig,
    RouterConfig, SshConfig, StorageConfig, TetragonConfig,
};
pub use proxy_v2::{ProxyV2Error, ProxyV2Parse, parse_proxy_v2_header};
