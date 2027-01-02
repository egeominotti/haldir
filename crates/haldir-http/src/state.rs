use std::collections::HashMap;
use std::net::IpAddr;
use std::ops::Deref;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use arc_swap::{ArcSwap, Guard};
use haldir_core::{
    ActorKey, ActorState, CanaryEngine, CanaryKind, CognitiveTarpit, DEFAULT_HTTP_API_KEY_SCOPE,
    DEFAULT_HTTP_SEMANTIC_SCOPE, HaldirConfig, HttpConfig, McpSessionProgress,
    PassiveOnlySanitizer, RouterState, derive_stealth_bait_prefix, format_stealth_bait_path,
    format_stealth_html_comment, format_stealth_link_header, stealth_link_rel,
};
use haldir_enforce::{BanTable, ReleaseDesk};
use haldir_llm::DeceptionLlm;
use haldir_storage::SqliteStore;
use thiserror::Error;
use tokio::sync::{Semaphore, mpsc};
use tokio_rustls::TlsAcceptor;

use crate::acme_store::AcmeChallengeStore;
use crate::bait_cache::BaitCache;
use crate::behavior_log::BehaviorLogHandle;
use crate::buffers::FastUploads;
use crate::proxy_pool::RouteTable;
use crate::sending::SendRoom;
use crate::tls_sni::SniCertStore;
use crate::upstream::Upstream;
use crate::inline_permit::InlineBulkhead;
use crate::memory_room::{Memory, MemoryInUse};
use crate::persist::deterministic_canary_id;
use crate::rate_guard::ShardedRateGuard;
use crate::sentinel_client::SentinelHandle;
use crate::story::Stage;
use crate::waf_guards::{ShardedLoginAttemptGuard, ShardedScriptProbeGuard};
use crate::waf_log::WafDetectionLog;

const DEFAULT_PROXY_V2_TIMEOUT_MS: u64 = 250;
const DEFAULT_TLS_HANDSHAKE_TIMEOUT_SECS: u64 = 5;
const DEFAULT_HEADER_READ_TIMEOUT_SECS: u64 = 5;
const DEFAULT_BODY_READ_TIMEOUT_SECS: u64 = 5;
const DEFAULT_UNREAD_RESPONSE_TIMEOUT_SECS: u64 = 60;
const DEFAULT_IDLE_TIMEOUT_SECS: u64 = 60;
/// Half of the SQLite writer queue: a burst of bans leaves room for the outbox and for unbans.
const DEFAULT_PERSIST_PERMITS: usize = haldir_storage::store::DEFAULT_STORE_QUEUE_CAPACITY / 2;
const DEFAULT_TARPIT_CHUNK_DELAY_MS: u64 = 250;
const DEFAULT_TARPIT_MAX_CHUNKS: usize = 32;
const DEFAULT_TARPIT_MAX_SESSIONS: usize = 256;

/// Callback invoked by `GET /metrics` to emit Prometheus exposition text.
pub type MetricsRenderer = Arc<dyn Fn() -> String + Send + Sync>;

/// Per-connection peer metadata injected before routing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerInfo {
    pub tcp_peer: IpAddr,
    pub proxy_v2_ip: Option<IpAddr>,
    pub tls_ja4: Option<[u8; 36]>,
}

impl PeerInfo {
    pub const fn new(tcp_peer: IpAddr, proxy_v2_ip: Option<IpAddr>) -> Self { Self { tcp_peer, proxy_v2_ip, tls_ja4: None } }
}

/// Errors produced while validating, binding, or running [`HaldirHttpServer`](crate::HaldirHttpServer).
#[derive(Debug, Error)]
pub enum HttpError {
    #[error("invalid HTTP server configuration: {0}")]
    InvalidConfig(String),
    #[error("failed to bind listener `{addr}`: {source}")]
    Bind { addr: String, #[source] source: std::io::Error },
    #[error("listener i/o error: {0}")]
    Io(#[from] std::io::Error),
    #[error("failed to build upstream HTTP client: {0}")]
    ClientBuild(String),
    #[error("invalid TLS server configuration: {0}")]
    TlsConfig(String),
}

/// Runtime tuning and policy configuration for [`HaldirHttpServer`](crate::HaldirHttpServer).
#[derive(Debug, Clone)]
pub struct HttpServerConfig {
    pub policy: HaldirConfig,
    pub proxy_v2_read_timeout: Duration,
    pub tls_handshake_timeout: Duration,
    pub header_read_timeout: Duration,
    pub body_read_timeout: Duration,
    /// How long a client may take nothing of an inline response or tunnel before it is ended.
    pub unread_response_timeout: Duration,
    /// How long an HTTP/2 or HTTP/3 connection without an open request is kept.
    pub idle_timeout: Duration,
    pub max_connections: Option<usize>,
    /// What the system allows this process to use, if that is limited.
    pub memory_limit: Option<u64>,
    /// Without this there is only room for as many as always fit.
    pub memory_in_use: Option<MemoryInUse>,
    pub persist_permits: usize,
    pub tarpit_chunk_delay: Duration,
    pub tarpit_max_chunks: usize,
    pub tarpit_max_sessions: usize,
    pub peer_secret: Option<Vec<u8>>,
    pub sentinel_secret: Option<Vec<u8>>,
    pub blocklist_feed_token: Option<Vec<u8>>,
    pub landlock_enforced: bool,
    pub release_desk: Option<ReleaseDesk>,
}

impl HttpServerConfig {
    /// Creates a server configuration using safe production defaults for listener timeouts and tarpit pacing.
    pub fn new(policy: HaldirConfig) -> Self {
        Self {
            policy,
            proxy_v2_read_timeout: Duration::from_millis(DEFAULT_PROXY_V2_TIMEOUT_MS),
            tls_handshake_timeout: Duration::from_secs(DEFAULT_TLS_HANDSHAKE_TIMEOUT_SECS),
            header_read_timeout: Duration::from_secs(DEFAULT_HEADER_READ_TIMEOUT_SECS),
            body_read_timeout: Duration::from_secs(DEFAULT_BODY_READ_TIMEOUT_SECS),
            unread_response_timeout: Duration::from_secs(DEFAULT_UNREAD_RESPONSE_TIMEOUT_SECS),
            idle_timeout: Duration::from_secs(DEFAULT_IDLE_TIMEOUT_SECS),
            max_connections: None,
            memory_limit: None, memory_in_use: None,
            persist_permits: DEFAULT_PERSIST_PERMITS,
            tarpit_chunk_delay: Duration::from_millis(DEFAULT_TARPIT_CHUNK_DELAY_MS),
            tarpit_max_chunks: DEFAULT_TARPIT_MAX_CHUNKS,
            tarpit_max_sessions: DEFAULT_TARPIT_MAX_SESSIONS,
            peer_secret: None,
            sentinel_secret: None,
            blocklist_feed_token: None,
            landlock_enforced: false,
            release_desk: None,
        }
    }

    /// Attaches the shared HMAC-v2 secret authenticating peer-to-peer threat federation.
    pub fn with_peer_secret(mut self, peer_secret: Option<Vec<u8>>) -> Self { self.peer_secret = peer_secret; self }
    /// Attaches the shared BLAKE3 MAC secret authenticating `haldir-sentinel` verdicts.
    pub fn with_sentinel_secret(mut self, sentinel_secret: Option<Vec<u8>>) -> Self { self.sentinel_secret = sentinel_secret; self }
    /// Attaches the least-privilege Bearer/Basic read token for `GET /_haldir/admin/blocklist.txt`.
    pub fn with_blocklist_feed_token(mut self, token: Option<Vec<u8>>) -> Self { self.blocklist_feed_token = token; self }
    pub fn with_memory_limit(mut self, bytes: Option<u64>) -> Self { self.memory_limit = bytes; self }
    pub fn with_memory_in_use(self, memory_in_use: Option<MemoryInUse>) -> Self { Self { memory_in_use, ..self } }
    /// Records whether Linux Landlock kernel self-sandboxing is active in this process.
    pub fn with_landlock_enforced(mut self, enforced: bool) -> Self { self.landlock_enforced = enforced; self }
}

/// Shared runtime dependencies injected into `haldir-http`.
pub struct HttpDeps {
    pub ban_table: Arc<BanTable>,
    pub canary_engine: Arc<CanaryEngine>,
    pub store: Option<SqliteStore>,
    pub llm: Option<Arc<dyn DeceptionLlm>>,
    pub ingest_secret: Option<Vec<u8>>,
    pub node_secret: [u8; 32],
    pub metrics_renderer: Option<MetricsRenderer>,
}

/// Atomically swapped HTTP configuration bundle preventing torn reads across
/// policy, canary engine, deterministic web bait, and webhook ingest secret.
pub(crate) struct HttpConfigSnapshot {
    pub(crate) policy: Arc<HaldirConfig>,
    pub(crate) canary_engine: Arc<CanaryEngine>,
    pub(crate) cached_web_bait: Arc<CachedWebBait>,
    pub(crate) ingest_secret: Arc<Option<Vec<u8>>>,
    pub(crate) peer_secret: Arc<Option<Vec<u8>>>,
    pub(crate) sentinel_secret: Arc<Option<Vec<u8>>>,
    pub(crate) blocklist_feed_token: Arc<Option<Vec<u8>>>,
    pub(crate) peer_ml_dsa_verify_keys: Arc<Vec<Vec<u8>>>,
}

/// Zero-refcount-bounce projection over an [`arc_swap::Guard`] of [`HttpConfigSnapshot`].
pub(crate) struct SnapshotRef<T> {
    guard: Guard<Arc<HttpConfigSnapshot>>,
    project: fn(&HttpConfigSnapshot) -> &T,
}

impl<T> Deref for SnapshotRef<T> {
    type Target = T;
    #[inline]
    fn deref(&self) -> &T {
        (self.project)(&self.guard)
    }
}

#[derive(Clone)]
pub(crate) struct HttpState(Arc<HttpStateInner>);

impl Deref for HttpState {
    type Target = HttpStateInner;
    #[inline]
    fn deref(&self) -> &Self::Target { &self.0 }
}

pub(crate) struct HttpStateInner {
    pub(crate) config: Arc<ArcSwap<HttpConfigSnapshot>>,
    pub(crate) reload_mu: Arc<Mutex<()>>,
    pub(crate) upstream_url: Option<String>,
    pub(crate) upstream_base_path: String,
    pub(crate) route_table: Arc<ArcSwap<RouteTable>>,
    pub(crate) sni_certs: Arc<SniCertStore>,
    pub(crate) acme_challenges: Arc<AcmeChallengeStore>,
    pub(crate) upstream: Upstream,
    pub(crate) fast_uploads: FastUploads,
    pub(crate) send_room: SendRoom,
    pub(crate) begin: crate::begin::Begin,
    pub(crate) body_read_timeout: Duration,
    pub(crate) ban_table: Arc<BanTable>,
    pub(crate) store: Option<SqliteStore>,
    pub(crate) llm: Option<Arc<dyn DeceptionLlm>>,
    pub(crate) llm_router: Arc<Mutex<RouterState>>,
    pub(crate) tls_acceptor: Arc<ArcSwap<Option<TlsAcceptor>>>,
    pub(crate) peer_tls_acceptor: Arc<ArcSwap<Option<TlsAcceptor>>>,
    pub(crate) http3_endpoint: Arc<ArcSwap<Option<quinn::Endpoint>>>,
    pub(crate) node_secret: [u8; 32],
    pub(crate) started_at_ms: u64,
    pub(crate) landlock_enforced: bool,
    pub(crate) release_desk: Option<ReleaseDesk>,
    pub(crate) metrics_renderer: Option<MetricsRenderer>,
    pub(crate) memory: Option<Memory>,
    pub(crate) inline_permits: InlineBulkhead,
    /// Bodies that are held in memory until they are inspected.
    pub(crate) inspect_permits: InlineBulkhead,
    pub(crate) tarpit_permits: Arc<Semaphore>,
    /// For requests to traps, while they wait for their bodies.
    pub(crate) trap_bodies: Arc<Semaphore>,
    pub(crate) persist_permits: Arc<Semaphore>,
    pub(crate) http_client: reqwest::Client,
    pub(crate) tarpit: Arc<ArcSwap<CognitiveTarpit>>,
    pub(crate) tarpit_chunk_delay: Duration,
    pub(crate) tarpit_max_chunks: usize,
    pub(crate) max_sessions: usize,
    pub(crate) actors: Arc<Mutex<HashMap<ActorKey, ActorState>>>,
    pub(crate) mcp_sessions: Arc<Mutex<HashMap<String, mpsc::Sender<String>>>>,
    pub(crate) mcp_progress: Arc<Mutex<HashMap<String, McpSessionProgress>>>,
    pub(crate) waf_rate_guard: Arc<ShardedRateGuard>,
    pub(crate) waf_script_probe_guard: Arc<ShardedScriptProbeGuard>,
    pub(crate) waf_not_found_probe_guard: Arc<ShardedScriptProbeGuard>,
    pub(crate) waf_login_guard: Arc<ShardedLoginAttemptGuard>,
    pub(crate) decision_counters: crate::decisions::DecisionCounters,
    pub(crate) sentinel: Option<SentinelHandle>,
    pub(crate) behavior_log: Option<BehaviorLogHandle>,
    pub(crate) waf_log: Arc<WafDetectionLog>,
    pub(crate) stage: Arc<Stage>,
}

impl HttpState {
    pub(crate) fn new(inner: HttpStateInner) -> Self { Self(Arc::new(inner)) }
    #[inline] pub(crate) fn snapshot(&self) -> Guard<Arc<HttpConfigSnapshot>> { self.config.load() }
    #[inline] pub(crate) fn policy(&self) -> SnapshotRef<HaldirConfig> { SnapshotRef { guard: self.config.load(), project: |s| &s.policy } }
    #[inline] pub(crate) fn canary_engine(&self) -> SnapshotRef<CanaryEngine> { SnapshotRef { guard: self.config.load(), project: |s| &s.canary_engine } }
    #[inline] pub(crate) fn cached_web_bait(&self) -> SnapshotRef<CachedWebBait> { SnapshotRef { guard: self.config.load(), project: |s| &s.cached_web_bait } }
    #[inline] pub(crate) fn tarpit(&self) -> Guard<Arc<CognitiveTarpit>> { self.tarpit.load() }
    #[inline] pub(crate) fn ingest_secret(&self) -> SnapshotRef<Option<Vec<u8>>> { SnapshotRef { guard: self.config.load(), project: |s| &s.ingest_secret } }
    #[inline] pub(crate) fn peer_secret(&self) -> SnapshotRef<Option<Vec<u8>>> { SnapshotRef { guard: self.config.load(), project: |s| &s.peer_secret } }
    #[inline] pub(crate) fn peer_ml_dsa_verify_keys(&self) -> SnapshotRef<Vec<Vec<u8>>> { SnapshotRef { guard: self.config.load(), project: |s| &s.peer_ml_dsa_verify_keys } }
}

pub(crate) struct RequestContext {
    pub(crate) client_ip: IpAddr,
    pub(crate) client_ip_resolved_from_header: bool,
    pub(crate) effective_peer_trusted: bool,
    pub(crate) trusted_peer: bool,
    pub(crate) actor_key: ActorKey,
    pub(crate) fingerprint: Option<[u8; 16]>,
    pub(crate) tls_ja4: Option<[u8; 36]>,
    pub(crate) method: &'static str,
}

/// Precomputed deterministic startup/admin stealth web-bait metadata cached behind `ArcSwap`
/// for `GET /_haldir/admin/bait-snippet` and atomic reload visibility.
#[derive(Debug, Clone)]
pub(crate) struct CachedWebBait {
    pub(crate) bait_prefix: String,
    pub(crate) audit_path: String,
    pub(crate) html_comment: String,
    pub(crate) json_ld_api_key: String,
    pub(crate) link_header: String,
    pub(crate) link_rel: &'static str,
    pub(crate) allowed_origin: String,
    pub(crate) poly_cache: Arc<BaitCache>,
}

impl CachedWebBait {
    pub(crate) fn new(node_secret: &[u8; 32], canary_engine: &CanaryEngine, http_cfg: &HttpConfig) -> Self {
        let canary_id = deterministic_canary_id(node_secret, "discovery-bait", "web-bait");
        let token = canary_engine.mint_stateless(CanaryKind::SemanticNonce, canary_id, DEFAULT_HTTP_SEMANTIC_SCOPE);
        let api_key_id = deterministic_canary_id(node_secret, "discovery-bait", "json-ld-api-key");
        let json_ld_api_key = canary_engine.mint_stateless(CanaryKind::ApiKey, api_key_id, DEFAULT_HTTP_API_KEY_SCOPE);
        let bait_prefix = derive_stealth_bait_prefix(node_secret, http_cfg.bait_path_prefix.as_deref());
        let audit_path = format_stealth_bait_path(&bait_prefix, &token);
        let raw_comment = format_stealth_html_comment(node_secret, &token, &audit_path);
        let html_comment = PassiveOnlySanitizer::sanitize(&raw_comment, &http_cfg.allowed_origin)
            .map(|safe| safe.as_str().to_owned())
            .unwrap_or_default();
        let link_rel = stealth_link_rel(node_secret);
        let link_header = format_stealth_link_header(link_rel, &audit_path);
        Self {
            bait_prefix, audit_path, html_comment, json_ld_api_key, link_header, link_rel,
            allowed_origin: http_cfg.allowed_origin.clone(), poly_cache: Arc::new(BaitCache::new()),
        }
    }
}
