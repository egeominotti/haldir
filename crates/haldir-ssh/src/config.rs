use std::borrow::Cow;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use haldir_core::{
    CanaryEngine, CanaryId, CanaryKind, DEFAULT_HTTP_SEMANTIC_SCOPE, HaldirConfig,
    RegisteredCanary,
};
use haldir_enforce::BanTable;
use haldir_llm::DeceptionLlm;
use haldir_storage::SqliteStore;
use russh::{Preferred, kex};
use thiserror::Error;

const DEFAULT_PROXY_V2_TIMEOUT_MS: u64 = 250;
const DEFAULT_TARPIT_INTERVAL_MS: u64 = 1000;
const DEFAULT_TARPIT_MAX_LINES: usize = 1024;
const DEFAULT_MAX_SESSIONS: usize = 256;
const DEFAULT_MAX_SESSIONS_PER_IP: usize = 32;
const DEFAULT_LOGIN_GRACE_SECS: u64 = 120;
const DEFAULT_AUTH_REJECTION_DELAY_MS: u64 = 250;
const DEFAULT_ESTIMATED_LLM_TOKENS: u32 = 512;
/// What all sessions together may hold on top of a fixed share of each.
const DEFAULT_MAX_SHARED_BYTES: usize = 32 * 1024 * 1024;
/// What a session can cost without it, over all layers: its shell and output, the largest packet
/// `russh` takes, whose buffer it keeps, and the socket.
const PER_SESSION: usize = 700 * 1024;

pub(crate) const SSH_ENV_AWS_DOMAIN: &str = "ssh-env:aws";
pub(crate) const SSH_README_SEMANTIC_DOMAIN: &str = "ssh-readme:semantic";

/// Errors produced while configuring, binding, or running [`HaldirSshServer`](crate::HaldirSshServer).
#[derive(Debug, Error)]
pub enum SshError {
    #[error("invalid SSH server configuration: {0}")]
    InvalidConfig(String),
    #[error("failed to bind SSH listener `{addr}`: {source}")]
    Bind {
        addr: String,
        #[source]
        source: std::io::Error,
    },
    #[error("SSH listener i/o error: {0}")]
    Io(#[from] std::io::Error),
    #[error("SSH host key error: {0}")]
    HostKey(String),
    #[error("SSH protocol error: {0}")]
    Ssh(#[from] russh::Error),
    #[error("storage error: {0}")]
    Storage(#[from] haldir_storage::StorageError),
}

/// Runtime tuning and policy configuration for [`HaldirSshServer`](crate::HaldirSshServer).
#[derive(Debug, Clone)]
pub struct SshServerConfig {
    pub policy: HaldirConfig,
    pub proxy_v2_read_timeout: Duration,
    pub tarpit_interval: Duration,
    /// Maximum pre-banner lines dripped per blocked connection (`0` = unlimited until disconnect/shutdown).
    pub tarpit_max_lines: usize,
    pub max_sessions: usize,
    /// Sessions one client address may hold at once (one prefix with `enforce.ipv6_prefix_ban_len`).
    pub max_sessions_per_ip: usize,
    /// Output and input that all sessions together may hold on top of a fixed share of each.
    pub max_shared_bytes: usize,
    /// Time a connection has to log in before its session slot is taken back.
    pub login_grace: Duration,
    pub max_connections: Option<usize>,
    pub auth_rejection_delay: Duration,
    pub estimated_llm_tokens: u32,
}

impl SshServerConfig {
    /// Creates an SSH server configuration with safe production defaults.
    pub fn new(policy: HaldirConfig) -> Self {
        Self {
            policy,
            proxy_v2_read_timeout: Duration::from_millis(DEFAULT_PROXY_V2_TIMEOUT_MS),
            tarpit_interval: Duration::from_millis(DEFAULT_TARPIT_INTERVAL_MS),
            tarpit_max_lines: DEFAULT_TARPIT_MAX_LINES,
            max_sessions: DEFAULT_MAX_SESSIONS,
            max_sessions_per_ip: DEFAULT_MAX_SESSIONS_PER_IP,
            max_shared_bytes: DEFAULT_MAX_SHARED_BYTES,
            login_grace: Duration::from_secs(DEFAULT_LOGIN_GRACE_SECS),
            max_connections: None,
            auth_rejection_delay: Duration::from_millis(DEFAULT_AUTH_REJECTION_DELAY_MS),
            estimated_llm_tokens: DEFAULT_ESTIMATED_LLM_TOKENS,
        }
    }

    /// Makes what the sessions can hold fit into an eighth of `bytes`, the memory that the system lets
    /// this service use. HTTP takes half of it.
    pub fn with_memory_limit(mut self, bytes: Option<u64>) -> Self {
        let Some(part) = bytes.and_then(|bytes| usize::try_from(bytes / 8).ok()) else { return self };
        self.max_shared_bytes = self.max_shared_bytes.min(part / 4);
        let sessions = (part / 4 * 3 / PER_SESSION).max(8);
        if sessions < self.max_sessions {
            tracing::info!(sessions, wanted = self.max_sessions, memory_limit = bytes,
                "SSH sessions are limited by the memory that this service may use");
            self.max_sessions = sessions;
        }
        // No single address gets all of them.
        self.max_sessions_per_ip = self.max_sessions_per_ip.min((self.max_sessions / 4).max(1));
        self
    }
}

/// Shared runtime dependencies injected into `haldir-ssh`.
pub struct SshDeps {
    pub ban_table: Arc<BanTable>,
    pub canary_engine: Arc<CanaryEngine>,
    pub store: Option<SqliteStore>,
    pub llm: Option<Arc<dyn DeceptionLlm>>,
    pub node_secret: [u8; 32],
}

/// The tokens that every SSH visitor of a node found in `.env` and `README.md` before each address got
/// its own. They stay registered, for whoever took them then.
#[derive(Debug, Clone)]
pub struct SshEnvCanaries {
    pub aws_canary: RegisteredCanary,
    pub semantic_nonce: String,
}

/// Derives and registers the deterministic SSH `.env` AWS canary (only if not already
/// present in `engine`, preserving prior revocations) and `README.md` semantic nonce.
pub fn register_ssh_env_canaries(
    engine: &mut CanaryEngine,
    node_secret: &[u8; 32],
) -> SshEnvCanaries {
    let env_canaries = derive_ssh_env_canaries(engine, node_secret);
    if !engine.has_canary(env_canaries.aws_canary.id) {
        engine.register_static(env_canaries.aws_canary.clone());
    }
    env_canaries
}

fn derive_ssh_env_canaries(
    engine: &CanaryEngine,
    node_secret: &[u8; 32],
) -> SshEnvCanaries {
    let aws_id = ssh_env_aws_id(node_secret);
    let mut aws_canary = engine.mint_aws_keypair(aws_id);
    aws_canary.created_at_ms = now_unix_ms();

    let sem_id = deterministic_canary_id(node_secret, SSH_README_SEMANTIC_DOMAIN);
    let semantic_nonce = engine.mint_stateless(
        CanaryKind::SemanticNonce,
        sem_id,
        DEFAULT_HTTP_SEMANTIC_SCOPE,
    );

    SshEnvCanaries {
        aws_canary,
        semantic_nonce,
    }
}

pub(crate) fn ssh_env_aws_id(node_secret: &[u8; 32]) -> CanaryId {
    deterministic_canary_id(node_secret, SSH_ENV_AWS_DOMAIN)
}

/// Builds a `russh::Preferred` profile prioritizing hybrid post-quantum KEX algorithms
/// (`mlkem768x25519-sha256`, `sntrup761x25519-sha512`) ahead of classical `curve25519-sha256`.
pub fn build_ssh_preferred() -> Preferred {
    let defaults = Preferred::default();
    let mut kex_list = vec![
        kex::MLKEM768X25519_SHA256,
        kex::SNTRUP761X25519_SHA512_OPENSSH,
        kex::SNTRUP761X25519_SHA512,
        kex::CURVE25519,
    ];
    for algo in defaults.kex.iter() {
        if !kex_list.contains(algo) {
            kex_list.push(*algo);
        }
    }
    Preferred {
        kex: Cow::Owned(kex_list),
        ..defaults
    }
}

fn deterministic_canary_id(node_secret: &[u8; 32], domain: &str) -> CanaryId {
    let digest = blake3::keyed_hash(node_secret, domain.as_bytes());
    let mut id = [0u8; 8];
    id.copy_from_slice(&digest.as_bytes()[..8]);
    CanaryId(id)
}

pub(crate) fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}
