use std::path::PathBuf;

use thiserror::Error;

/// Errors returned by `haldir-cli` subcommands, secret loading, and runtime orchestration.
#[derive(Debug, Error)]
pub enum CliError {
    #[error("configuration error: {0}")]
    Config(String),
    #[error("secret resolution error: {0}")]
    Secret(String),
    #[error("i/o error at `{path}`: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("CSPRNG error: {0}")]
    Rng(String),
    #[error("key generation error: {0}")]
    Keygen(String),
    #[error("storage error: {0}")]
    Storage(#[from] haldir_storage::StorageError),
    #[error("enforcement error: {0}")]
    Enforce(#[from] haldir_enforce::EnforceError),
    #[error("HTTP server error: {0}")]
    Http(#[from] haldir_http::HttpError),
    #[error("SSH server error: {0}")]
    Ssh(#[from] haldir_ssh::SshError),
    #[error("LLM backend error: {0}")]
    Llm(#[from] haldir_llm::LlmError),
    #[error("connect {addr} failed: {source}")]
    Connect {
        addr: String,
        #[source]
        source: std::io::Error,
    },
    #[error("no answer from {url} within {secs:.1} s")]
    NoAnswer { url: String, secs: f64 },
    #[error("daemon not available at {url}: {reason}")]
    DaemonOffline { url: String, reason: String },
    #[error("{0}")]
    Unban(String),
    #[error("{0}")]
    Reload(String),
    #[error("simulation error: {0}")]
    Sim(String),
    #[error("serialization error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("invalid canary argument: {0}")]
    Canary(String),
    #[error("refusing to overwrite existing path `{0}` (pass --force to replace)")]
    AlreadyExists(PathBuf),
    #[error("runtime task join error: {0}")]
    TaskJoin(String),
}

impl CliError {
    pub fn io(path: impl Into<PathBuf>, source: std::io::Error) -> Self {
        Self::Io {
            path: path.into(),
            source,
        }
    }
}
