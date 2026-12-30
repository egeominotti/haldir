use serde::{Deserialize, Serialize};

use super::ConfigError;

/// Stateful SSH honeypot configuration (`[ssh]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SshConfig {
    pub enabled: bool,
    pub listen_addr: String,
    pub banner: String,
    pub host_key_path: String,
    pub proxy_protocol_v2: bool,
    pub reject_first_n_auth_attempts: u32,
    pub ssh_tarpit_permits: usize,
    pub max_session_duration_secs: u64,
    /// Optional explicit `"user:password"` decoy credential pairs. When empty, Haldir
    /// deterministically pins exactly 2 realistic weak credentials per node (max 1 per user).
    pub accepted_credentials: Vec<String>,
    /// When `false` (default), rejects all non-canary SSH public keys like a real OpenSSH server.
    pub allow_any_publickey: bool,
}

impl Default for SshConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            listen_addr: "0.0.0.0:2222".to_owned(),
            banner: "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.20".to_owned(),
            host_key_path: "data/ssh_host_ed25519_key".to_owned(),
            proxy_protocol_v2: false,
            reject_first_n_auth_attempts: 1,
            ssh_tarpit_permits: 128,
            max_session_duration_secs: 600,
            accepted_credentials: Vec::new(),
            allow_any_publickey: false,
        }
    }
}

impl SshConfig {
    pub(super) fn validate(&self) -> Result<(), ConfigError> {
        if self.banner.trim().is_empty() {
            return Err(ConfigError::InvalidValue {
                field: "ssh.banner",
                reason: "must not be empty",
            });
        }
        if self.ssh_tarpit_permits == 0 {
            return Err(ConfigError::InvalidValue {
                field: "ssh.ssh_tarpit_permits",
                reason: "must be > 0",
            });
        }
        if self.max_session_duration_secs == 0 {
            return Err(ConfigError::InvalidValue {
                field: "ssh.max_session_duration_secs",
                reason: "must be > 0",
            });
        }
        for entry in &self.accepted_credentials {
            let Some((user, pass)) = entry.split_once(':') else {
                return Err(ConfigError::InvalidValue {
                    field: "ssh.accepted_credentials",
                    reason: "each entry must use `user:password` format",
                });
            };
            if user.is_empty()
                || user.len() > 32
                || !user
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
            {
                return Err(ConfigError::InvalidValue {
                    field: "ssh.accepted_credentials",
                    reason: "username must be 1..=32 ASCII [a-zA-Z0-9._-] characters",
                });
            }
            if pass.is_empty() || pass.len() > 64 || pass.bytes().any(|b| b.is_ascii_control()) {
                return Err(ConfigError::InvalidValue {
                    field: "ssh.accepted_credentials",
                    reason: "password must be 1..=64 printable characters",
                });
            }
        }
        Ok(())
    }
}

/// SQLite WAL persistence configuration (`[storage]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct StorageConfig {
    pub sqlite_path: String,
    pub busy_timeout_ms: u64,
    pub retention_days: u32,
    pub prune_interval_secs: u64,
    /// Newest rows kept in each of `audit_events` and `canary_trips`, whatever their age (0 = no cap).
    pub max_event_rows: u64,
}

impl Default for StorageConfig {
    fn default() -> Self {
        Self {
            sqlite_path: "data/haldir.db".to_owned(),
            busy_timeout_ms: 5000,
            retention_days: 30,
            prune_interval_secs: 3600,
            max_event_rows: 0,
        }
    }
}

impl StorageConfig {
    pub(super) fn validate(&self) -> Result<(), ConfigError> {
        if self.sqlite_path.trim().is_empty() {
            return Err(ConfigError::InvalidValue {
                field: "storage.sqlite_path",
                reason: "must not be empty",
            });
        }
        if self.busy_timeout_ms == 0 {
            return Err(ConfigError::InvalidValue {
                field: "storage.busy_timeout_ms",
                reason: "must be > 0",
            });
        }
        if self.retention_days == 0 {
            return Err(ConfigError::InvalidValue {
                field: "storage.retention_days",
                reason: "must be > 0",
            });
        }
        if self.prune_interval_secs == 0 {
            return Err(ConfigError::InvalidValue {
                field: "storage.prune_interval_secs",
                reason: "must be > 0",
            });
        }
        if self.max_event_rows != 0 && self.max_event_rows < 1_000 {
            return Err(ConfigError::InvalidValue {
                field: "storage.max_event_rows",
                reason: "must be 0 (no cap) or >= 1000",
            });
        }
        Ok(())
    }
}
