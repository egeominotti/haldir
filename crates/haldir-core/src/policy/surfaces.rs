use serde::{Deserialize, Serialize};

use super::ConfigError;

/// HTTP/API/MCP and universal proxy check configuration (`[http]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct HttpConfig {
    pub enabled: bool,
    pub listen_addr: String,
    pub admin_listen_addr: String,
    pub upstream_url: Option<String>,
    pub proxy_protocol_v2: bool,
    pub inline_proxy_permits: usize,
    pub tarpit_permits: usize,
    pub tarpit_max_body_bytes: usize,
    pub tarpit_idle_timeout_secs: u64,
    pub inject_web_canaries: bool,
    pub allowed_origin: String,
    pub tls_cert_path: Option<String>,
    pub tls_key_path: Option<String>,
}

impl Default for HttpConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            listen_addr: "0.0.0.0:8080".to_owned(),
            admin_listen_addr: "127.0.0.1:9090".to_owned(),
            upstream_url: None,
            proxy_protocol_v2: false,
            inline_proxy_permits: 1024,
            tarpit_permits: 256,
            tarpit_max_body_bytes: 32_768,
            tarpit_idle_timeout_secs: 30,
            inject_web_canaries: false,
            allowed_origin: "http://127.0.0.1:8080".to_owned(),
            tls_cert_path: None,
            tls_key_path: None,
        }
    }
}

impl HttpConfig {
    pub(super) fn validate(&self) -> Result<(), ConfigError> {
        if self.listen_addr.trim().is_empty() {
            return Err(ConfigError::InvalidValue {
                field: "http.listen_addr",
                reason: "must not be empty",
            });
        }
        if self.admin_listen_addr.trim().is_empty() {
            return Err(ConfigError::InvalidValue {
                field: "http.admin_listen_addr",
                reason: "must not be empty",
            });
        }
        if let Some(url) = &self.upstream_url
            && url.trim().is_empty()
        {
            return Err(ConfigError::InvalidValue {
                field: "http.upstream_url",
                reason: "must not be empty when set",
            });
        }
        if self.inline_proxy_permits == 0 {
            return Err(ConfigError::InvalidValue {
                field: "http.inline_proxy_permits",
                reason: "must be > 0",
            });
        }
        if self.tarpit_permits == 0 {
            return Err(ConfigError::InvalidValue {
                field: "http.tarpit_permits",
                reason: "must be > 0",
            });
        }
        if self.tarpit_max_body_bytes == 0 {
            return Err(ConfigError::InvalidValue {
                field: "http.tarpit_max_body_bytes",
                reason: "must be > 0",
            });
        }
        if self.tarpit_idle_timeout_secs == 0 {
            return Err(ConfigError::InvalidValue {
                field: "http.tarpit_idle_timeout_secs",
                reason: "must be > 0",
            });
        }
        if self.tls_cert_path.is_some() || self.tls_key_path.is_some() {
            return Err(ConfigError::InvalidValue {
                field: "http.tls_cert_path",
                reason: "native HTTP TLS is not implemented in v1; terminate TLS 1.3 (X25519MLKEM768) at the upstream reverse proxy (see deploy/proxies/) and omit tls_cert_path/tls_key_path",
            });
        }
        Ok(())
    }
}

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
}

impl Default for SshConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            listen_addr: "0.0.0.0:2222".to_owned(),
            banner: "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13".to_owned(),
            host_key_path: "data/ssh_host_ed25519_key".to_owned(),
            proxy_protocol_v2: false,
            reject_first_n_auth_attempts: 1,
            ssh_tarpit_permits: 128,
            max_session_duration_secs: 600,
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
}

impl Default for StorageConfig {
    fn default() -> Self {
        Self {
            sqlite_path: "data/haldir.db".to_owned(),
            busy_timeout_ms: 5000,
            retention_days: 30,
            prune_interval_secs: 3600,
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
        Ok(())
    }
}
