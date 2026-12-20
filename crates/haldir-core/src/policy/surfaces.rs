use std::net::SocketAddr;

use serde::{Deserialize, Serialize};

use crate::tarpit::MazeTemplate;

use super::ConfigError;

/// HTTP/API/MCP and universal proxy check configuration (`[http]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct HttpConfig {
    pub enabled: bool,
    pub listen_addr: String,
    pub admin_listen_addr: String,
    pub check_listen_addr: Option<String>,
    pub upstream_url: Option<String>,
    pub proxy_protocol_v2: bool,
    pub inline_proxy_permits: usize,
    pub max_connections_per_ip: usize,
    pub tarpit_permits: usize,
    pub tarpit_max_body_bytes: usize,
    pub tarpit_idle_timeout_secs: u64,
    pub inject_web_canaries: bool,
    pub exploit_traps: bool,
    pub maze_template: MazeTemplate,
    pub auto_camouflage: bool,
    pub camouflage_probe_url: Option<String>,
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
            check_listen_addr: None,
            upstream_url: None,
            proxy_protocol_v2: false,
            inline_proxy_permits: 1024,
            max_connections_per_ip: 64,
            tarpit_permits: 256,
            tarpit_max_body_bytes: 32_768,
            tarpit_idle_timeout_secs: 30,
            inject_web_canaries: false,
            exploit_traps: false,
            maze_template: MazeTemplate::Enterprise,
            auto_camouflage: false,
            camouflage_probe_url: None,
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
        if let Some(check_addr) = &self.check_listen_addr {
            let trimmed = check_addr.trim();
            if trimmed.is_empty() {
                return Err(ConfigError::InvalidValue {
                    field: "http.check_listen_addr",
                    reason: "must not be empty when set",
                });
            }
            if addrs_conflict(trimmed, &self.admin_listen_addr) {
                return Err(ConfigError::InvalidValue {
                    field: "http.check_listen_addr",
                    reason: "must differ from http.admin_listen_addr",
                });
            }
            if addrs_conflict(trimmed, &self.listen_addr) {
                return Err(ConfigError::InvalidValue {
                    field: "http.check_listen_addr",
                    reason: "must differ from http.listen_addr",
                });
            }
        }
        if let Some(url) = &self.upstream_url
            && url.trim().is_empty()
        {
            return Err(ConfigError::InvalidValue {
                field: "http.upstream_url",
                reason: "must not be empty when set",
            });
        }
        if let Some(url) = &self.camouflage_probe_url
            && url.trim().is_empty()
        {
            return Err(ConfigError::InvalidValue {
                field: "http.camouflage_probe_url",
                reason: "must not be empty when set",
            });
        }
        if self.inline_proxy_permits == 0 {
            return Err(ConfigError::InvalidValue {
                field: "http.inline_proxy_permits",
                reason: "must be > 0",
            });
        }
        if self.max_connections_per_ip == 0 {
            return Err(ConfigError::InvalidValue {
                field: "http.max_connections_per_ip",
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
        match (&self.tls_cert_path, &self.tls_key_path) {
            (Some(cert), Some(key)) => {
                if cert.trim().is_empty() {
                    return Err(ConfigError::InvalidValue {
                        field: "http.tls_cert_path",
                        reason: "must not be empty when set",
                    });
                }
                if key.trim().is_empty() {
                    return Err(ConfigError::InvalidValue {
                        field: "http.tls_key_path",
                        reason: "must not be empty when set",
                    });
                }
            }
            (Some(_), None) => {
                return Err(ConfigError::InvalidValue {
                    field: "http.tls_key_path",
                    reason: "must be set when http.tls_cert_path is configured",
                });
            }
            (None, Some(_)) => {
                return Err(ConfigError::InvalidValue {
                    field: "http.tls_cert_path",
                    reason: "must be set when http.tls_key_path is configured",
                });
            }
            (None, None) => {}
        }
        Ok(())
    }
}

fn addrs_conflict(a: &str, b: &str) -> bool {
    let a = a.trim();
    let b = b.trim();
    match (a.parse::<SocketAddr>(), b.parse::<SocketAddr>()) {
        (Ok(sa), Ok(sb)) => sa.port() != 0 && sb.port() != 0 && sa == sb,
        _ => a == b,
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
