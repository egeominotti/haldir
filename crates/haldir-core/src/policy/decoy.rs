use serde::{Deserialize, Serialize};

use super::ConfigError;

/// Default global concurrent connection cap across all opt-in decoy protocol listeners.
pub const DEFAULT_DECOY_MAX_CONNECTIONS: usize = 64;
/// Default per-IP concurrent connection cap across opt-in decoy protocol listeners.
pub const DEFAULT_DECOY_MAX_CONNECTIONS_PER_IP: usize = 8;
/// Default idle timeout (in seconds) for decoy protocol sessions.
pub const DEFAULT_DECOY_IDLE_TIMEOUT_SECS: u64 = 15;

/// Opt-in network deception service listeners (`[decoy_services]`: Redis, MySQL, PostgreSQL, Elasticsearch).
///
/// Strictly opt-in (`enabled = false` by default) so existing deployments remain
/// untouched unless an operator explicitly enables `[decoy_services]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DecoyServicesConfig {
    pub enabled: bool,
    pub redis_listen_addr: Option<String>,
    pub mysql_listen_addr: Option<String>,
    pub postgres_listen_addr: Option<String>,
    pub elasticsearch_listen_addr: Option<String>,
    pub max_connections: usize,
    pub max_connections_per_ip: usize,
    pub idle_timeout_secs: u64,
}

impl Default for DecoyServicesConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            redis_listen_addr: None,
            mysql_listen_addr: None,
            postgres_listen_addr: None,
            elasticsearch_listen_addr: None,
            max_connections: DEFAULT_DECOY_MAX_CONNECTIONS,
            max_connections_per_ip: DEFAULT_DECOY_MAX_CONNECTIONS_PER_IP,
            idle_timeout_secs: DEFAULT_DECOY_IDLE_TIMEOUT_SECS,
        }
    }
}

impl DecoyServicesConfig {
    /// Validates listener addresses and bounded resource limits for `[decoy_services]`.
    pub fn validate(&self) -> Result<(), ConfigError> {
        if let Some(addr) = &self.redis_listen_addr
            && addr.trim().is_empty()
        {
            return Err(ConfigError::InvalidValue {
                field: "decoy_services.redis_listen_addr",
                reason: "must not be empty when set",
            });
        }
        if let Some(addr) = &self.mysql_listen_addr
            && addr.trim().is_empty()
        {
            return Err(ConfigError::InvalidValue {
                field: "decoy_services.mysql_listen_addr",
                reason: "must not be empty when set",
            });
        }
        if let Some(addr) = &self.postgres_listen_addr
            && addr.trim().is_empty()
        {
            return Err(ConfigError::InvalidValue {
                field: "decoy_services.postgres_listen_addr",
                reason: "must not be empty when set",
            });
        }
        if let Some(addr) = &self.elasticsearch_listen_addr
            && addr.trim().is_empty()
        {
            return Err(ConfigError::InvalidValue {
                field: "decoy_services.elasticsearch_listen_addr",
                reason: "must not be empty when set",
            });
        }
        if self.max_connections == 0 {
            return Err(ConfigError::InvalidValue {
                field: "decoy_services.max_connections",
                reason: "must be > 0",
            });
        }
        if self.max_connections_per_ip == 0 {
            return Err(ConfigError::InvalidValue {
                field: "decoy_services.max_connections_per_ip",
                reason: "must be > 0",
            });
        }
        if self.idle_timeout_secs == 0 {
            return Err(ConfigError::InvalidValue {
                field: "decoy_services.idle_timeout_secs",
                reason: "must be > 0",
            });
        }
        if self.enabled
            && self.redis_listen_addr.is_none()
            && self.mysql_listen_addr.is_none()
            && self.postgres_listen_addr.is_none()
            && self.elasticsearch_listen_addr.is_none()
        {
            return Err(ConfigError::InvalidValue {
                field: "decoy_services",
                reason: "at least one listener address must be set when decoy_services.enabled = true",
            });
        }
        Ok(())
    }
}
