use serde::{Deserialize, Serialize};

use super::{ConfigError, LogFormat};

/// Default maximum audit JSONL file size before rotation (50 MiB).
pub const DEFAULT_AUDIT_MAX_BYTES: u64 = 50 * 1024 * 1024;
/// Default number of rotated audit JSONL backup files to retain.
pub const DEFAULT_AUDIT_MAX_BACKUPS: usize = 5;
const MAX_AUDIT_BACKUPS: usize = 100;
/// Default maximum behavioral KV log file size before rotation (25 MiB).
pub const DEFAULT_BEHAVIOR_KV_MAX_BYTES: u64 = 25 * 1024 * 1024;
/// Default number of rotated behavioral KV backup files to retain.
pub const DEFAULT_BEHAVIOR_KV_MAX_BACKUPS: usize = 10;
/// Default allow-session sampling rate in basis points (`10_000` = 100%).
pub const DEFAULT_BEHAVIOR_KV_ALLOW_SAMPLE_BPS: u16 = 10_000;
/// Default bounded async channel capacity for behavioral KV events.
pub const DEFAULT_BEHAVIOR_KV_QUEUE_CAPACITY: usize = 4_096;
const MIN_BEHAVIOR_KV_QUEUE_CAPACITY: usize = 64;
const MAX_BEHAVIOR_KV_QUEUE_CAPACITY: usize = 65_536;

/// Logging, audit JSONL, behavioral KV dataset logging, and Prometheus metrics (`[observability]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ObservabilityConfig {
    pub log_format: LogFormat,
    pub log_level: String,
    pub metrics_enabled: bool,
    pub audit_jsonl_path: Option<String>,
    pub audit_max_bytes: u64,
    pub audit_max_backups: usize,
    pub behavior_kv_path: Option<String>,
    pub behavior_kv_max_bytes: u64,
    pub behavior_kv_max_backups: usize,
    pub behavior_kv_allow_sample_bps: u16,
    pub behavior_kv_queue_capacity: usize,
}

impl Default for ObservabilityConfig {
    fn default() -> Self {
        Self {
            log_format: LogFormat::Json,
            log_level: "info".to_owned(),
            metrics_enabled: true,
            audit_jsonl_path: None,
            audit_max_bytes: DEFAULT_AUDIT_MAX_BYTES,
            audit_max_backups: DEFAULT_AUDIT_MAX_BACKUPS,
            behavior_kv_path: None,
            behavior_kv_max_bytes: DEFAULT_BEHAVIOR_KV_MAX_BYTES,
            behavior_kv_max_backups: DEFAULT_BEHAVIOR_KV_MAX_BACKUPS,
            behavior_kv_allow_sample_bps: DEFAULT_BEHAVIOR_KV_ALLOW_SAMPLE_BPS,
            behavior_kv_queue_capacity: DEFAULT_BEHAVIOR_KV_QUEUE_CAPACITY,
        }
    }
}

impl ObservabilityConfig {
    pub(super) fn validate(&self) -> Result<(), ConfigError> {
        if self.audit_max_bytes == 0 {
            return Err(ConfigError::InvalidValue {
                field: "observability.audit_max_bytes",
                reason: "must be > 0",
            });
        }
        if self.audit_max_backups > MAX_AUDIT_BACKUPS {
            return Err(ConfigError::InvalidValue {
                field: "observability.audit_max_backups",
                reason: "must be <= 100",
            });
        }
        if let Some(path) = self.audit_jsonl_path.as_deref()
            && path.trim().is_empty()
        {
            return Err(ConfigError::InvalidValue {
                field: "observability.audit_jsonl_path",
                reason: "must not be empty when set",
            });
        }
        if let Some(path) = self.behavior_kv_path.as_deref()
            && path.trim().is_empty()
        {
            return Err(ConfigError::InvalidValue {
                field: "observability.behavior_kv_path",
                reason: "must not be empty when set",
            });
        }
        if self.behavior_kv_max_bytes == 0 {
            return Err(ConfigError::InvalidValue {
                field: "observability.behavior_kv_max_bytes",
                reason: "must be > 0",
            });
        }
        if self.behavior_kv_max_backups > MAX_AUDIT_BACKUPS {
            return Err(ConfigError::InvalidValue {
                field: "observability.behavior_kv_max_backups",
                reason: "must be <= 100",
            });
        }
        if self.behavior_kv_allow_sample_bps > 10_000 {
            return Err(ConfigError::InvalidValue {
                field: "observability.behavior_kv_allow_sample_bps",
                reason: "must be <= 10000",
            });
        }
        if !(MIN_BEHAVIOR_KV_QUEUE_CAPACITY..=MAX_BEHAVIOR_KV_QUEUE_CAPACITY)
            .contains(&self.behavior_kv_queue_capacity)
        {
            return Err(ConfigError::InvalidValue {
                field: "observability.behavior_kv_queue_capacity",
                reason: "must be in 64..=65536",
            });
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use crate::HaldirConfig;

    #[test]
    fn behavior_kv_observability_config_validates_bounds_and_defaults() {
        let cfg = HaldirConfig::from_toml(
            r#"
[observability]
behavior_kv_path = "/var/lib/haldir/behavior.kv.gz"
behavior_kv_allow_sample_bps = 2500
behavior_kv_max_bytes = 1048576
behavior_kv_max_backups = 4
behavior_kv_queue_capacity = 512
"#,
        )
        .expect("valid behavior kv config");
        assert_eq!(cfg.observability.behavior_kv_path.as_deref(), Some("/var/lib/haldir/behavior.kv.gz"));
        assert_eq!(cfg.observability.behavior_kv_allow_sample_bps, 2500);

        assert!(HaldirConfig::from_toml("[observability]\nbehavior_kv_path = \"  \"\n").is_err());
        assert!(HaldirConfig::from_toml("[observability]\nbehavior_kv_allow_sample_bps = 10001\n").is_err());
        assert!(HaldirConfig::from_toml("[observability]\nbehavior_kv_max_bytes = 0\n").is_err());
        assert!(HaldirConfig::from_toml("[observability]\nbehavior_kv_queue_capacity = 16\n").is_err());
    }
}
