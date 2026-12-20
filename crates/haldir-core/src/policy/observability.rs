use serde::{Deserialize, Serialize};

use super::{ConfigError, LogFormat};

/// Default maximum audit JSONL file size before rotation (50 MiB).
pub const DEFAULT_AUDIT_MAX_BYTES: u64 = 50 * 1024 * 1024;
/// Default number of rotated audit JSONL backup files to retain.
pub const DEFAULT_AUDIT_MAX_BACKUPS: usize = 5;
const MAX_AUDIT_BACKUPS: usize = 100;

/// Logging, audit JSONL, and Prometheus metrics configuration (`[observability]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ObservabilityConfig {
    pub log_format: LogFormat,
    pub log_level: String,
    pub metrics_enabled: bool,
    pub audit_jsonl_path: Option<String>,
    pub audit_max_bytes: u64,
    pub audit_max_backups: usize,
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
        Ok(())
    }
}
