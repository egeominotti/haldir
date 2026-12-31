use serde::{Deserialize, Serialize};

use super::ConfigError;

/// Addresses change hands: a history older than this says little about who uses one today.
/// Upper bound of `classifier.offense_decay_secs`.
pub const MAX_OFFENSE_DECAY_SECS: u64 = 30 * 86_400;

/// Cryptographic canary key-rotation and route prefix configuration (`[canary]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct CanaryConfig {
    pub active_key_version: u8,
    pub secret_env: String,
    pub previous_secrets_env: Option<String>,
    pub ingest_secret_env: String,
    pub route_prefix: String,
}

impl Default for CanaryConfig {
    fn default() -> Self {
        Self {
            active_key_version: 1,
            secret_env: "HALDIR_CANARY_SECRET".to_owned(),
            previous_secrets_env: None,
            ingest_secret_env: "HALDIR_INGEST_SECRET".to_owned(),
            route_prefix: "/_internal/canary".to_owned(),
        }
    }
}

impl CanaryConfig {
    pub(super) fn validate(&self) -> Result<(), ConfigError> {
        if !self.route_prefix.starts_with('/') {
            return Err(ConfigError::InvalidValue {
                field: "canary.route_prefix",
                reason: "must start with '/'",
            });
        }
        Ok(())
    }
}

/// Multi-signal actor classification and TTL escalation configuration (`[classifier]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ClassifierConfig {
    pub block_ttl_secs: u64,
    pub tarpit_ttl_secs: u64,
    pub max_ttl_secs: u64,
    /// Quiet time after the last ban of an address before its earlier offences are forgotten.
    pub offense_decay_secs: u64,
    pub scanner_median_interval_ms: u64,
    pub scanner_min_events: usize,
    pub ai_pause_min_ms: u64,
    pub ai_burst_max_ms: u64,
    pub inter_arrival_window: usize,
    pub nat_escalation_sessions: u32,
}

impl Default for ClassifierConfig {
    fn default() -> Self {
        Self {
            block_ttl_secs: 3600,
            tarpit_ttl_secs: 1800,
            max_ttl_secs: 86_400,
            offense_decay_secs: 86_400,
            scanner_median_interval_ms: 150,
            scanner_min_events: 5,
            ai_pause_min_ms: 1500,
            ai_burst_max_ms: 200,
            inter_arrival_window: 16,
            nat_escalation_sessions: 3,
        }
    }
}

impl ClassifierConfig {
    /// `scanner_min_events`, lowered to `inter_arrival_window` when it is above it: no more
    /// intervals than that are kept, so a higher threshold would never be reached.
    pub fn effective_scanner_min_events(&self) -> usize {
        self.scanner_min_events.min(self.inter_arrival_window)
    }

    /// Notice for the operator when the written `scanner_min_events` is not the one in use.
    pub fn scanner_threshold_warning(&self) -> Option<String> {
        let (min_events, window) = (self.scanner_min_events, self.inter_arrival_window);
        (min_events > window).then(|| {
            format!(
                "classifier.scanner_min_events = {min_events} can never be reached with classifier.inter_arrival_window = {window}; {window} is used instead. Raise inter_arrival_window to at least {min_events} to keep the higher threshold"
            )
        })
    }

    pub(super) fn validate(&self) -> Result<(), ConfigError> {
        if self.block_ttl_secs == 0 {
            return Err(ConfigError::InvalidValue {
                field: "classifier.block_ttl_secs",
                reason: "must be > 0",
            });
        }
        if self.tarpit_ttl_secs == 0 {
            return Err(ConfigError::InvalidValue {
                field: "classifier.tarpit_ttl_secs",
                reason: "must be > 0",
            });
        }
        if self.max_ttl_secs < self.block_ttl_secs || self.max_ttl_secs < self.tarpit_ttl_secs {
            return Err(ConfigError::InvalidValue {
                field: "classifier.max_ttl_secs",
                reason: "must be >= block_ttl_secs and >= tarpit_ttl_secs",
            });
        }
        if !(1..=MAX_OFFENSE_DECAY_SECS).contains(&self.offense_decay_secs) {
            return Err(ConfigError::InvalidValue {
                field: "classifier.offense_decay_secs",
                reason: "must be between 1 and 2592000 (30 days)",
            });
        }
        if self.scanner_median_interval_ms == 0 {
            return Err(ConfigError::InvalidValue {
                field: "classifier.scanner_median_interval_ms",
                reason: "must be > 0",
            });
        }
        if self.scanner_min_events < 2 {
            return Err(ConfigError::InvalidValue {
                field: "classifier.scanner_min_events",
                reason: "must be >= 2",
            });
        }
        if self.ai_pause_min_ms == 0 {
            return Err(ConfigError::InvalidValue {
                field: "classifier.ai_pause_min_ms",
                reason: "must be > 0",
            });
        }
        if self.ai_burst_max_ms == 0 {
            return Err(ConfigError::InvalidValue {
                field: "classifier.ai_burst_max_ms",
                reason: "must be > 0",
            });
        }
        if self.inter_arrival_window < 4 {
            return Err(ConfigError::InvalidValue {
                field: "classifier.inter_arrival_window",
                reason: "must be >= 4",
            });
        }
        Ok(())
    }
}

/// Cilium Tetragon kernel event ingestion configuration (`[tetragon]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct TetragonConfig {
    pub enabled: bool,
    pub json_log_path: Option<String>,
    pub grpc_endpoint: Option<String>,
    pub canary_path_prefixes: Vec<String>,
    pub sigkill_policies: Vec<String>,
    pub detect_policies: Vec<String>,
}

impl Default for TetragonConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            json_log_path: None,
            grpc_endpoint: None,
            canary_path_prefixes: vec!["/etc/haldir-canary".to_owned(), "/srv/haldir-canary".to_owned()],
            sigkill_policies: vec![
                "haldir-canary-sigkill".to_owned(),
                "haldir-anti-rce-enforce".to_owned(),
                "haldir-anti-privesc-enforce".to_owned(),
            ],
            detect_policies: vec![
                "haldir-kernel-deception".to_owned(),
                "haldir-anti-rce".to_owned(),
                "haldir-anti-privesc".to_owned(),
                "haldir-planted-canaries".to_owned(),
            ],
        }
    }
}

impl TetragonConfig {
    pub(super) fn validate(&self) -> Result<(), ConfigError> {
        for prefix in &self.canary_path_prefixes {
            if !prefix.starts_with('/')
                || prefix.contains('\0')
                || !has_non_empty_lexical_segments(prefix)
            {
                return Err(ConfigError::InvalidValue {
                    field: "tetragon.canary_path_prefixes",
                    reason: "each entry must be a non-root absolute path starting with '/'",
                });
            }
        }
        Ok(())
    }
}

fn has_non_empty_lexical_segments(prefix: &str) -> bool {
    let mut depth = 0usize;
    for seg in prefix.split('/') {
        match seg {
            "" | "." => {}
            ".." => depth = depth.saturating_sub(1),
            _ => depth = depth.saturating_add(1),
        }
    }
    depth > 0
}
