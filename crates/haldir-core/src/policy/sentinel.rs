use serde::{Deserialize, Serialize};

use super::ConfigError;

/// Default Unix Domain Socket path for the opt-in `haldir-sentinel` sidecar.
pub const DEFAULT_SENTINEL_SOCKET_PATH: &str = "/run/haldir/sentinel.sock";
/// Default environment variable holding the shared BLAKE3 verdict MAC key or keyfile path.
pub const DEFAULT_SENTINEL_SECRET_ENV: &str = "HALDIR_SENTINEL_SECRET";
/// Default minimum classifier probability to emit an audit record in shadow/tarpit mode.
pub const DEFAULT_SENTINEL_SHADOW_THRESHOLD: f64 = 0.75;
/// Default minimum classifier probability to enforce a tarpit action in `tarpit` mode.
pub const DEFAULT_SENTINEL_TARPIT_THRESHOLD: f64 = 0.92;
/// Default anomaly MSE floor (`0.0` trusts the signed `.hmdl` calibrated threshold).
pub const DEFAULT_SENTINEL_ANOMALY_MSE_THRESHOLD: f64 = 0.0;
/// Default minimum window length before accepting sidecar verdicts.
pub const DEFAULT_SENTINEL_MIN_WINDOW_EVENTS: u8 = 6;
/// Default behavioral tarpit TTL in seconds (capped by `classifier.max_ttl_secs`).
pub const DEFAULT_SENTINEL_TARPIT_TTL_SECS: u64 = 1800;
/// Default bounded non-blocking channel capacity between Haldir and the sidecar bridge.
pub const DEFAULT_SENTINEL_QUEUE_CAPACITY: usize = 2048;

/// Lower bound for `sentinel.shadow_threshold`.
pub const MIN_SENTINEL_SHADOW_THRESHOLD: f64 = 0.50;
/// Upper bound for `sentinel.tarpit_threshold`.
pub const MAX_SENTINEL_TARPIT_THRESHOLD: f64 = 0.999;
/// Lower bound for `sentinel.min_window_events`.
pub const MIN_SENTINEL_WINDOW_EVENTS: u8 = 4;
/// Upper bound for `sentinel.min_window_events`.
pub const MAX_SENTINEL_WINDOW_EVENTS: u8 = 32;
/// Lower bound for `sentinel.queue_capacity`.
pub const MIN_SENTINEL_QUEUE_CAPACITY: usize = 64;
/// Upper bound for `sentinel.queue_capacity`.
pub const MAX_SENTINEL_QUEUE_CAPACITY: usize = 16_384;

/// Operating enforcement mode for the opt-in `haldir-sentinel` behavioral sidecar.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SentinelMode {
    #[default]
    Shadow,
    Tarpit,
}

impl SentinelMode {
    /// Returns the canonical snake_case identifier for this sentinel mode.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Shadow => "shadow",
            Self::Tarpit => "tarpit",
        }
    }
}

/// Opt-in Edge AI behavioral micro-sidecar configuration (`[sentinel]`).
///
/// Strictly opt-in (`enabled = false`, `mode = "shadow"` by default) so existing
/// deployments remain untouched unless an operator explicitly enables `[sentinel]`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SentinelConfig {
    pub enabled: bool,
    pub socket_path: String,
    pub mode: SentinelMode,
    pub secret_env: String,
    pub shadow_threshold: f64,
    pub tarpit_threshold: f64,
    pub anomaly_enforce: bool,
    pub anomaly_mse_threshold: f64,
    pub min_window_events: u8,
    pub tarpit_ttl_secs: u64,
    pub queue_capacity: usize,
}

fn canonical_f64_bits(v: f64) -> u64 {
    if v == 0.0 {
        0.0_f64.to_bits()
    } else {
        v.to_bits()
    }
}

impl PartialEq for SentinelConfig {
    fn eq(&self, other: &Self) -> bool {
        self.enabled == other.enabled
            && self.socket_path == other.socket_path
            && self.mode == other.mode
            && self.secret_env == other.secret_env
            && canonical_f64_bits(self.shadow_threshold) == canonical_f64_bits(other.shadow_threshold)
            && canonical_f64_bits(self.tarpit_threshold) == canonical_f64_bits(other.tarpit_threshold)
            && self.anomaly_enforce == other.anomaly_enforce
            && canonical_f64_bits(self.anomaly_mse_threshold)
                == canonical_f64_bits(other.anomaly_mse_threshold)
            && self.min_window_events == other.min_window_events
            && self.tarpit_ttl_secs == other.tarpit_ttl_secs
            && self.queue_capacity == other.queue_capacity
    }
}

impl Eq for SentinelConfig {}

impl Default for SentinelConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            socket_path: DEFAULT_SENTINEL_SOCKET_PATH.to_owned(),
            mode: SentinelMode::Shadow,
            secret_env: DEFAULT_SENTINEL_SECRET_ENV.to_owned(),
            shadow_threshold: DEFAULT_SENTINEL_SHADOW_THRESHOLD,
            tarpit_threshold: DEFAULT_SENTINEL_TARPIT_THRESHOLD,
            anomaly_enforce: false,
            anomaly_mse_threshold: DEFAULT_SENTINEL_ANOMALY_MSE_THRESHOLD,
            min_window_events: DEFAULT_SENTINEL_MIN_WINDOW_EVENTS,
            tarpit_ttl_secs: DEFAULT_SENTINEL_TARPIT_TTL_SECS,
            queue_capacity: DEFAULT_SENTINEL_QUEUE_CAPACITY,
        }
    }
}

impl SentinelConfig {
    /// Validates threshold ordering, numeric bounds, and required paths when enabled.
    pub fn validate(&self) -> Result<(), ConfigError> {
        if !self.shadow_threshold.is_finite()
            || self.shadow_threshold < MIN_SENTINEL_SHADOW_THRESHOLD
        {
            return Err(ConfigError::InvalidValue {
                field: "sentinel.shadow_threshold",
                reason: "must be finite and >= 0.50",
            });
        }
        if !self.tarpit_threshold.is_finite()
            || self.tarpit_threshold > MAX_SENTINEL_TARPIT_THRESHOLD
        {
            return Err(ConfigError::InvalidValue {
                field: "sentinel.tarpit_threshold",
                reason: "must be finite and <= 0.999",
            });
        }
        if self.shadow_threshold > self.tarpit_threshold {
            return Err(ConfigError::InvalidValue {
                field: "sentinel.shadow_threshold",
                reason: "must be <= sentinel.tarpit_threshold",
            });
        }
        if !self.anomaly_mse_threshold.is_finite() || self.anomaly_mse_threshold < 0.0 {
            return Err(ConfigError::InvalidValue {
                field: "sentinel.anomaly_mse_threshold",
                reason: "must be finite and >= 0.0",
            });
        }
        if !(MIN_SENTINEL_WINDOW_EVENTS..=MAX_SENTINEL_WINDOW_EVENTS)
            .contains(&self.min_window_events)
        {
            return Err(ConfigError::InvalidValue {
                field: "sentinel.min_window_events",
                reason: "must be within 4..=32",
            });
        }
        if self.tarpit_ttl_secs == 0 {
            return Err(ConfigError::InvalidValue {
                field: "sentinel.tarpit_ttl_secs",
                reason: "must be > 0",
            });
        }
        if !(MIN_SENTINEL_QUEUE_CAPACITY..=MAX_SENTINEL_QUEUE_CAPACITY)
            .contains(&self.queue_capacity)
        {
            return Err(ConfigError::InvalidValue {
                field: "sentinel.queue_capacity",
                reason: "must be within 64..=16384",
            });
        }
        if self.enabled && self.socket_path.trim().is_empty() {
            return Err(ConfigError::InvalidValue {
                field: "sentinel.socket_path",
                reason: "must not be empty when sentinel.enabled = true",
            });
        }
        if self.enabled && self.secret_env.trim().is_empty() {
            return Err(ConfigError::InvalidValue {
                field: "sentinel.secret_env",
                reason: "must not be empty when sentinel.enabled = true",
            });
        }
        Ok(())
    }
}
