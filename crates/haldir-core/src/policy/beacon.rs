use serde::{Deserialize, Serialize};

use crate::beacon::{BeaconActionMode, DEFAULT_BEACON_PATH_PREFIX};

use super::ConfigError;

/// Opt-in passive browser micro-sensor configuration (`[http.beacon]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct BeaconConfig {
    /// Disabled by default so existing deployments remain completely untouched.
    pub enabled: bool,
    /// Public path prefix serving `<prefix>/b.js`, `<prefix>/n`, and accepting `POST <prefix>/t`.
    pub path_prefix: String,
    /// Hybrid default `tarpit_on_canary`: telemetry on automation, tarpit only on hard DOM honeypot trip.
    pub action: BeaconActionMode,
}

impl Default for BeaconConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            path_prefix: DEFAULT_BEACON_PATH_PREFIX.to_owned(),
            action: BeaconActionMode::TarpitOnCanary,
        }
    }
}

impl BeaconConfig {
    pub(super) fn validate(&self) -> Result<(), ConfigError> {
        let trimmed = self.path_prefix.trim();
        let valid = !trimmed.is_empty()
            && trimmed != "/"
            && trimmed.len() <= 64
            && trimmed.starts_with('/')
            && !trimmed.contains("..")
            && !trimmed.starts_with("/_haldir/check")
            && !trimmed.starts_with("/_haldir/admin")
            && !trimmed.bytes().any(|b| {
                b.is_ascii_control()
                    || b.is_ascii_whitespace()
                    || matches!(b, b'\\' | b'?' | b'#' | b'<' | b'>' | b'"' | b'\'')
            });
        if !valid {
            return Err(ConfigError::InvalidValue {
                field: "http.beacon.path_prefix",
                reason: "must start with `/`, be 2..=64 safe path chars, and not collide with /_haldir/check or /_haldir/admin",
            });
        }
        Ok(())
    }
}
