use serde::{Deserialize, Serialize};

use super::ConfigError;

/// Default bounded number of POST/PUT/PATCH body bytes inspected by the opt-in WAF.
pub const DEFAULT_WAF_INSPECT_POST_BODY_BYTES: usize = 8192;

/// Hard upper bound on inspected request body bytes to guarantee O(1) bounded memory/CPU.
pub const MAX_WAF_INSPECT_POST_BODY_BYTES: usize = 65_536;

/// Default per-IP L7 request-per-minute guard when the opt-in WAF is enabled.
pub const DEFAULT_WAF_RATE_LIMIT_RPM: u32 = 120;

/// Default distinct non-core script / 404 probe threshold in a 120s window (`0` disables).
pub const DEFAULT_WAF_SCRIPT_PROBE_THRESHOLD: u32 = 6;

/// Hard upper bound on `waf.script_probe_threshold` to keep per-IP probe slots fixed-size.
pub const MAX_WAF_SCRIPT_PROBE_THRESHOLD: u32 = 32;

/// Default bounded response prefix inspected by the opt-in inline Response Exfiltration / DLP guard.
pub const DEFAULT_RESPONSE_DLP_MAX_BYTES: usize = 65_536;

/// Hard upper bound on inspected response bytes to guarantee bounded O(1) memory/CPU.
pub const MAX_RESPONSE_DLP_MAX_BYTES: usize = 262_144;

/// Enforcement action when the opt-in zero-rule WAF matches a malicious request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WafMode {
    Detect,
    #[default]
    Tarpit,
    Block,
}

impl WafMode {
    /// Returns the canonical snake_case identifier for this WAF mode.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Detect => "detect",
            Self::Tarpit => "tarpit",
            Self::Block => "block",
        }
    }
}

/// Opt-in zero-rule syntactic & behavioral deceptive WAF configuration (`[waf]`).
///
/// Strictly opt-in (`enabled = false` by default) so existing deployments remain
/// untouched unless an operator explicitly enables `[waf]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct WafConfig {
    pub enabled: bool,
    pub mode: WafMode,
    pub syntactic_sqli: bool,
    pub syntactic_xss: bool,
    pub syntactic_shell: bool,
    pub syntactic_xxe: bool,
    pub syntactic_ssti: bool,
    pub syntactic_nosqli: bool,
    pub inspect_multipart: bool,
    pub protocol_anomalies: bool,
    pub inspect_post_body_bytes: usize,
    pub rate_limit_rpm: u32,
    pub script_probe_threshold: u32,
    pub exclude_paths: Vec<String>,
    pub response_dlp_enabled: bool,
    pub response_dlp_mode: WafMode,
    pub response_dlp_max_bytes: usize,
}

impl Default for WafConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            mode: WafMode::Tarpit,
            syntactic_sqli: true,
            syntactic_xss: true,
            syntactic_shell: true,
            syntactic_xxe: true,
            syntactic_ssti: true,
            syntactic_nosqli: true,
            inspect_multipart: true,
            protocol_anomalies: true,
            inspect_post_body_bytes: DEFAULT_WAF_INSPECT_POST_BODY_BYTES,
            rate_limit_rpm: DEFAULT_WAF_RATE_LIMIT_RPM,
            script_probe_threshold: DEFAULT_WAF_SCRIPT_PROBE_THRESHOLD,
            exclude_paths: Vec::new(),
            response_dlp_enabled: false,
            response_dlp_mode: WafMode::Block,
            response_dlp_max_bytes: DEFAULT_RESPONSE_DLP_MAX_BYTES,
        }
    }
}

impl WafConfig {
    /// Validates numeric caps and path exclusion entries for `[waf]`.
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.inspect_post_body_bytes > MAX_WAF_INSPECT_POST_BODY_BYTES {
            return Err(ConfigError::InvalidValue {
                field: "waf.inspect_post_body_bytes",
                reason: "must be <= 65536",
            });
        }
        if self.response_dlp_max_bytes > MAX_RESPONSE_DLP_MAX_BYTES {
            return Err(ConfigError::InvalidValue {
                field: "waf.response_dlp_max_bytes",
                reason: "must be <= 262144",
            });
        }
        if self.script_probe_threshold > MAX_WAF_SCRIPT_PROBE_THRESHOLD {
            return Err(ConfigError::InvalidValue {
                field: "waf.script_probe_threshold",
                reason: "must be <= 32",
            });
        }
        if self.exclude_paths.iter().any(|path| path.trim().is_empty()) {
            return Err(ConfigError::InvalidValue {
                field: "waf.exclude_paths",
                reason: "must not contain blank entries",
            });
        }
        Ok(())
    }
}
