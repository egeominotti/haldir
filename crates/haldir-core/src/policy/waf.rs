use serde::{Deserialize, Serialize};

use super::ConfigError;
use crate::waf::AiGuardConfig;

/// Default bounded number of POST/PUT/PATCH body bytes inspected by the opt-in WAF.
pub const DEFAULT_WAF_INSPECT_POST_BODY_BYTES: usize = 8192;

/// Hard upper bound on inspected request body bytes to guarantee O(1) bounded memory/CPU.
pub const MAX_WAF_INSPECT_POST_BODY_BYTES: usize = 65_536;

/// Default per-IP L7 request-per-minute guard when the opt-in WAF is enabled.
pub const DEFAULT_WAF_RATE_LIMIT_RPM: u32 = 120;

/// Default hard cap on simultaneously tracked client IPs in `AdaptiveRateGuard`.
pub const DEFAULT_WAF_RATE_GUARD_MAX_TRACKED_IPS: usize = 8_192;

/// Minimum allowed value for `waf.rate_guard_max_tracked_ips`.
pub const MIN_WAF_RATE_GUARD_MAX_TRACKED_IPS: usize = 1_024;

/// Maximum allowed value for `waf.rate_guard_max_tracked_ips` (bounded O(1) memory on high-traffic sites).
pub const HARD_MAX_WAF_RATE_GUARD_MAX_TRACKED_IPS: usize = 131_072;

/// Default distinct non-core script / 404 probe threshold in a 120s window (`0` disables).
pub const DEFAULT_WAF_SCRIPT_PROBE_THRESHOLD: u32 = 6;

/// Hard upper bound on `waf.script_probe_threshold` to keep per-IP probe slots fixed-size.
pub const MAX_WAF_SCRIPT_PROBE_THRESHOLD: u32 = 32;

/// Default credential submissions allowed per client in a rolling 24 hours (`0` disables).
///
/// The slowest attack seen in production, 400 attempts in 44 hours from one address, makes 218 a
/// day; an office of 60 signing in twice a day with 1 in 10 mistyped makes 132.
pub const DEFAULT_WAF_LOGIN_ATTEMPT_LIMIT: u32 = 150;

/// Hard upper bound on `waf.login_attempt_limit`, well inside the guard's per-hour counters.
pub const MAX_WAF_LOGIN_ATTEMPT_LIMIT: u32 = 10_000;

/// Hard upper bound on entries in each `waf.login_*_paths` list, so matching stays cheap.
pub const MAX_WAF_LOGIN_PATH_ENTRIES: usize = 64;

/// Names of interactive sign-in endpoints across common stacks.
const DEFAULT_LOGIN_PATHS: [&str; 9] = [
    "login", "log-in", "log_in", "signin", "sign-in", "sign_in", "logon", "loginpost", "wp-login",
];

/// Endpoints where plugins and mobile apps legitimately outnumber a slow attack.
const DEFAULT_LOGIN_OBSERVE_PATHS: [&str; 1] = ["xmlrpc"];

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
    pub rate_guard_max_tracked_ips: usize,
    pub script_probe_threshold: u32,
    pub login_attempt_limit: u32,
    pub login_paths: Vec<String>,
    pub login_extra_paths: Vec<String>,
    pub login_observe_paths: Vec<String>,
    pub exclude_paths: Vec<String>,
    pub response_dlp_enabled: bool,
    pub response_dlp_mode: WafMode,
    pub response_dlp_max_bytes: usize,
    pub ai_guard: AiGuardConfig,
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
            rate_guard_max_tracked_ips: DEFAULT_WAF_RATE_GUARD_MAX_TRACKED_IPS,
            script_probe_threshold: DEFAULT_WAF_SCRIPT_PROBE_THRESHOLD,
            login_attempt_limit: DEFAULT_WAF_LOGIN_ATTEMPT_LIMIT,
            login_paths: DEFAULT_LOGIN_PATHS.map(str::to_owned).to_vec(),
            login_extra_paths: Vec::new(),
            login_observe_paths: DEFAULT_LOGIN_OBSERVE_PATHS.map(str::to_owned).to_vec(),
            exclude_paths: Vec::new(),
            response_dlp_enabled: false,
            response_dlp_mode: WafMode::Block,
            response_dlp_max_bytes: DEFAULT_RESPONSE_DLP_MAX_BYTES,
            ai_guard: AiGuardConfig::default(),
        }
    }
}

impl WafConfig {
    /// Notice for the operator when `exclude_paths` switches the WAF off for every path.
    pub fn exclusion_warning(&self) -> Option<String> {
        let everything = |path: &&String| crate::waf::is_path_excluded("/", std::slice::from_ref(*path));
        let path = self.exclude_paths.iter().find(everything).filter(|_| self.enabled)?;
        Some(format!("waf.exclude_paths contains {path:?}, which stands for the whole site: the WAF inspects no request"))
    }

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
        if !(MIN_WAF_RATE_GUARD_MAX_TRACKED_IPS..=HARD_MAX_WAF_RATE_GUARD_MAX_TRACKED_IPS)
            .contains(&self.rate_guard_max_tracked_ips)
        {
            return Err(ConfigError::InvalidValue {
                field: "waf.rate_guard_max_tracked_ips",
                reason: "must be within 1024..=131072",
            });
        }
        if self.script_probe_threshold > MAX_WAF_SCRIPT_PROBE_THRESHOLD {
            return Err(ConfigError::InvalidValue {
                field: "waf.script_probe_threshold",
                reason: "must be <= 32",
            });
        }
        if self.login_attempt_limit > MAX_WAF_LOGIN_ATTEMPT_LIMIT {
            return Err(ConfigError::InvalidValue {
                field: "waf.login_attempt_limit",
                reason: "must be <= 10000",
            });
        }
        validate_login_paths("waf.login_paths", &self.login_paths)?;
        validate_login_paths("waf.login_extra_paths", &self.login_extra_paths)?;
        validate_login_paths("waf.login_observe_paths", &self.login_observe_paths)?;
        if self.exclude_paths.iter().any(|path| path.trim().is_empty()) {
            return Err(ConfigError::InvalidValue {
                field: "waf.exclude_paths",
                reason: "must not contain blank entries",
            });
        }
        self.ai_guard.validate()?;
        Ok(())
    }
}

/// Rejects entries that could never match, so a typo fails at startup instead of silently
/// leaving a login endpoint unguarded.
fn validate_login_paths(field: &'static str, entries: &[String]) -> Result<(), ConfigError> {
    if entries.len() > MAX_WAF_LOGIN_PATH_ENTRIES {
        return Err(ConfigError::InvalidValue { field, reason: "must have at most 64 entries" });
    }
    let malformed = |entry: &String| {
        let e = entry.trim();
        e.is_empty()
            || e.contains(['?', '#', '%', ';', '*', '\\'])
            || (!e.starts_with('/') && e.contains('/'))
    };
    if entries.iter().any(malformed) {
        return Err(ConfigError::InvalidValue {
            field,
            reason: "entries must be a bare name (\"login\") or a full path (\"/account/login\"), \
                     without query, wildcard or percent-encoding",
        });
    }
    Ok(())
}
