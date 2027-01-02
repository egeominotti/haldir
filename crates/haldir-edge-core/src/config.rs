use std::net::IpAddr;

use haldir_core::{
    AiGuardConfig, BeaconActionMode, DEFAULT_BEACON_PATH_PREFIX, MazeTemplate, TarpitSinkMode,
    WafConfig, WafMode, canonical_ip, canonical_net,
};
use ipnet::IpNet;
use serde::Deserialize;
use thiserror::Error;

pub const DEFAULT_EDGE_MAX_TRACKED_IPS: usize = 4_096;
pub const HARD_MAX_EDGE_TRACKED_IPS: usize = 65_536;
pub const DEFAULT_EDGE_BAN_TTL_SECS: u64 = 3_600;
pub const DEFAULT_EDGE_DLP_MAX_BYTES: usize = 65_536;
pub const HARD_MAX_EDGE_DLP_BYTES: usize = 1_048_576;

#[derive(Debug, Error)]
pub enum EdgeError {
    #[error("invalid edge config JSON: {0}")]
    InvalidJson(String),
    #[error("invalid edge config: {0}")]
    InvalidConfig(String),
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct EdgeConfig {
    pub node_secret_hex: String,
    pub canary_secret_hex: String,
    pub allowed_origin: String,
    pub allowlist_cidrs: Vec<String>,
    pub shadow_mode: bool,
    pub wp_users_decoy: bool,
    pub exploit_traps: bool,
    pub inject_web_canaries: bool,
    pub bait_path_prefix: Option<String>,
    pub waf_enabled: bool,
    pub waf_mode: WafMode,
    pub waf_rate_limit_rpm: u32,
    pub waf_script_probe_threshold: u32,
    pub waf_login_max_attempts: u32,
    pub waf_exclude_paths: Vec<String>,
    pub maze_template: MazeTemplate,
    pub tarpit_sink: TarpitSinkMode,
    pub ban_ttl_secs: u64,
    pub max_tracked_ips: usize,
    pub dlp_enabled: bool,
    pub dlp_block: bool,
    pub dlp_max_scan_bytes: usize,
    pub behavior_kv_enabled: bool,
    pub beacon_enabled: bool,
    pub beacon_path_prefix: String,
    pub beacon_action: BeaconActionMode,
    pub ai_guard_enabled: bool,
    pub ai_guard_paths: Vec<String>,
}

impl Default for EdgeConfig {
    fn default() -> Self {
        Self {
            node_secret_hex: String::new(),
            canary_secret_hex: String::new(),
            allowed_origin: "https://localhost".to_owned(),
            allowlist_cidrs: Vec::new(),
            shadow_mode: false,
            wp_users_decoy: false,
            exploit_traps: true,
            inject_web_canaries: true,
            bait_path_prefix: None,
            waf_enabled: true,
            waf_mode: WafMode::Tarpit,
            waf_rate_limit_rpm: 0,
            waf_script_probe_threshold: 6,
            waf_login_max_attempts: 150,
            waf_exclude_paths: Vec::new(),
            maze_template: MazeTemplate::Enterprise,
            tarpit_sink: TarpitSinkMode::Adaptive,
            ban_ttl_secs: DEFAULT_EDGE_BAN_TTL_SECS,
            max_tracked_ips: DEFAULT_EDGE_MAX_TRACKED_IPS,
            dlp_enabled: false,
            dlp_block: true,
            dlp_max_scan_bytes: DEFAULT_EDGE_DLP_MAX_BYTES,
            behavior_kv_enabled: false,
            beacon_enabled: false,
            beacon_path_prefix: DEFAULT_BEACON_PATH_PREFIX.to_owned(),
            beacon_action: BeaconActionMode::TarpitOnCanary,
            ai_guard_enabled: false,
            ai_guard_paths: Vec::new(),
        }
    }
}

pub(crate) struct ValidatedEdgeConfig {
    pub(crate) raw: EdgeConfig,
    pub(crate) node_secret: [u8; 32],
    pub(crate) canary_secret: [u8; 32],
    pub(crate) allowlist: Vec<IpNet>,
    pub(crate) waf: WafConfig,
}

impl ValidatedEdgeConfig {
    pub(crate) fn from_json(config_json: &str) -> Result<Self, EdgeError> {
        let raw: EdgeConfig = serde_json::from_str(config_json)
            .map_err(|e| EdgeError::InvalidJson(e.to_string()))?;
        let node_secret = decode_secret_32(&raw.node_secret_hex, "nodeSecretHex")?;
        let canary_secret = decode_secret_32(&raw.canary_secret_hex, "canarySecretHex")?;
        if !(raw.allowed_origin.starts_with("http://") || raw.allowed_origin.starts_with("https://"))
        {
            return Err(EdgeError::InvalidConfig(
                "allowedOrigin must start with http:// or https://".to_owned(),
            ));
        }
        if raw.max_tracked_ips == 0 || raw.max_tracked_ips > HARD_MAX_EDGE_TRACKED_IPS {
            return Err(EdgeError::InvalidConfig(format!(
                "maxTrackedIps must be in 1..={HARD_MAX_EDGE_TRACKED_IPS}"
            )));
        }
        if !(60..=604_800).contains(&raw.ban_ttl_secs) {
            return Err(EdgeError::InvalidConfig(
                "banTtlSecs must be in 60..=604800".to_owned(),
            ));
        }
        if !(1024..=HARD_MAX_EDGE_DLP_BYTES).contains(&raw.dlp_max_scan_bytes) {
            return Err(EdgeError::InvalidConfig(format!(
                "dlpMaxScanBytes must be in 1024..={HARD_MAX_EDGE_DLP_BYTES}"
            )));
        }
        let mut allowlist = Vec::with_capacity(raw.allowlist_cidrs.len());
        for cidr_str in &raw.allowlist_cidrs {
            let parsed: IpNet = cidr_str
                .parse()
                .map_err(|e| EdgeError::InvalidConfig(format!("invalid CIDR '{cidr_str}': {e}")))?;
            allowlist.push(canonical_net(parsed));
        }
        let ai_guard = if raw.ai_guard_paths.is_empty() {
            AiGuardConfig { enabled: raw.ai_guard_enabled, ..AiGuardConfig::default() }
        } else {
            AiGuardConfig {
                enabled: raw.ai_guard_enabled,
                paths: raw.ai_guard_paths.clone(),
                ..AiGuardConfig::default()
            }
        };
        ai_guard.validate().map_err(|e| EdgeError::InvalidConfig(e.to_string()))?;
        let waf = WafConfig {
            enabled: raw.waf_enabled,
            mode: raw.waf_mode,
            rate_limit_rpm: raw.waf_rate_limit_rpm,
            rate_guard_max_tracked_ips: raw.max_tracked_ips.max(1024),
            script_probe_threshold: raw.waf_script_probe_threshold,
            login_attempt_limit: raw.waf_login_max_attempts,
            exclude_paths: raw.waf_exclude_paths.clone(),
            response_dlp_enabled: raw.dlp_enabled,
            response_dlp_mode: if raw.dlp_block { WafMode::Block } else { WafMode::Detect },
            ai_guard,
            ..WafConfig::default()
        };
        Ok(Self { raw, node_secret, canary_secret, allowlist, waf })
    }

    pub(crate) fn is_allowlisted(&self, ip: IpAddr) -> bool {
        let canon = canonical_ip(ip);
        self.allowlist.iter().any(|net| net.contains(&canon))
    }
}

fn decode_secret_32(hex_str: &str, field: &str) -> Result<[u8; 32], EdgeError> {
    let trimmed = hex_str.trim();
    if trimmed.len() != 64 || !trimmed.is_ascii() {
        return Err(EdgeError::InvalidConfig(format!(
            "{field} must be exactly 64 hex characters (32 bytes)"
        )));
    }
    let mut out = [0u8; 32];
    for (idx, slot) in out.iter_mut().enumerate() {
        let chunk = trimmed.get(idx * 2..idx * 2 + 2).ok_or_else(|| {
            EdgeError::InvalidConfig(format!("{field} hex slice out of bounds"))
        })?;
        *slot = u8::from_str_radix(chunk, 16)
            .map_err(|_| EdgeError::InvalidConfig(format!("{field} contains non-hex characters")))?;
    }
    Ok(out)
}
