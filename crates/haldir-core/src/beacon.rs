//! Pure Sans-IO browser automation & DOM-canary beacon nonce verification and scoring.

use std::net::IpAddr;

use haldir_sentinel_proto::features::{
    FLAG_BEACON_ANOMALOUS_TIMING, FLAG_BEACON_CDP_AUTOMATION, FLAG_BEACON_DOM_CANARY,
    FLAG_BEACON_HEADLESS_RENDER, FLAG_BEACON_SYNTHETIC_INPUT, FLAG_BEACON_UA_MISMATCH,
    FLAG_BEACON_VERIFIED, FLAG_BEACON_WEBDRIVER,
};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq as _;
use thiserror::Error;

use crate::actor::canonical_ip;

pub use crate::beacon_js::BEACON_JS_MIN;

pub const DEFAULT_BEACON_PATH_PREFIX: &str = "/_haldir/b";
pub const MAX_BEACON_PAYLOAD_BYTES: usize = 2_048;
pub const BEACON_NONCE_WINDOW_MS: u64 = 120_000;
const BEACON_NONCE_KEY_CTX: &str = "haldir-beacon-nonce-v1";
const NONCE_MAC_BYTES: usize = 12;

/// Action policy when a verified `@haldir/beacon` telemetry report indicates automation or DOM canary interaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BeaconActionMode {
    /// Telemetry-only (`behavior.kv.gz` + Sentinel `flags` bits `8..=15`); never directly tarpits.
    Observe,
    /// Hybrid safe default: telemetry on automation signals, immediate tarpit ONLY on hard DOM honeypot trip.
    #[default]
    TarpitOnCanary,
    /// Tarpit on hard DOM honeypot trip OR >= 70 combined multi-signal automation score.
    TarpitOnAutomation,
}

impl BeaconActionMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Observe => "observe",
            Self::TarpitOnCanary => "tarpit_on_canary",
            Self::TarpitOnAutomation => "tarpit_on_automation",
        }
    }
}

/// Compact wire payload submitted by `haldir-beacon.js` (`POST <prefix>/t`).
#[derive(Debug, Clone, Deserialize)]
pub struct BeaconReport {
    /// Signed stateless nonce (`<bucket_hex>.<24-hex-mac>`).
    pub n: String,
    /// `navigator.webdriver` or prototype override detected.
    #[serde(default)]
    pub w: bool,
    /// Playwright / Puppeteer / Selenium / CDP global artifacts detected.
    #[serde(default)]
    pub c: bool,
    /// Headless viewport / empty-languages / HeadlessChrome marker detected.
    #[serde(default)]
    pub h: bool,
    /// Browser-reported `navigator.userAgent` (bounded to 256 bytes).
    #[serde(default)]
    pub u: Option<String>,
    /// Browser-reported `navigator.platform` / `userAgentData.platform` (bounded to 64 bytes).
    #[serde(default)]
    pub p: Option<String>,
    /// Synthetic (`isTrusted == false`) or zero-pointer click burst detected.
    #[serde(default)]
    pub s: bool,
    /// Invisible ARIA-hidden DOM honeypot field interacted with (hard canary).
    #[serde(default)]
    pub d: bool,
    /// Page dwell time in milliseconds before beacon flush.
    #[serde(default)]
    pub t: u32,
    /// Count of trusted human pointer/scroll/keyboard interactions observed.
    #[serde(default)]
    pub m: u16,
}

/// Deterministic evaluation outcome for one verified browser beacon payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BeaconEvaluation {
    /// Bitmask covering `FLAG_BEACON_VERIFIED` (`1<<8`) plus triggered bits `9..=15`.
    pub flags: u32,
    /// Combined automation confidence score (`0..=100`).
    pub automation_score: u8,
    /// True if an invisible DOM honeypot field/link was interacted with.
    pub dom_canary_tripped: bool,
    /// True if the active [`BeaconActionMode`] requests tarpit containment (allowlist/shadow still apply).
    pub should_tarpit: bool,
    /// Stable zero-PII audit / behavioral KV reason token.
    pub reason: &'static str,
}

/// Validation failures for incoming beacon submissions (callers still answer `204` fail-open).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum BeaconError {
    #[error("beacon payload exceeds 2048-byte limit")]
    PayloadTooLarge,
    #[error("invalid beacon JSON payload")]
    InvalidJson,
    #[error("missing, expired, or invalid beacon nonce")]
    InvalidNonce,
}

/// Mints a stateless, short-lived BLAKE3-authenticated nonce bound to `(ip_prefix, ua, 2m bucket)`.
pub fn mint_beacon_nonce(
    node_secret: &[u8; 32],
    client_ip: IpAddr,
    http_user_agent: Option<&str>,
    now_ms: u64,
) -> String {
    let bucket = now_ms / BEACON_NONCE_WINDOW_MS;
    let mac = compute_nonce_mac(node_secret, bucket, client_ip, http_user_agent);
    let mut out = String::with_capacity(42);
    use std::fmt::Write as _;
    let _ = write!(&mut out, "{bucket:x}.");
    for b in mac {
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// Verifies a beacon nonce in constant time across the current and previous 2-minute window (`<= 4m` grace).
pub fn verify_beacon_nonce(
    node_secret: &[u8; 32],
    client_ip: IpAddr,
    http_user_agent: Option<&str>,
    nonce: &str,
    now_ms: u64,
) -> bool {
    let Some((bucket_hex, mac_hex)) = nonce.trim().split_once('.') else {
        return false;
    };
    if bucket_hex.is_empty() || bucket_hex.len() > 16 || mac_hex.len() != NONCE_MAC_BYTES * 2 {
        return false;
    }
    let Ok(bucket) = u64::from_str_radix(bucket_hex, 16) else {
        return false;
    };
    let current = now_ms / BEACON_NONCE_WINDOW_MS;
    if bucket > current || current.saturating_sub(bucket) > 1 {
        return false;
    }
    let Some(provided) = decode_mac_12(mac_hex) else {
        return false;
    };
    let expected = compute_nonce_mac(node_secret, bucket, client_ip, http_user_agent);
    bool::from(provided.ct_eq(&expected))
}

/// Validates and scores one raw `POST <prefix>/t` JSON beacon payload.
pub fn evaluate_beacon_payload(
    node_secret: &[u8; 32],
    client_ip: IpAddr,
    http_user_agent: Option<&str>,
    raw_bytes: &[u8],
    now_ms: u64,
    mode: BeaconActionMode,
) -> Result<BeaconEvaluation, BeaconError> {
    if raw_bytes.len() > MAX_BEACON_PAYLOAD_BYTES {
        return Err(BeaconError::PayloadTooLarge);
    }
    let report: BeaconReport =
        serde_json::from_slice(raw_bytes).map_err(|_| BeaconError::InvalidJson)?;
    if !verify_beacon_nonce(node_secret, client_ip, http_user_agent, &report.n, now_ms) {
        return Err(BeaconError::InvalidNonce);
    }

    let mut flags = FLAG_BEACON_VERIFIED;
    let mut score: u16 = 0;

    if report.w {
        flags |= FLAG_BEACON_WEBDRIVER;
        score += 45;
    }
    if report.c {
        flags |= FLAG_BEACON_CDP_AUTOMATION;
        score += 45;
    }
    if report.h {
        flags |= FLAG_BEACON_HEADLESS_RENDER;
        score += 25;
    }
    if ua_mismatches_http(http_user_agent, report.u.as_deref()) {
        flags |= FLAG_BEACON_UA_MISMATCH;
        score += 30;
    }
    if report.s {
        flags |= FLAG_BEACON_SYNTHETIC_INPUT;
        score += 25;
    }
    if report.d {
        flags |= FLAG_BEACON_DOM_CANARY;
        score += 100;
    }
    // Impossibly fast interaction or bot-tripped zero-dwell submission with zero human moves.
    let fast_canary = report.d && report.t < 20;
    let fast_auto = (report.w || report.c || report.s) && report.t < 15;
    if report.m == 0 && (fast_canary || fast_auto) {
        flags |= FLAG_BEACON_ANOMALOUS_TIMING;
        score += 15;
    }

    let automation_score = score.min(100) as u8;
    let should_tarpit = match mode {
        BeaconActionMode::Observe => false,
        BeaconActionMode::TarpitOnCanary => report.d,
        BeaconActionMode::TarpitOnAutomation => report.d || automation_score >= 70,
    };
    let reason = if report.d {
        "beacon:dom_canary"
    } else if automation_score >= 45 {
        "beacon:automation"
    } else if automation_score > 0 {
        "beacon:suspicious"
    } else {
        "beacon:human"
    };

    Ok(BeaconEvaluation {
        flags,
        automation_score,
        dom_canary_tripped: report.d,
        should_tarpit,
        reason,
    })
}

/// Renders a drop-in HTML snippet (`<script defer>` + ARIA-hidden DOM honeypot) for operators.
pub fn format_beacon_html_snippet(path_prefix: &str) -> String {
    let prefix = path_prefix.trim().trim_end_matches('/');
    let prefix = if prefix.is_empty() { DEFAULT_BEACON_PATH_PREFIX } else { prefix };
    format!(
        "<script defer src=\"{prefix}/b.js\" data-prefix=\"{prefix}\"></script>\n\
         <!-- Optional static DOM honeypot inside forms (auto-injected if omitted) -->\n\
         <input type=\"text\" name=\"_hp_ref\" tabindex=\"-1\" autocomplete=\"off\" aria-hidden=\"true\" data-haldir-hp=\"1\" style=\"position:fixed;left:-9999px;top:-9999px;width:1px;height:1px;opacity:0;pointer-events:none\">\n"
    )
}

fn ua_mismatches_http(http_ua: Option<&str>, js_ua: Option<&str>) -> bool {
    let (Some(http), Some(js)) = (http_ua.map(str::trim), js_ua.map(str::trim)) else {
        return false;
    };
    if http.is_empty() || js.is_empty() {
        return false;
    }
    let http_prefix = http.get(..http.len().min(256)).unwrap_or(http);
    let js_prefix = js.get(..js.len().min(256)).unwrap_or(js);
    !http_prefix.eq_ignore_ascii_case(js_prefix)
}

fn compute_nonce_mac(
    node_secret: &[u8; 32],
    bucket: u64,
    client_ip: IpAddr,
    http_user_agent: Option<&str>,
) -> [u8; NONCE_MAC_BYTES] {
    let key = blake3::derive_key(BEACON_NONCE_KEY_CTX, node_secret);
    let mut hasher = blake3::Hasher::new_keyed(&key);
    hasher.update(&bucket.to_le_bytes());
    let mut ip_bytes = match canonical_ip(client_ip) {
        IpAddr::V4(v4) => v4.to_ipv6_mapped().octets(),
        IpAddr::V6(v6) => v6.octets(),
    };
    if !(ip_bytes[..10] == [0u8; 10] && ip_bytes[10] == 0xff && ip_bytes[11] == 0xff) {
        ip_bytes[8..16].fill(0);
    }
    hasher.update(&ip_bytes);
    if let Some(ua) = http_user_agent.map(str::trim).filter(|s| !s.is_empty()) {
        let cap = ua.get(..ua.len().min(256)).unwrap_or(ua);
        hasher.update(cap.as_bytes());
    }
    let digest = hasher.finalize();
    let mut out = [0u8; NONCE_MAC_BYTES];
    out.copy_from_slice(&digest.as_bytes()[..NONCE_MAC_BYTES]);
    out
}

fn decode_mac_12(hex: &str) -> Option<[u8; NONCE_MAC_BYTES]> {
    if !hex.is_ascii() || hex.len() != NONCE_MAC_BYTES * 2 {
        return None;
    }
    let mut out = [0u8; NONCE_MAC_BYTES];
    for (idx, slot) in out.iter_mut().enumerate() {
        let chunk = hex.get(idx * 2..idx * 2 + 2)?;
        *slot = u8::from_str_radix(chunk, 16).ok()?;
    }
    Some(out)
}
