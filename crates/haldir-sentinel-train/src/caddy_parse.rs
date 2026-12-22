//! Caddy JSON record parsing, header flattening, and decision/status filtering helpers.

use std::net::SocketAddr;

use haldir_sentinel_proto::features::{
    FLAG_MISSING_UA, FLAG_NON_GET_METHOD, FLAG_PATH_INVALID, FLAG_STATUS_AUTH_ERR,
    FLAG_UA_COHERENCE_MISMATCH, Q8_ONE,
};
use haldir_sentinel_proto::window_ring::RingWindow;
use haldir_sentinel_proto::wire::SentinelClass;
use serde_json::{Map, Value};

pub(crate) const PATH_CLASS_SLOT: usize = 7; // static_features[7] -> full idx 9
pub(crate) const IS_STATIC_SLOT: usize = 9; // static_features[9] -> full idx 13
pub(crate) const PATH_CLASS_AUTH: i16 = 3 * Q8_ONE;
pub(crate) const PATH_CLASS_PROBE: i16 = 7 * Q8_ONE;

pub(crate) fn strip_port(raw: &str) -> &str {
    let s = raw.trim();
    if let Ok(addr) = s.parse::<SocketAddr>() {
        if let Some(rest) = s.strip_prefix('[')
            && let Some(end) = rest.find(']')
        {
            return &rest[..end];
        }
        let ip_len = addr.ip().to_string().len();
        return s.get(..ip_len).unwrap_or(s);
    }
    s
}

pub(crate) fn hash_session(salt: &[u8; 32], ip: &str, ua: &str) -> u64 {
    let mut hasher = blake3::Hasher::new();
    hasher.update(salt);
    hasher.update(&[0u8]);
    hasher.update(ip.as_bytes());
    hasher.update(&[0u8]);
    hasher.update(ua.as_bytes());
    let digest = hasher.finalize();
    let b = digest.as_bytes();
    u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
}

pub(crate) fn parse_ts_ms(val: &Value) -> Option<u64> {
    if let Some(f) = val.as_f64() {
        if !f.is_finite() || f < 0.0 {
            return None;
        }
        let ms = if f > 1e12 { f } else { f * 1000.0 };
        if !ms.is_finite() || ms < 0.0 {
            return None;
        }
        return Some(ms.round() as u64);
    }
    if let Some(u) = val.as_u64() {
        return Some(if u > 1_000_000_000_000 { u } else { u.saturating_mul(1000) });
    }
    None
}

pub(crate) fn should_filter_decision_or_status(obj: &Map<String, Value>) -> bool {
    if let Some(dec) = obj.get("haldir_decision").and_then(Value::as_str) {
        let trimmed = dec.trim();
        if !trimmed.is_empty() && !trimmed.eq_ignore_ascii_case("allow") {
            return true;
        }
    }
    if let Some(status) = obj.get("status").and_then(Value::as_u64)
        && (status == 403 || status >= 500)
    {
        return true;
    }
    false
}

pub(crate) fn is_filtered_benign_event(
    static_features: &[i16; 24],
    canonical_flags: u32,
) -> bool {
    let is_empty_ua_auth = static_features[PATH_CLASS_SLOT] == PATH_CLASS_AUTH
        && (canonical_flags & FLAG_NON_GET_METHOD) != 0
        && (canonical_flags & FLAG_MISSING_UA) != 0;
    static_features[PATH_CLASS_SLOT] == PATH_CLASS_PROBE
        || (canonical_flags & (FLAG_PATH_INVALID | FLAG_UA_COHERENCE_MISMATCH)) != 0
        || is_empty_ua_auth
}

pub(crate) fn is_confirmed_attack_event(
    obj: &Map<String, Value>,
    status: u16,
    static_features: &[i16; 24],
    canonical_flags: u32,
) -> bool {
    if status >= 500 || static_features[IS_STATIC_SLOT] > 0 {
        return false;
    }
    if let Some(dec) = obj.get("haldir_decision").and_then(Value::as_str) {
        let trimmed = dec.trim();
        if !trimmed.is_empty() && !trimmed.eq_ignore_ascii_case("allow") {
            return true;
        }
    }
    let is_empty_ua_auth = static_features[PATH_CLASS_SLOT] == PATH_CLASS_AUTH
        && (canonical_flags & FLAG_NON_GET_METHOD) != 0
        && (canonical_flags & FLAG_MISSING_UA) != 0;
    status == 401
        || status == 403
        || static_features[PATH_CLASS_SLOT] == PATH_CLASS_PROBE
        || (canonical_flags & (FLAG_PATH_INVALID | FLAG_UA_COHERENCE_MISMATCH)) != 0
        || is_empty_ua_auth
}

pub(crate) fn classify_attack_window(ring: &RingWindow) -> SentinelClass {
    let (seq, summary, active) = ring.materialize();
    let mut auth_hits = 0usize;
    for row in seq.iter().take(active) {
        let is_auth_path = row[9] == PATH_CLASS_AUTH;
        let is_auth_err = ((row[31].max(0) as u32) & FLAG_STATUS_AUTH_ERR) != 0;
        if is_auth_path || is_auth_err {
            auth_hits += 1;
        }
    }
    if active > 0 && (auth_hits * 2 >= active || (summary[10] >= 0.5 && summary[1] >= 1.5)) {
        SentinelClass::SlowAttack
    } else {
        SentinelClass::EvasiveScraper
    }
}

pub(crate) fn collect_headers(hdr_obj: &Map<String, Value>) -> Vec<(String, String)> {
    let mut out = Vec::with_capacity(hdr_obj.len());
    for (name, v) in hdr_obj {
        match v {
            Value::Array(items) => {
                for item in items {
                    if let Some(s) = item.as_str() {
                        out.push((name.clone(), s.to_owned()));
                    }
                }
            }
            Value::String(s) => out.push((name.clone(), s.clone())),
            _ => {}
        }
    }
    out
}
