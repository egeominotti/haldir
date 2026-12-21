//! Caddy JSON record parsing, header flattening, and decision/status filtering helpers.

use std::net::SocketAddr;

use serde_json::{Map, Value};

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
    if let Some(dec) = obj.get("haldir_decision").and_then(Value::as_str)
        && !dec.trim().eq_ignore_ascii_case("allow")
    {
        return true;
    }
    if let Some(status) = obj.get("status").and_then(Value::as_u64)
        && (status == 403 || status >= 500)
    {
        return true;
    }
    false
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
