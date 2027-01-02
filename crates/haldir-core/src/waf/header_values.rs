//! The headers of which applications use the value.

use super::decode::{STACK_DECODE_BYTES, visit_cookie_values};
use super::{MAX_FIELD_SCAN_BYTES, WafFinding, WafFindingKind, detect_in_text, inspect_slice};
use crate::policy::WafConfig;

/// Explicit offensive scanning / exploitation framework User-Agent markers (SigmaHQ Web Proxies).
/// Never matches browsers, `curl`, `python-requests`, `Go-http-client`, crawlers, or monitors.
const OFFENSIVE_UA_MARKERS: &[&str] = &[
    "sqlmap/",
    "nikto/",
    "projectdiscovery/nuclei",
    "nuclei - ",
    "gobuster/",
    "dirbuster",
    "wfuzz/",
    "ffuf/",
    "masscan/",
    "zgrab/",
    "hydra/",
    "acunetix",
    "nessus/",
    "metasploit",
    "cobaltstrike",
];

fn detect_suspicious_user_agent(raw: &str) -> Option<WafFinding> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_FIELD_SCAN_BYTES {
        return None;
    }
    let lower = trimmed.to_ascii_lowercase();
    if OFFENSIVE_UA_MARKERS.iter().any(|m| lower.contains(m)) {
        return Some(WafFinding {
            kind: WafFindingKind::SuspiciousUserAgent,
            fingerprint: "offensive_scanner_user_agent",
            location: "header:user-agent",
        });
    }
    // Sigma Web Proxies (T1071.001): strictly Base64-padded C2 User-Agent (>= 20 chars, no spaces/slashes, ends with `=`/`==`).
    if trimmed.len() >= 20
        && trimmed.len().is_multiple_of(4)
        && trimmed.ends_with('=')
        && is_strict_base64_padded(trimmed.as_bytes())
    {
        return Some(WafFinding {
            kind: WafFindingKind::SuspiciousUserAgent,
            fingerprint: "base64_encoded_c2_user_agent",
            location: "header:user-agent",
        });
    }
    None
}

fn is_strict_base64_padded(bytes: &[u8]) -> bool {
    let pad = if bytes.ends_with(b"==") { 2 } else if bytes.ends_with(b"=") { 1 } else { 0 };
    if pad == 0 {
        return false;
    }
    let body = &bytes[..bytes.len() - pad];
    !body.is_empty()
        && body
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'_'))
}

pub(super) fn inspect_headers(
    cfg: &WafConfig,
    headers: &[(&str, &str)],
    stack: &mut [u8; STACK_DECODE_BYTES],
    scratch: &mut Vec<u8>,
) -> Option<WafFinding> {
    for &(name, val) in headers {
        if name.eq_ignore_ascii_case("user-agent") {
            if let Some(f) = inspect_slice(cfg, val.as_bytes(), false, MAX_FIELD_SCAN_BYTES, "header:user-agent", stack, scratch) {
                return Some(f);
            }
            if cfg.protocol_anomalies
                && let Some(f) = detect_suspicious_user_agent(val)
            {
                return Some(f);
            }
        } else if name.eq_ignore_ascii_case("referer") {
            let has_query = val.contains('?');
            // The backend gets the header as it was sent, but who takes its query apart reads `+` as a blank.
            // When there is no `%` or `+`, `inspect_slice` below already scans `as_sent` verbatim.
            if has_query {
                let as_sent = val.as_bytes().get(..MAX_FIELD_SCAN_BYTES).unwrap_or(val.as_bytes());
                if (as_sent.contains(&b'%') || as_sent.contains(&b'+'))
                    && let Some((kind, fingerprint)) = detect_in_text(cfg, as_sent, false)
                {
                    return Some(WafFinding { kind, fingerprint, location: "header:referer" });
                }
            }
            if let Some(f) = inspect_slice(cfg, val.as_bytes(), has_query, MAX_FIELD_SCAN_BYTES, "header:referer", stack, scratch) {
                return Some(f);
            }
        } else if name.eq_ignore_ascii_case("cookie")
            && let Some(f) = visit_cookie_values(val, |v| {
                inspect_slice(cfg, v, false, MAX_FIELD_SCAN_BYTES, "header:cookie", stack, scratch)
            })
        {
            return Some(f);
        }
    }
    None
}
