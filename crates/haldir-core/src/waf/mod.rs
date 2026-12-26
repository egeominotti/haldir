mod anomaly;
mod decode;
#[cfg(kani)]
pub mod kani_proofs;
mod login_guard;
mod md_fence;
mod multipart;
mod response_dlp;
mod script_probe;
mod shell_lexer;
mod sqli_grammar;
mod sqli_lexer;
mod template_expr;
mod xss_shell_lexer;
mod xxe_ssti_nosqli;

use serde::{Deserialize, Serialize};

use crate::canonical::normalize_path_cow;
use crate::policy::WafConfig;

pub use anomaly::{
    AdaptiveRateGuard, MAX_RATE_TRACKED_IPS, detect_protocol_anomaly,
    is_clean_static_asset_request,
};
pub use login_guard::{
    LoginAttemptGuard, LoginPathClass, MAX_LOGIN_TRACKED_IPS, classify_login_submission,
};
pub use response_dlp::{ResponseLeakFinding, ResponseLeakKind, inspect_response_leak};
pub use script_probe::{
    MAX_SCRIPT_PROBE_IPS, ScriptProbeGuard, is_inline_404_probe_path, is_probeable_script_path,
    script_probe_path_hash,
};

#[cfg(kani)]
use decode::has_raw_or_encoded_backslash;
use decode::{
    MAX_FIELD_SCAN_BYTES, STACK_DECODE_BYTES, decode_percent_3pass, visit_cookie_values,
};
use multipart::inspect_body;
use xxe_ssti_nosqli::{
    detect_nosqli_param_key, detect_syntactic_nosqli_value, detect_syntactic_ssti,
    detect_syntactic_xxe,
};

pub(super) const MAX_QUERY_PARAMS_INSPECTED: usize = 64;
const MAX_DELIMITED_PARAMS_INDIVIDUAL: usize = 256;

/// High-precision finding class emitted by the opt-in zero-rule WAF.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WafFindingKind {
    SyntacticSqli,
    SyntacticXss,
    SyntacticShell,
    SyntacticXxe,
    SyntacticSsti,
    SyntacticNosqli,
    ProtocolAnomaly,
    AdaptiveRateLimit,
    ScriptProbeFlood,
    NotFoundProbeFlood,
    LoginBruteForce,
}

impl WafFindingKind {
    /// Returns the canonical snake_case metric/audit identifier for this finding kind.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SyntacticSqli => "syntactic_sqli",
            Self::SyntacticXss => "syntactic_xss",
            Self::SyntacticShell => "syntactic_shell",
            Self::SyntacticXxe => "syntactic_xxe",
            Self::SyntacticSsti => "syntactic_ssti",
            Self::SyntacticNosqli => "syntactic_nosqli",
            Self::ProtocolAnomaly => "protocol_anomaly",
            Self::AdaptiveRateLimit => "adaptive_rate_limit",
            Self::ScriptProbeFlood => "script_probe_flood",
            Self::NotFoundProbeFlood => "not_found_probe_flood",
            Self::LoginBruteForce => "login_brute_force",
        }
    }

    /// `true` for limits on how much a client sends. Many people behind one address can reach
    /// them without any attack, so they never count as an offence and their bans never grow.
    pub const fn is_volume_limit(self) -> bool {
        matches!(self, Self::AdaptiveRateLimit | Self::LoginBruteForce)
    }
}

/// Structured match returned by [`inspect_request`] or [`detect_protocol_anomaly`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
pub struct WafFinding {
    pub kind: WafFindingKind,
    pub fingerprint: &'static str,
    pub location: &'static str,
}

/// Borrowed, Sans-IO view of an incoming HTTP request inspected by the WAF.
#[derive(Debug, Clone, Copy)]
pub struct WafRequestView<'a> {
    pub method: &'a str,
    pub path: &'a str,
    pub query: Option<&'a str>,
    pub headers: &'a [(&'a str, &'a str)],
    pub body: Option<&'a [u8]>,
    pub is_http10: bool,
}

/// Returns `true` if `path` (canonicalized to defeat `..` traversal bypasses) matches any
/// configured prefix in `exclude_paths` on a clean path-segment boundary.
pub fn is_path_excluded(path: &str, exclude_paths: &[String]) -> bool {
    if exclude_paths.is_empty() { return false; }
    let raw_path = path.split(['?', '#']).next().unwrap_or(path);
    if decode::has_raw_or_encoded_backslash(raw_path) || decode::has_dot_segment_with_params(raw_path) { return false; }
    let Ok(norm_path) = normalize_path_cow(raw_path) else { return false; };
    let np = norm_path.as_ref();
    if np.contains('\\') { return false; }
    for raw_prefix in exclude_paths {
        let trimmed = raw_prefix.trim();
        if trimmed.is_empty() { continue; }
        let Ok(norm_prefix) = normalize_path_cow(trimmed) else { continue };
        let p = norm_prefix.as_ref();
        if p == "/" { return np.starts_with('/'); }
        if np == p || (np.starts_with(p) && np.as_bytes().get(p.len()) == Some(&b'/')) {
            return true;
        }
    }
    false
}

/// Inspects an HTTP request using Haldir's opt-in zero-rule syntactic & behavioral WAF.
///
/// Immediately returns `None` when `!cfg.enabled` or `req.path` matches `cfg.exclude_paths`.
pub fn inspect_request(cfg: &WafConfig, req: &WafRequestView<'_>) -> Option<WafFinding> {
    if !cfg.enabled || is_path_excluded(req.path, &cfg.exclude_paths) {
        return None;
    }
    let mut stack = [0u8; STACK_DECODE_BYTES];
    let mut scratch = Vec::new();

    if let Some(raw_q) = req.query {
        let q = raw_q.strip_prefix('?').unwrap_or(raw_q);
        let q = &q[..q.floor_char_boundary(q.len().min(MAX_FIELD_SCAN_BYTES))];
        let (finding, _count) = inspect_delimited_params(
            cfg, q.as_bytes(), MAX_FIELD_SCAN_BYTES, "query", &mut stack, &mut scratch,
        );
        if let Some(f) = finding {
            return Some(f);
        }
    }

    if let Some(f) = inspect_body(cfg, req, &mut stack, &mut scratch) {
        return Some(f);
    }
    if let Some(f) = inspect_headers(cfg, req.headers, &mut stack, &mut scratch) {
        return Some(f);
    }
    if cfg.protocol_anomalies {
        return anomaly::detect_protocol_anomaly(req);
    }
    None
}

fn inspect_headers(
    cfg: &WafConfig,
    headers: &[(&str, &str)],
    stack: &mut [u8; STACK_DECODE_BYTES],
    scratch: &mut Vec<u8>,
) -> Option<WafFinding> {
    for &(name, val) in headers {
        if name.eq_ignore_ascii_case("user-agent") {
            let ua = shell_lexer::without_locale_field(val);
            if let Some(f) = inspect_slice(cfg, ua.as_bytes(), false, MAX_FIELD_SCAN_BYTES, "header:user-agent", stack, scratch) {
                return Some(f);
            }
        } else if name.eq_ignore_ascii_case("referer") {
            if let Some(f) = inspect_slice(cfg, val.as_bytes(), val.contains('?'), MAX_FIELD_SCAN_BYTES, "header:referer", stack, scratch) {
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

fn is_suspicious_key(k: &[u8]) -> bool {
    k.iter().any(|&b| {
        matches!(b, b'\'' | b'"' | b'<' | b';' | b'$' | b'`' | b'|' | b'(' | b'%' | b'[')
    })
}

fn inspect_kv_segment(
    cfg: &WafConfig,
    seg: &[u8],
    limit: usize,
    location: &'static str,
    stack: &mut [u8; STACK_DECODE_BYTES],
    scratch: &mut Vec<u8>,
) -> Option<WafFinding> {
    if let Some(eq) = seg.iter().position(|&b| b == b'=') {
        let k = seg.get(..eq).unwrap_or(&[]);
        let v = seg.get(eq + 1..).unwrap_or(&[]);
        if cfg.syntactic_nosqli && is_suspicious_key(k) {
            let dec_k = decode_percent_3pass(k, true, limit, stack, scratch);
            if let Some(fp) = detect_nosqli_param_key(dec_k) {
                return Some(WafFinding { kind: WafFindingKind::SyntacticNosqli, fingerprint: fp, location });
            }
        }
        if let Some(f) = inspect_slice(cfg, v, true, limit, location, stack, scratch) {
            return Some(f);
        }
        if is_suspicious_key(k) {
            if let Some(f) = inspect_slice(cfg, k, true, limit, location, stack, scratch) {
                return Some(f);
            }
            return inspect_slice(cfg, seg, true, limit, location, stack, scratch);
        }
        None
    } else {
        inspect_slice(cfg, seg, true, limit, location, stack, scratch)
    }
}

pub(super) fn inspect_delimited_params(
    cfg: &WafConfig,
    raw: &[u8],
    limit: usize,
    location: &'static str,
    stack: &mut [u8; STACK_DECODE_BYTES],
    scratch: &mut Vec<u8>,
) -> (Option<WafFinding>, usize) {
    let mut count = 0usize;
    let mut offset = 0usize;
    for seg in raw.split(|&b| b == b'&') {
        let next_offset = offset.saturating_add(seg.len()).saturating_add(1);
        if seg.is_empty() {
            offset = next_offset;
            continue;
        }
        count = count.saturating_add(1);
        if count > MAX_DELIMITED_PARAMS_INDIVIDUAL {
            if let Some(tail) = raw.get(offset..)
                && let Some(f) = inspect_slice(cfg, tail, true, limit, location, stack, scratch)
            {
                return (Some(f), count);
            }
            return (None, count);
        }
        if let Some(f) = inspect_kv_segment(cfg, seg, limit, location, stack, scratch) {
            return (Some(f), count);
        }
        offset = next_offset;
    }
    (None, count)
}

pub(super) fn inspect_slice(
    cfg: &WafConfig,
    raw: &[u8],
    plus_as_space: bool,
    max_bytes: usize,
    location: &'static str,
    stack: &mut [u8; STACK_DECODE_BYTES],
    scratch: &mut Vec<u8>,
) -> Option<WafFinding> {
    let decoded = decode_percent_3pass(raw, plus_as_space, max_bytes, stack, scratch);
    if decoded.is_empty() {
        return None;
    }
    if cfg.syntactic_sqli && let Some(fp) = sqli_lexer::detect_syntactic_sqli(decoded) {
        return Some(WafFinding { kind: WafFindingKind::SyntacticSqli, fingerprint: fp, location });
    }
    if cfg.syntactic_xss && let Some(fp) = xss_shell_lexer::detect_syntactic_xss(decoded) {
        return Some(WafFinding { kind: WafFindingKind::SyntacticXss, fingerprint: fp, location });
    }
    if cfg.syntactic_shell && let Some(fp) = shell_lexer::detect_syntactic_shell(decoded) {
        return Some(WafFinding { kind: WafFindingKind::SyntacticShell, fingerprint: fp, location });
    }
    if cfg.syntactic_xxe && let Some(fp) = detect_syntactic_xxe(decoded) {
        return Some(WafFinding { kind: WafFindingKind::SyntacticXxe, fingerprint: fp, location });
    }
    if cfg.syntactic_ssti && let Some(fp) = detect_syntactic_ssti(decoded) {
        return Some(WafFinding { kind: WafFindingKind::SyntacticSsti, fingerprint: fp, location });
    }
    if cfg.syntactic_nosqli && let Some(fp) = detect_syntactic_nosqli_value(decoded) {
        return Some(WafFinding { kind: WafFindingKind::SyntacticNosqli, fingerprint: fp, location });
    }
    None
}
