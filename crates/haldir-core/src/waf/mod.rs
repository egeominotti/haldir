mod anomaly;
mod decode;
#[cfg(kani)]
pub mod kani_proofs;
mod sqli_grammar;
mod sqli_lexer;
mod xss_shell_lexer;

use serde::{Deserialize, Serialize};

use crate::canonical::normalize_path_cow;
use crate::policy::{MAX_WAF_INSPECT_POST_BODY_BYTES, WafConfig};

pub use anomaly::{AdaptiveRateGuard, MAX_RATE_TRACKED_IPS, detect_protocol_anomaly};

use decode::{
    MAX_FIELD_SCAN_BYTES, STACK_DECODE_BYTES, content_type_mime, decode_percent_3pass,
    ends_with_ci, is_binary_mime, visit_cookie_values, walk_json_strings,
};

const MAX_QUERY_PARAMS_INSPECTED: usize = 64;
const MAX_DELIMITED_PARAMS_INDIVIDUAL: usize = 256;

/// High-precision finding class emitted by the opt-in zero-rule WAF.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WafFindingKind {
    SyntacticSqli,
    SyntacticXss,
    SyntacticShell,
    ProtocolAnomaly,
    AdaptiveRateLimit,
}

impl WafFindingKind {
    /// Returns the canonical snake_case metric/audit identifier for this finding kind.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SyntacticSqli => "syntactic_sqli",
            Self::SyntacticXss => "syntactic_xss",
            Self::SyntacticShell => "syntactic_shell",
            Self::ProtocolAnomaly => "protocol_anomaly",
            Self::AdaptiveRateLimit => "adaptive_rate_limit",
        }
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
    if has_raw_or_encoded_backslash(raw_path) { return false; }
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

pub(super) fn has_raw_or_encoded_backslash(raw: &str) -> bool {
    raw.as_bytes().contains(&b'\\') || contains_encoded_backslash(raw)
}

fn contains_encoded_backslash(raw: &str) -> bool {
    let b = raw.as_bytes();
    for (i, &c) in b.iter().enumerate() {
        if c != b'%' { continue; }
        let (mut p, mut n) = (i.saturating_add(1), 0u8);
        while n < 4 && b.get(p..p.saturating_add(2)) == Some(b"25") { p = p.saturating_add(2); n += 1; }
        let s1 = if b.get(p) == Some(&b'5') { 1usize }
            else if n > 0 && b.get(p..p.saturating_add(3)) == Some(b"%35") { 3 } else { continue };
        let q = p.saturating_add(s1);
        if b.get(q).is_some_and(|x| x.eq_ignore_ascii_case(&b'c'))
            || (n > 0 && b.get(q..q.saturating_add(3)).is_some_and(|s| s.eq_ignore_ascii_case(b"%63") || s.eq_ignore_ascii_case(b"%43")))
        { return true; }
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

fn inspect_body(
    cfg: &WafConfig,
    req: &WafRequestView<'_>,
    stack: &mut [u8; STACK_DECODE_BYTES],
    scratch: &mut Vec<u8>,
) -> Option<WafFinding> {
    let is_write = req.method.eq_ignore_ascii_case("POST")
        || req.method.eq_ignore_ascii_case("PUT")
        || req.method.eq_ignore_ascii_case("PATCH");
    if !is_write || cfg.inspect_post_body_bytes == 0 {
        return None;
    }
    let raw = req.body.filter(|b| !b.is_empty())?;
    let limit = cfg.inspect_post_body_bytes.min(MAX_WAF_INSPECT_POST_BODY_BYTES);
    let body = raw.get(..raw.len().min(limit)).unwrap_or(raw);
    let ct = content_type_mime(req.headers);

    if ct.is_some_and(|m| m.eq_ignore_ascii_case("application/x-www-form-urlencoded")) {
        let (finding, count) = inspect_delimited_params(cfg, body, limit, "body", stack, scratch);
        if finding.is_some() {
            return finding;
        }
        if count > MAX_QUERY_PARAMS_INSPECTED && cfg.protocol_anomalies {
            return Some(WafFinding {
                kind: WafFindingKind::ProtocolAnomaly,
                fingerprint: "proto:hpp_form_flood",
                location: "body",
            });
        }
        return None;
    }
    if ct.is_some_and(|m| m.eq_ignore_ascii_case("application/json") || ends_with_ci(m, "+json")) {
        if let Ok(root) = serde_json::from_slice::<serde_json::Value>(body) {
            return walk_json_strings(&root, |s| inspect_slice(cfg, s.as_bytes(), false, limit, "body", stack, scratch));
        }
        return inspect_slice(cfg, body, false, limit, "body", stack, scratch);
    }
    if ct.is_some_and(is_binary_mime) {
        return None;
    }
    inspect_slice(cfg, body, false, limit, "body", stack, scratch)
}

fn inspect_headers(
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
        matches!(b, b'\'' | b'"' | b'<' | b';' | b'$' | b'`' | b'|' | b'(' | b'%')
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

fn inspect_delimited_params(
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

fn inspect_slice(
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
    if cfg.syntactic_shell && let Some(fp) = xss_shell_lexer::detect_syntactic_shell(decoded) {
        return Some(WafFinding { kind: WafFindingKind::SyntacticShell, fingerprint: fp, location });
    }
    None
}
