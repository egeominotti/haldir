mod ai_guard;
mod anomaly;
mod binary_body;
mod byte_flags;
mod decode;
mod graphql;
mod header_values;
mod json_body;
#[cfg(kani)]
pub mod kani_proofs;
mod login_guard;
mod md_fence;
mod multipart;
mod nosqli_value;
mod path_text;
mod response_dlp;
mod response_dlp_pem;
mod response_dlp_prefilter;
mod script_probe;
mod shell_lexer;
mod shell_run;
mod shell_words;
mod sqli_dialect;
mod sqli_grammar;
mod sqli_lexer;
mod sqli_prefilter;
mod sqli_probes;
mod sqli_shape;
mod sqli_stacked;
mod sqli_tokens;
mod sqli_words;
mod static_asset;
mod table_row;
mod template_expr;
mod template_gadgets;
mod xss_shell_lexer;
mod xss_string;
mod xss_tags;
mod xxe_ssti_nosqli;

use serde::{Deserialize, Serialize};

use crate::canonical::normalize_path_cow;
use crate::policy::WafConfig;

pub use ai_guard::{
    AiGuardConfig, DEFAULT_AI_GUARD_MAX_SCAN_BYTES, MAX_AI_GUARD_PATHS, MAX_AI_GUARD_SCAN_BYTES,
    inspect_ai_guard, matches_ai_guard_path,
};
pub use anomaly::{AdaptiveRateGuard, MAX_RATE_TRACKED_IPS, detect_protocol_anomaly};
pub use json_body::opens_json;
pub use login_guard::{LoginAttemptGuard, LoginPathClass, MAX_LOGIN_TRACKED_IPS, classify_login_submission};
pub use response_dlp::{ResponseLeakFinding, ResponseLeakKind, inspect_response_leak};
pub use script_probe::{MAX_SCRIPT_PROBE_IPS, ScriptProbeGuard, is_inline_404_probe_path, is_probeable_script_path, script_probe_path_hash, script_probe_slot};
pub use static_asset::is_clean_static_asset_request;

#[cfg(kani)]
use decode::has_raw_or_encoded_backslash;
pub use decode::{MAX_FIELD_SCAN_BYTES, is_binary_mime};
use decode::{STACK_DECODE_BYTES, decode_percent_3pass, visit_percent_forms};
use multipart::inspect_body;
use nosqli_value::detect_syntactic_nosqli_value;
use xxe_ssti_nosqli::{detect_nosqli_param_key, detect_syntactic_ssti, detect_syntactic_xxe};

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
    SuspiciousUserAgent,
    PromptInjection,
    UnicodeInstructionSmuggling,
    McpToolPoisoning,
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
            Self::SuspiciousUserAgent => "suspicious_user_agent",
            Self::PromptInjection => "prompt_injection",
            Self::UnicodeInstructionSmuggling => "unicode_instruction_smuggling",
            Self::McpToolPoisoning => "mcp_tool_poisoning",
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

/// Returns `true` if `path` (canonicalized) matches any configured prefix in `exclude_paths` on a clean
/// path-segment boundary. A path with a dot segment never does, because servers resolve it differently.
pub fn is_path_excluded(path: &str, exclude_paths: &[String]) -> bool {
    if exclude_paths.is_empty() { return false; }
    let raw_path = path.split(['?', '#']).next().unwrap_or(path);
    if decode::has_raw_or_encoded_backslash(raw_path) || decode::has_dot_segment(raw_path) || decode::has_encoded_slash(raw_path) { return false; }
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
    inspect_request_checked(cfg, req)
}

/// Like [`inspect_request`], when the caller has already verified `cfg.enabled` and `!is_path_excluded`.
pub fn inspect_request_checked(cfg: &WafConfig, req: &WafRequestView<'_>) -> Option<WafFinding> {
    let mut stack = [0u8; STACK_DECODE_BYTES];
    let mut scratch = Vec::new();

    if let Some(raw_q) = req.query {
        let q = raw_q.strip_prefix('?').unwrap_or(raw_q);
        let q = &q[..q.floor_char_boundary(q.len().min(MAX_FIELD_SCAN_BYTES))];
        let (finding, _) = inspect_delimited_params(
            cfg, q.as_bytes(), MAX_FIELD_SCAN_BYTES, "query", &mut stack, &mut scratch,
        );
        if let Some(f) = finding {
            return Some(f);
        }
    }

    if let Some(f) = path_text::inspect_path(cfg, req.path, &mut stack, &mut scratch) {
        return Some(f);
    }
    if let Some(f) = inspect_body(cfg, req, &mut stack, &mut scratch) {
        return Some(f);
    }
    if cfg.ai_guard.enabled
        && let Some(body) = req.body
        && let Some(f) = ai_guard::inspect_ai_guard(&cfg.ai_guard, req.path, body)
    {
        return Some(f);
    }
    if let Some(f) = header_values::inspect_headers(cfg, req.headers, &mut stack, &mut scratch) {
        return Some(f);
    }
    if cfg.protocol_anomalies {
        return anomaly::detect_protocol_anomaly(req);
    }
    None
}

fn is_suspicious_key(k: &[u8]) -> bool {
    k.iter().any(|&b| matches!(b, b'\'' | b'"' | b'<' | b';' | b'$' | b'`' | b'|' | b'(' | b'%' | b'['))
}

fn find_eq(seg: &[u8]) -> Option<usize> {
    #[cfg(not(kani))] { memchr::memchr(b'=', seg) }
    #[cfg(kani)] { seg.iter().position(|&b| b == b'=') }
}

/// Finds an operator in the name of a parameter, which need not have a value: `user[$ne]`.
fn inspect_name_key(
    name: &[u8], limit: usize, location: &'static str,
    stack: &mut [u8; STACK_DECODE_BYTES], scratch: &mut Vec<u8>,
) -> Option<WafFinding> {
    let fingerprint = detect_nosqli_param_key(decode_percent_3pass(name, true, limit, stack, scratch))?;
    Some(WafFinding { kind: WafFindingKind::SyntacticNosqli, fingerprint, location })
}

fn inspect_kv_segment(
    cfg: &WafConfig, seg: &[u8], limit: usize, location: &'static str,
    stack: &mut [u8; STACK_DECODE_BYTES], scratch: &mut Vec<u8>,
) -> Option<WafFinding> {
    let eq = find_eq(seg);
    let k = eq.map_or(seg, |p| seg.get(..p).unwrap_or(seg));
    let susp_k = is_suspicious_key(k);
    if susp_k && cfg.syntactic_nosqli
        && let Some(f) = inspect_name_key(k, limit, location, stack, scratch)
    {
        return Some(f);
    }
    let Some(eq) = eq else { return inspect_slice(cfg, seg, true, limit, location, stack, scratch); };
    let v = seg.get(eq + 1..).unwrap_or(&[]);
    if let Some(f) = inspect_slice(cfg, v, true, limit, location, stack, scratch) { return Some(f); }
    if !susp_k { return None; }
    inspect_slice(cfg, k, true, limit, location, stack, scratch)
        .or_else(|| inspect_slice(cfg, seg, true, limit, location, stack, scratch))
}

/// Inspects each parameter, and tells whether so many belong to no list that not each is read alone.
pub(super) fn inspect_delimited_params(
    cfg: &WafConfig, raw: &[u8], limit: usize, location: &'static str,
    stack: &mut [u8; STACK_DECODE_BYTES], scratch: &mut Vec<u8>,
) -> (Option<WafFinding>, bool) {
    let (mut count, mut offset, is_binary) = (0usize, 0usize, binary_body::is_binary(raw));
    for seg in raw.split(|&b| b == b'&') {
        let next_offset = offset.saturating_add(seg.len()).saturating_add(1);
        if seg.is_empty() || (is_binary && !binary_body::has_text_name(seg)) { offset = next_offset; continue; }
        count = count.saturating_add(1);
        if count > MAX_DELIMITED_PARAMS_INDIVIDUAL {
            // The rest is read as one text, in which only the names of the fields still count for themselves.
            let tail = raw.get(offset..).unwrap_or(&[]);
            let found = tail.split(|&b| b == b'&').filter(|f| !is_binary || binary_body::has_text_name(f)).find_map(|f| {
                let n = find_eq(f).map_or(f, |p| f.get(..p).unwrap_or(f));
                (cfg.syntactic_nosqli && is_suspicious_key(n)).then(|| inspect_name_key(n, limit, location, stack, scratch)).flatten()
            }).or_else(|| inspect_slice(cfg, tail, true, limit, location, stack, scratch));
            let single = raw.get(..next_offset.min(raw.len())).unwrap_or(raw).split(|&b| b == b'&').filter(|s| {
                !s.is_empty() && (!is_binary || binary_body::has_text_name(s))
                    && !anomaly::is_list_element(find_eq(s).map_or(*s, |p| s.get(..p).unwrap_or(s)))
            }).count();
            return (found, found.is_none() && single > MAX_QUERY_PARAMS_INSPECTED);
        }
        if let Some(f) = inspect_kv_segment(cfg, seg, limit, location, stack, scratch) { return (Some(f), false); }
        offset = next_offset;
    }
    (None, false)
}

/// Runs every detector on each form that `raw` can take on its way through a backend.
pub(super) fn inspect_slice(
    cfg: &WafConfig,
    raw: &[u8],
    form_encoded: bool,
    max_bytes: usize,
    location: &'static str,
    stack: &mut [u8; STACK_DECODE_BYTES],
    scratch: &mut Vec<u8>,
) -> Option<WafFinding> {
    visit_percent_forms(raw, form_encoded, max_bytes, stack, scratch, |text| {
        detect_in_text(cfg, text, location == path_text::LOCATION)
            .or_else(|| json_body::detect_in_json_value(cfg, text))
            .map(|(kind, fingerprint)| WafFinding { kind, fingerprint, location })
    })
}

fn detect_in_text(cfg: &WafConfig, text: &[u8], in_path: bool) -> Option<(WafFindingKind, &'static str)> {
    let flags = byte_flags::scan(text);
    if flags == 0 { return None; }
    if cfg.syntactic_sqli && let Some(fp) = sqli_lexer::detect_syntactic_sqli(text, flags) { return Some((WafFindingKind::SyntacticSqli, fp)); }
    if cfg.syntactic_xss && let Some(fp) = if in_path { xss_shell_lexer::detect_xss_in_path(text, flags) } else { xss_shell_lexer::detect_syntactic_xss(text, flags) } { return Some((WafFindingKind::SyntacticXss, fp)); }
    if cfg.syntactic_shell && let Some(fp) = shell_lexer::detect_syntactic_shell(text, flags) { return Some((WafFindingKind::SyntacticShell, fp)); }
    if cfg.syntactic_xxe && let Some(fp) = detect_syntactic_xxe(text, flags) { return Some((WafFindingKind::SyntacticXxe, fp)); }
    if cfg.syntactic_ssti && let Some(fp) = detect_syntactic_ssti(text, flags) { return Some((WafFindingKind::SyntacticSsti, fp)); }
    if cfg.syntactic_nosqli && let Some(fp) = detect_syntactic_nosqli_value(text, flags) { return Some((WafFindingKind::SyntacticNosqli, fp)); }
    None
}
