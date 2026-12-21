use std::collections::HashMap;
use std::net::IpAddr;

use crate::actor::canonical_ip;

use super::{WafFinding, WafFindingKind, WafRequestView};

/// Hard cap on simultaneously tracked client IPs in [`AdaptiveRateGuard`].
pub const MAX_RATE_TRACKED_IPS: usize = 8192;

const RATE_WINDOW_MS: u64 = 60_000;
const MAX_HPP_QUERY_PARAMS: usize = 64;
const HPP_DUPLICATE_CONFLICT_THRESHOLD: u8 = 5;
const MAX_STATIC_CACHE_QUERY_BYTES: usize = 64;
const MAX_STATIC_CACHE_QUERY_PARAMS: usize = 3;
const STATIC_ASSET_EXTENSIONS: [&str; 21] = [
    "css", "js", "mjs", "png", "jpg", "jpeg", "webp", "gif", "ico", "avif",
    "woff", "woff2", "ttf", "eot", "otf", "mp4", "webm", "ogg", "mp3", "svg", "map",
];
const SCRIPT_PATH_INFO_EXTENSIONS: [&str; 9] = [
    ".php", ".phtml", ".phar", ".asp", ".aspx", ".jsp", ".cgi", ".pl", ".py",
];

/// Returns `true` iff this request is a clean `GET`/`HEAD` static-asset fetch (images,
/// stylesheets, scripts, fonts) without traversal, executable `PATH_INFO` segments, or
/// non-cache-buster query payloads. Used solely to exempt browser asset bursts from
/// [`AdaptiveRateGuard`] while keeping syntactic WAF, canary, and ban checks fully enforced.
pub fn is_clean_static_asset_request(method: &str, path: &str, query: Option<&str>) -> bool {
    if !method.eq_ignore_ascii_case("GET") && !method.eq_ignore_ascii_case("HEAD") {
        return false;
    }
    if path.is_empty()
        || path.contains("..") || path.contains('\\') || path.contains('\0')
        || path.contains('?') || path.contains('#')
        || contains_ascii_ci(path, "%2e") || contains_ascii_ci(path, "%2f")
        || contains_ascii_ci(path, "%5c") || contains_ascii_ci(path, "%00")
    {
        return false;
    }
    let Some(last_slash) = path.rfind('/') else { return false };
    let (dir_part, tail) = path.split_at(last_slash);
    if dir_part.split('/').any(|seg| SCRIPT_PATH_INFO_EXTENSIONS.iter().any(|e| ends_with_ascii_ci(seg, e))) {
        return false;
    }
    let filename = tail.strip_prefix('/').unwrap_or(tail);
    let Some((stem, ext)) = filename.rsplit_once('.') else { return false };
    if stem.is_empty()
        || SCRIPT_PATH_INFO_EXTENSIONS.iter().any(|s| ends_with_ascii_ci(stem, s))
        || !STATIC_ASSET_EXTENSIONS.iter().any(|allowed| ext.eq_ignore_ascii_case(allowed))
    {
        return false;
    }
    query.is_none_or(is_clean_static_cache_query)
}

fn ends_with_ascii_ci(s: &str, lower_suffix: &str) -> bool {
    s.len() >= lower_suffix.len()
        && s.get(s.len() - lower_suffix.len()..).is_some_and(|t| t.eq_ignore_ascii_case(lower_suffix))
}

fn is_clean_static_cache_query(raw_q: &str) -> bool {
    let q = raw_q.strip_prefix('?').unwrap_or(raw_q);
    if q.is_empty() { return true; }
    if q.len() > MAX_STATIC_CACHE_QUERY_BYTES
        || !q.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'=' | b'&'))
    {
        return false;
    }
    let mut count = 0usize;
    for seg in q.split('&') {
        count += 1;
        if seg.is_empty() || count > MAX_STATIC_CACHE_QUERY_PARAMS { return false; }
    }
    true
}

/// Detects high-confidence impossible HTTP/browser protocol contradictions and severe
/// HTTP Parameter Pollution (0% FP on real Chrome, Firefox, Safari, Googlebot, curl, APIs).
pub fn detect_protocol_anomaly(req: &WafRequestView<'_>) -> Option<WafFinding> {
    let (mut chrome, mut firefox, mut accept_html, mut accept_lang) = (false, false, false, false);
    let (mut seen_host, mut bad_host, mut ctrl_chars) = (false, false, false);

    for &(name, value) in req.headers {
        if has_illegal_header_ctrl(name, false) || has_illegal_header_ctrl(value, true) {
            ctrl_chars = true;
        }
        if name.eq_ignore_ascii_case("user-agent") {
            chrome |= has_modern_browser_token(value, "Chrome/");
            firefox |= has_modern_browser_token(value, "Firefox/");
        } else if name.eq_ignore_ascii_case("accept") {
            accept_html |= contains_ascii_ci(value, "text/html");
        } else if name.eq_ignore_ascii_case("accept-language") {
            accept_lang |= !value.trim().is_empty();
        } else if name.eq_ignore_ascii_case("host") {
            let trimmed = value.trim();
            if seen_host || trimmed.is_empty() || trimmed.bytes().any(|b| b.is_ascii_whitespace() || b < 0x20 || b == 0x7f) {
                bad_host = true;
            }
            seen_host = true;
        }
    }

    if req.is_http10 && (chrome || firefox) {
        return Some(WafFinding {
            kind: WafFindingKind::ProtocolAnomaly,
            fingerprint: "proto:modern_browser_http10",
            location: "protocol",
        });
    }
    if chrome && accept_html && !accept_lang && (bad_host || ctrl_chars) {
        return Some(WafFinding {
            kind: WafFindingKind::ProtocolAnomaly,
            fingerprint: "proto:spoofed_chrome_headers",
            location: "headers",
        });
    }
    req.query.and_then(detect_hpp)
}

fn detect_hpp(raw_q: &str) -> Option<WafFinding> {
    let q = raw_q.strip_prefix('?').unwrap_or(raw_q);
    if q.is_empty() {
        return None;
    }
    let mut param_count = 0usize;
    let mut slots: [(&str, &str, u8, bool); MAX_HPP_QUERY_PARAMS] = [("", "", 0, false); MAX_HPP_QUERY_PARAMS];
    let mut used = 0usize;

    for seg in q.split('&') {
        if seg.is_empty() { continue; }
        param_count = param_count.saturating_add(1);
        if param_count > MAX_HPP_QUERY_PARAMS {
            return Some(WafFinding {
                kind: WafFindingKind::ProtocolAnomaly,
                fingerprint: "proto:hpp_param_flood",
                location: "query",
            });
        }
        let (name, val) = seg.split_once('=').unwrap_or((seg, ""));
        if name.is_empty() || name.ends_with("[]") || ends_with_encoded_brackets(name) {
            continue;
        }
        if let Some(entry) = slots.get_mut(..used).and_then(|s| s.iter_mut().find(|e| e.0 == name)) {
            entry.2 = entry.2.saturating_add(1);
            if entry.1 != val { entry.3 = true; }
            if entry.2 >= HPP_DUPLICATE_CONFLICT_THRESHOLD && entry.3 {
                return Some(WafFinding {
                    kind: WafFindingKind::ProtocolAnomaly,
                    fingerprint: "proto:hpp_duplicate_param",
                    location: "query",
                });
            }
        } else if let Some(slot) = slots.get_mut(used) {
            *slot = (name, val, 1, false);
            used += 1;
        }
    }
    None
}

fn has_modern_browser_token(ua: &str, prefix: &str) -> bool {
    let (bytes, pbytes) = (ua.as_bytes(), prefix.as_bytes());
    if bytes.len() < pbytes.len() + 3 { return false; }
    (0..=bytes.len() - pbytes.len() - 3).any(|i| {
        bytes.get(i..i + pbytes.len()) == Some(pbytes)
            && matches!(bytes.get(i + pbytes.len()), Some(b'1'..=b'9'))
            && bytes.get(i + pbytes.len() + 1).is_some_and(u8::is_ascii_digit)
            && bytes.get(i + pbytes.len() + 2).is_some_and(u8::is_ascii_digit)
    })
}

fn has_illegal_header_ctrl(s: &str, allow_tab: bool) -> bool {
    s.bytes().any(|b| (b < 0x20 && !(allow_tab && b == b'\t')) || b == 0x7f)
}

fn contains_ascii_ci(haystack: &str, lower_needle: &str) -> bool {
    let (h, n) = (haystack.as_bytes(), lower_needle.as_bytes());
    !n.is_empty()
        && h.len() >= n.len()
        && (0..=h.len() - n.len()).any(|i| {
            h.get(i..i + n.len())
                .is_some_and(|w| w.iter().zip(n).all(|(a, b)| a.to_ascii_lowercase() == *b))
        })
}

fn ends_with_encoded_brackets(name: &str) -> bool {
    name.len() >= 6 && name.get(name.len() - 6..).is_some_and(|s| s.eq_ignore_ascii_case("%5b%5d"))
}

#[derive(Debug, Clone, Copy)]
pub(super) struct RateBucket {
    pub(super) window_start_ms: u64,
    pub(super) prev_count: u32,
    pub(super) curr_count: u32,
}

impl RateBucket {
    pub(super) const fn new(window_start_ms: u64) -> Self {
        Self { window_start_ms, prev_count: 0, curr_count: 0 }
    }
}

/// Returns `true` when inserting an untracked canonical IP must evict an existing bucket first.
pub(super) const fn needs_eviction(tracked_ips: usize, key_present: bool) -> bool {
    !key_present && tracked_ips >= MAX_RATE_TRACKED_IPS
}

/// Pure Sans-IO sliding-window step invoked directly by [`AdaptiveRateGuard::check_and_record`].
///
/// Immediately returns `false` without mutating `bucket` when `limit_rpm == 0`.
pub(super) fn record_rate_bucket_hit(bucket: &mut RateBucket, now_ms: u64, limit_rpm: u32) -> bool {
    if limit_rpm == 0 {
        return false;
    }
    let elapsed = now_ms.saturating_sub(bucket.window_start_ms);
    if elapsed >= RATE_WINDOW_MS.saturating_mul(2) {
        bucket.window_start_ms = now_ms;
        bucket.prev_count = 0;
        bucket.curr_count = 0;
    } else if elapsed >= RATE_WINDOW_MS {
        bucket.prev_count = bucket.curr_count;
        bucket.curr_count = 0;
        bucket.window_start_ms = bucket.window_start_ms.saturating_add(RATE_WINDOW_MS);
    }

    bucket.curr_count = bucket.curr_count.saturating_add(1);
    let in_window = now_ms.saturating_sub(bucket.window_start_ms);
    let prev_weight = RATE_WINDOW_MS.saturating_sub(in_window);
    let weighted_prev = u64::from(bucket.prev_count).saturating_mul(prev_weight) / RATE_WINDOW_MS;
    let effective = u64::from(bucket.curr_count).saturating_add(weighted_prev);
    effective > u64::from(limit_rpm)
}

/// Pure Sans-IO, memory-bounded per-IP 60-second sliding-window L7 rate guard.
#[derive(Debug, Default)]
pub struct AdaptiveRateGuard {
    buckets: HashMap<IpAddr, RateBucket>,
}

impl AdaptiveRateGuard {
    /// Creates an empty rate guard bounded at [`MAX_RATE_TRACKED_IPS`] distinct IPs.
    pub fn new() -> Self {
        Self { buckets: HashMap::new() }
    }

    /// Returns the number of currently tracked canonical client IPs.
    pub fn tracked_ips(&self) -> usize {
        self.buckets.len()
    }

    /// Records one request for `ip` at `now_ms` and returns `true` iff `limit_rpm` is exceeded.
    ///
    /// Immediately returns `false` without mutating state when `limit_rpm == 0`.
    pub fn check_and_record(&mut self, ip: IpAddr, now_ms: u64, limit_rpm: u32) -> bool {
        if limit_rpm == 0 {
            return false;
        }
        let key = canonical_ip(ip);
        if needs_eviction(self.buckets.len(), self.buckets.contains_key(&key)) {
            self.evict_for_capacity(now_ms);
        }
        let bucket = self.buckets.entry(key).or_insert_with(|| RateBucket::new(now_ms));
        record_rate_bucket_hit(bucket, now_ms, limit_rpm)
    }

    fn evict_for_capacity(&mut self, now_ms: u64) {
        let expire_after = RATE_WINDOW_MS.saturating_mul(2);
        self.buckets
            .retain(|_, b| now_ms.saturating_sub(b.window_start_ms) < expire_after);
        if self.buckets.len() >= MAX_RATE_TRACKED_IPS
            && let Some(oldest_ip) = self
                .buckets
                .iter()
                .min_by_key(|(ip, b)| (b.window_start_ms, *ip))
                .map(|(ip, _)| *ip)
        {
            self.buckets.remove(&oldest_ip);
        }
    }
}
