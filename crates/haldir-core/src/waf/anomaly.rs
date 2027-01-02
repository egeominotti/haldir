use std::collections::HashMap;
use std::net::IpAddr;

use crate::actor::canonical_ip;
use crate::policy::HARD_MAX_WAF_RATE_GUARD_MAX_TRACKED_IPS;

use super::{WafFinding, WafFindingKind, WafRequestView};

/// Default hard cap on simultaneously tracked client IPs in [`AdaptiveRateGuard`].
pub const MAX_RATE_TRACKED_IPS: usize = 8192;

const RATE_WINDOW_MS: u64 = 60_000;
const MAX_HPP_QUERY_PARAMS: usize = 64;
const HPP_DUPLICATE_CONFLICT_THRESHOLD: u8 = 5;

/// Detects high-confidence impossible HTTP/browser protocol contradictions and severe
/// HTTP Parameter Pollution.
pub fn detect_protocol_anomaly(req: &WafRequestView<'_>) -> Option<WafFinding> {
    let (mut accept_lang, mut seen_host, mut bad_host, mut ctrl_chars) = (false, false, false, false);
    for &(name, value) in req.headers {
        if has_illegal_header_ctrl(name, false) || has_illegal_header_ctrl(value, true) {
            ctrl_chars = true;
        }
        if name.eq_ignore_ascii_case("accept-language") {
            accept_lang |= !value.trim().is_empty();
        } else if name.eq_ignore_ascii_case("host") {
            let trimmed = value.trim();
            if seen_host || trimmed.is_empty() || trimmed.bytes().any(|b| b.is_ascii_whitespace() || b < 0x20 || b == 0x7f) {
                bad_host = true;
            }
            seen_host = true;
        }
    }

    let check_spoof = !accept_lang && (bad_host || ctrl_chars);
    if req.is_http10 || check_spoof {
        let (mut chrome, mut firefox, mut accept_html) = (false, false, false);
        for &(name, value) in req.headers {
            if name.eq_ignore_ascii_case("user-agent") {
                chrome |= has_modern_browser_token(value, "Chrome/");
                if req.is_http10 { firefox |= has_modern_browser_token(value, "Firefox/"); }
            } else if check_spoof && name.eq_ignore_ascii_case("accept") {
                accept_html |= contains_ascii_ci(value, "text/html");
            }
        }
        if req.is_http10 && (chrome || firefox) {
            return Some(WafFinding {
                kind: WafFindingKind::ProtocolAnomaly,
                fingerprint: "proto:modern_browser_http10",
                location: "protocol",
            });
        }
        if check_spoof && chrome && accept_html {
            return Some(WafFinding {
                kind: WafFindingKind::ProtocolAnomaly,
                fingerprint: "proto:spoofed_chrome_headers",
                location: "headers",
            });
        }
    }
    req.query.and_then(detect_hpp)
}

fn detect_hpp(raw_q: &str) -> Option<WafFinding> {
    let q = raw_q.strip_prefix('?').unwrap_or(raw_q);
    // Both HPP rules need >= 5 params (>= 4 '&' separators); skip 2.5 KiB stack init on normal queries.
    if q.is_empty() || !has_at_least_four_amps(q.as_bytes()) {
        return None;
    }
    let mut param_count = 0usize;
    let mut slots: [(&str, &str, u8, bool); MAX_HPP_QUERY_PARAMS] = [("", "", 0, false); MAX_HPP_QUERY_PARAMS];
    let mut used = 0usize;

    for seg in q.split('&') {
        if seg.is_empty() { continue; }
        let (name, val) = seg.split_once('=').unwrap_or((seg, ""));
        param_count = param_count.saturating_add(usize::from(!is_list_element(name.as_bytes())));
        if param_count > MAX_HPP_QUERY_PARAMS {
            return Some(WafFinding {
                kind: WafFindingKind::ProtocolAnomaly,
                fingerprint: "proto:hpp_param_flood",
                location: "query",
            });
        }
        if name.is_empty() || name.ends_with("[]") || ends_with_encoded_brackets(name) {
            continue;
        }
        if let Some(entry) = slots.get_mut(..used).and_then(|s| s.iter_mut().find(|e| e.0 == name)) {
            entry.2 = entry.2.saturating_add(1);
            // Shoppers tick several sizes of one filter. An `id` names one thing, and comments hide
            // the commas with which some servers join the copies.
            if entry.1 != val && names_one_thing(name) || holds_comment_mark(val) { entry.3 = true; }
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

fn has_at_least_four_amps(bytes: &[u8]) -> bool {
    #[cfg(not(kani))]
    {
        memchr::memchr_iter(b'&', bytes).nth(3).is_some()
    }
    #[cfg(kani)]
    {
        bytes.iter().filter(|&&b| b == b'&').take(4).count() >= 4
    }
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

pub(super) fn contains_ascii_ci(haystack: &str, lower_needle: &str) -> bool {
    let (h, n) = (haystack.as_bytes(), lower_needle.as_bytes());
    !n.is_empty()
        && h.len() >= n.len()
        && (0..=h.len() - n.len()).any(|i| {
            h.get(i..i + n.len())
                .is_some_and(|w| w.iter().zip(n).all(|(a, b)| a.to_ascii_lowercase() == *b))
        })
}

/// `size[3]` or `item%5B7%5D`: forms of WordPress and others have hundreds of them.
pub(super) fn is_list_element(name: &[u8]) -> bool {
    let has = |raw: &[u8], encoded: &[u8]| name.windows(raw.len()).any(|w| w == raw) || name.windows(encoded.len()).any(|w| w.eq_ignore_ascii_case(encoded));
    has(b"[", b"%5b") && (name.ends_with(b"]") || name.len() >= 3 && name.get(name.len() - 3..).is_some_and(|s| s.eq_ignore_ascii_case(b"%5d")))
}

fn names_one_thing(name: &str) -> bool {
    let bytes = name.as_bytes();
    bytes.get(..2).is_some_and(|w| w.eq_ignore_ascii_case(b"id")) && !bytes.get(2).is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_' || *b == b'-')
}

/// `/*` in front of a comma or `*/` behind it, but not the `*/*` of a list of media types.
fn holds_comment_mark(value: &str) -> bool {
    let plain = value.to_ascii_lowercase().replace("%2f", "/").replace("%2a", "*").replace("*/*", "");
    plain.contains("/*") || plain.contains("*/")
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

/// Whether a window from `start_ms` is over, or starts in the future because the clock was set back
/// since then. Parallel requests can be counted slightly out of order, hence the second.
pub(super) const fn is_window_over(start_ms: u64, now_ms: u64, length_ms: u64) -> bool {
    now_ms.saturating_sub(start_ms) >= length_ms || start_ms.saturating_sub(now_ms) > 1_000
}

/// Returns `true` when inserting an untracked canonical IP must evict an existing bucket first.
#[cfg(kani)]
pub(super) const fn needs_eviction(tracked_ips: usize, max_tracked_ips: usize, key_present: bool) -> bool {
    !key_present && tracked_ips >= max_tracked_ips
}

/// Pure Sans-IO sliding-window step invoked directly by [`AdaptiveRateGuard::check_and_record`].
///
/// Immediately returns `false` without mutating `bucket` when `limit_rpm == 0`.
pub(super) fn record_rate_bucket_hit(bucket: &mut RateBucket, now_ms: u64, limit_rpm: u32) -> bool {
    if limit_rpm == 0 {
        return false;
    }
    if is_window_over(bucket.window_start_ms, now_ms, RATE_WINDOW_MS.saturating_mul(2)) {
        bucket.window_start_ms = now_ms;
        bucket.prev_count = 0;
        bucket.curr_count = 0;
    } else if now_ms.saturating_sub(bucket.window_start_ms) >= RATE_WINDOW_MS {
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
#[derive(Debug)]
pub struct AdaptiveRateGuard {
    buckets: HashMap<IpAddr, RateBucket>,
    max_tracked_ips: usize,
}

impl Default for AdaptiveRateGuard {
    fn default() -> Self {
        Self::new()
    }
}

impl AdaptiveRateGuard {
    /// Creates an empty rate guard bounded at [`MAX_RATE_TRACKED_IPS`] distinct IPs.
    pub fn new() -> Self {
        Self { buckets: HashMap::new(), max_tracked_ips: MAX_RATE_TRACKED_IPS }
    }

    /// Creates an empty rate guard with an explicit per-instance cap
    /// (`1..=HARD_MAX_WAF_RATE_GUARD_MAX_TRACKED_IPS`), allowing sharded high-traffic callers to
    /// enforce the exact configured global bound.
    pub fn with_max_tracked_ips(max_tracked_ips: usize) -> Self {
        Self {
            buckets: HashMap::new(),
            max_tracked_ips: max_tracked_ips.clamp(1, HARD_MAX_WAF_RATE_GUARD_MAX_TRACKED_IPS),
        }
    }

    /// Updates the tracked-IP cap live (e.g. on `SIGHUP`), evicting expired or oldest buckets if
    /// the new cap is smaller than the currently tracked count.
    pub fn set_max_tracked_ips(&mut self, max_tracked_ips: usize, now_ms: u64) {
        self.max_tracked_ips = max_tracked_ips.clamp(1, HARD_MAX_WAF_RATE_GUARD_MAX_TRACKED_IPS);
        if self.buckets.len() > self.max_tracked_ips {
            let expire_after = RATE_WINDOW_MS.saturating_mul(2);
            self.buckets.retain(|_, b| !is_window_over(b.window_start_ms, now_ms, expire_after));
            while self.buckets.len() > self.max_tracked_ips {
                let Some(oldest) = self.buckets.iter().min_by_key(|(ip, b)| (b.window_start_ms, *ip)).map(|(ip, _)| *ip) else { break };
                self.buckets.remove(&oldest);
            }
        }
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
        if !self.buckets.contains_key(&key) && self.buckets.len() >= self.max_tracked_ips {
            self.evict_for_capacity(now_ms);
        }
        let bucket = self.buckets.entry(key).or_insert_with(|| RateBucket::new(now_ms));
        record_rate_bucket_hit(bucket, now_ms, limit_rpm)
    }

    fn evict_for_capacity(&mut self, now_ms: u64) {
        let expire_after = RATE_WINDOW_MS.saturating_mul(2);
        self.buckets
            .retain(|_, b| !is_window_over(b.window_start_ms, now_ms, expire_after));
        if self.buckets.len() >= self.max_tracked_ips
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
