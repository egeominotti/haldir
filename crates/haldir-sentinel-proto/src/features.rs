//! Pure Sans-IO proxy-invariant static feature extractor (24 Q8.8 features, zero PII).
//!
//! Temporal features `[0, 1, 11, 12, 27, 28, 29, 30]` are derived inside
//! [`crate::window_ring::RingWindow`] so offline training and live inference share
//! the exact same encoding. Feature `31` (`canonical_flags`) stores the raw bitmask
//! `0..=255` verbatim so downstream validators and the model can inspect flags directly.

use crate::arch::STATIC_FEATURES;
use crate::features_classify::{
    canonical_path_invalid, classify_path, contains_ascii_ci, first_segment_prefix_bucket,
    has_query_api_auth, hash32, is_clean_static_asset_request, method_bucket,
    referer_matches_origin, ua_family,
};
use crate::wire::SentinelEventFrame;

pub const Q8_ONE: i16 = 256;
pub const Q8_MIN: i16 = -4096;
pub const Q8_MAX: i16 = 4096;

pub const FLAG_PATH_INVALID: u32 = 1 << 0;
pub const FLAG_HAS_QUERY: u32 = 1 << 1;
pub const FLAG_NON_GET_METHOD: u32 = 1 << 2;
pub const FLAG_MISSING_UA: u32 = 1 << 3;
/// Desktop browser UA (`Chrome`/`Safari`/`Firefox`) missing all standard browser coherence headers.
pub const FLAG_UA_COHERENCE_MISMATCH: u32 = 1 << 4;
/// Post-response HTTP `4xx` status bucket (inline proxy / log extraction; `0` in `forward_auth`).
pub const FLAG_STATUS_4XX: u32 = 1 << 5;
/// Post-response HTTP `404` Not Found signal.
pub const FLAG_STATUS_404: u32 = 1 << 6;
/// Post-response HTTP `401` / `403` / `429` auth/rate-rejection signal.
pub const FLAG_STATUS_AUTH_ERR: u32 = 1 << 7;
/// Bitmask covering all post-response HTTP status flags (`bits 5..=7`).
pub const STATUS_FLAGS_MASK: u32 = FLAG_STATUS_4XX | FLAG_STATUS_404 | FLAG_STATUS_AUTH_ERR;
/// Verified BLAKE3-signed `@haldir/beacon` browser telemetry received (`bit 8`).
pub const FLAG_BEACON_VERIFIED: u32 = 1 << 8;
/// Browser reported `navigator.webdriver === true` or non-native getter override (`bit 9`).
pub const FLAG_BEACON_WEBDRIVER: u32 = 1 << 9;
/// Playwright / Puppeteer / Selenium / CDP global artifacts detected in DOM (`bit 10`).
pub const FLAG_BEACON_CDP_AUTOMATION: u32 = 1 << 10;
/// Headless viewport, empty `navigator.languages`, or HeadlessChrome marker (`bit 11`).
pub const FLAG_BEACON_HEADLESS_RENDER: u32 = 1 << 11;
/// JS `navigator.userAgent` diverged from HTTP `User-Agent` header (`bit 12`).
pub const FLAG_BEACON_UA_MISMATCH: u32 = 1 << 12;
/// Untrusted (`isTrusted == false`) or zero-pointer synthetic click burst (`bit 13`).
pub const FLAG_BEACON_SYNTHETIC_INPUT: u32 = 1 << 13;
/// Invisible ARIA-hidden DOM honeypot field interacted with (`bit 14`, hard signal).
pub const FLAG_BEACON_DOM_CANARY: u32 = 1 << 14;
/// Impossibly fast sub-20ms submission with zero human interactions (`bit 15`).
pub const FLAG_BEACON_ANOMALOUS_TIMING: u32 = 1 << 15;
/// Bitmask covering all `@haldir/beacon` browser telemetry flags (`bits 8..=15`).
pub const BEACON_FLAGS_MASK: u32 = 0xff << 8;

/// Maps an HTTP status code to its zero-PII post-response status flag bits.
pub const fn status_flags_for_http_code(status: u16) -> u32 {
    match status {
        404 => FLAG_STATUS_4XX | FLAG_STATUS_404,
        401 | 403 | 429 => FLAG_STATUS_4XX | FLAG_STATUS_AUTH_ERR,
        400..=499 => FLAG_STATUS_4XX,
        _ => 0,
    }
}

/// Applies post-response HTTP status flags to an already-extracted [`SentinelEventFrame`].
pub fn apply_response_status_flags(frame: &mut SentinelEventFrame, status: u16) {
    let bits = status_flags_for_http_code(status);
    if bits != 0 {
        frame.flags |= bits;
        frame.static_features[STATIC_FEATURES - 1] = clamp_q8(frame.flags as i32);
    }
}

#[derive(Debug, Clone, Copy)]
pub struct RawRequestView<'a> {
    pub method: &'a str,
    pub path: &'a str,
    pub query: Option<&'a str>,
    pub host: Option<&'a str>,
    pub allowed_origin: Option<&'a str>,
    pub headers: &'a [(&'a str, &'a str)],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExtractedStaticFeatures {
    pub static_features: [i16; STATIC_FEATURES],
    pub path_hash: u32,
    pub ua_hash: u32,
    pub canonical_flags: u32,
}

#[inline]
pub(crate) fn clamp_q8(val: i32) -> i16 {
    val.clamp(i32::from(Q8_MIN), i32::from(Q8_MAX)) as i16
}

#[inline]
fn scaled_q8(val: usize) -> i16 {
    clamp_q8(i32::try_from(val).unwrap_or(i32::MAX).saturating_mul(i32::from(Q8_ONE)))
}

/// Returns `true` for hop-by-hop and proxy/CDN-injected headers excluded from
/// `client_header_count` to maintain proxy-invariant train/serve parity.
pub fn is_proxy_injected_header(name: &str) -> bool {
    let lower_eq = |s: &str| name.eq_ignore_ascii_case(s);
    let starts_ci = |p: &str| name.len() >= p.len() && name.get(..p.len()).is_some_and(|h| h.eq_ignore_ascii_case(p));
    lower_eq("x-real-ip")
        || lower_eq("cdn-loop")
        || lower_eq("via")
        || lower_eq("connection")
        || lower_eq("host")
        || lower_eq("x-request-id")
        || lower_eq("link")
        || starts_ci("x-forwarded-")
        || starts_ci("x-original-")
        || starts_ci("x-haldir-")
        || starts_ci("cf-")
}

/// Fixed-point `log2(val)` in Q8.8 (`1.0 == 256`), clamped to `[0, 4096]`.
/// Returns `0` for `val <= 1` and never overflows even at `u64::MAX`.
pub fn log2_q8(val: u64) -> i16 {
    if val <= 1 {
        return 0;
    }
    let floor_log2 = 63 - val.leading_zeros();
    if floor_log2 >= 16 {
        return Q8_MAX;
    }
    let mut x: u128 = if floor_log2 <= 32 {
        u128::from(val) << (32 - floor_log2)
    } else {
        u128::from(val) >> (floor_log2 - 32)
    };
    let mut frac: i32 = 0;
    for bit in 0..8 {
        x = (x * x) >> 32;
        if x >= (1u128 << 33) {
            x >>= 1;
            frac |= 1 << (7 - bit);
        }
    }
    clamp_q8((floor_log2 as i32) * i32::from(Q8_ONE) + frac)
}

/// Shannon byte entropy in Q8.8 (`0.0..=8.0` -> `0..=2048`, clamped `[0, 4096]`).
pub fn shannon_entropy_q8(bytes: &[u8]) -> i16 {
    if bytes.is_empty() {
        return 0;
    }
    let mut counts = [0u32; 256];
    for &b in bytes {
        if let Some(slot) = counts.get_mut(usize::from(b)) {
            *slot = slot.saturating_add(1);
        }
    }
    let total = bytes.len() as f64;
    let mut entropy = 0.0_f64;
    for &c in &counts {
        if c > 0 {
            let p = f64::from(c) / total;
            entropy -= p * p.log2();
        }
    }
    if !entropy.is_finite() || entropy <= 0.0 {
        return 0;
    }
    let scaled = (entropy * f64::from(Q8_ONE)).round();
    clamp_q8(scaled.clamp(f64::from(Q8_MIN), f64::from(Q8_MAX)) as i32)
}

/// Extracts the 24 stateless proxy-invariant Q8.8 features plus `path_hash`, `ua_hash`,
/// and `canonical_flags`.
pub fn extract_static_features(req: &RawRequestView<'_>) -> ExtractedStaticFeatures {
    let query = req.query.map(|q| q.strip_prefix('?').unwrap_or(q)).unwrap_or("");
    let path_depth = req.path.split('/').filter(|s| !s.is_empty()).count().min(16);
    let query_params = if query.is_empty() {
        0
    } else {
        query.split('&').filter(|s| !s.is_empty()).count().min(32)
    };
    let is_static = is_clean_static_asset_request(req.method, req.path, req.query);
    let m_bucket = method_bucket(req.method);
    let p_class = classify_path(req.path, (!query.is_empty()).then_some(query), is_static);
    let prefix_bucket = first_segment_prefix_bucket(req.path);

    let (mut ua, mut referer, mut host_hdr) = ("", "", "");
    let (mut has_cookie, mut has_origin, mut has_auth) = (false, false, false);
    let (mut has_sec_ch_ua, mut has_accept_lang) = (false, false);
    let (mut has_sf_site, mut has_sf_mode, mut has_sf_dest) = (false, false, false);
    let (mut accept_html, mut accept_json, mut accept_enc_modern) = (false, false, false);
    let mut client_headers = 0usize;

    for &(name, raw_val) in req.headers {
        let val = raw_val.trim();
        if !is_proxy_injected_header(name) {
            client_headers = client_headers.saturating_add(1);
        }
        if name.eq_ignore_ascii_case("host") && host_hdr.is_empty() && !val.is_empty() {
            host_hdr = val;
        } else if name.eq_ignore_ascii_case("user-agent") && !val.is_empty() {
            ua = val;
        } else if name.eq_ignore_ascii_case("referer") && !val.is_empty() {
            referer = val;
        } else if name.eq_ignore_ascii_case("cookie") && !val.is_empty() {
            has_cookie = true;
        } else if name.eq_ignore_ascii_case("origin") && !val.is_empty() {
            has_origin = true;
        } else if name.eq_ignore_ascii_case("authorization") && !val.is_empty() {
            has_auth = true;
        } else if name.eq_ignore_ascii_case("sec-ch-ua") && !val.is_empty() {
            has_sec_ch_ua = true;
        } else if name.eq_ignore_ascii_case("accept-language") && !val.is_empty() {
            has_accept_lang = true;
        } else if name.eq_ignore_ascii_case("sec-fetch-site") && !val.is_empty() {
            has_sf_site = true;
        } else if name.eq_ignore_ascii_case("sec-fetch-mode") && !val.is_empty() {
            has_sf_mode = true;
        } else if name.eq_ignore_ascii_case("sec-fetch-dest") && !val.is_empty() {
            has_sf_dest = true;
        } else if name.eq_ignore_ascii_case("accept") {
            accept_html |= contains_ascii_ci(val, "text/html");
            accept_json |= contains_ascii_ci(val, "application/json");
        } else if name.eq_ignore_ascii_case("accept-encoding") {
            accept_enc_modern |= contains_ascii_ci(val, "br") || contains_ascii_ci(val, "zstd");
        }
    }

    let req_host = req.host.filter(|h| !h.trim().is_empty()).or((!host_hdr.is_empty()).then_some(host_hdr));
    let referer_same = !referer.is_empty() && referer_matches_origin(referer, req_host, req.allowed_origin);
    let sec_fetch_coherence = usize::from(has_sf_site)
        + usize::from(has_sf_mode)
        + usize::from(has_sf_dest)
        + usize::from(has_accept_lang);
    let has_any_auth = has_auth || has_query_api_auth(query);
    let auth_or_origin = usize::from(has_origin) + 2 * usize::from(has_any_auth);
    let ua_fam = ua_family(ua);

    let mut canonical_flags = 0u32;
    if canonical_path_invalid(req.path) {
        canonical_flags |= FLAG_PATH_INVALID;
    }
    if !query.is_empty() {
        canonical_flags |= FLAG_HAS_QUERY;
    }
    if !req.method.eq_ignore_ascii_case("GET") {
        canonical_flags |= FLAG_NON_GET_METHOD;
    }
    if ua.is_empty() {
        canonical_flags |= FLAG_MISSING_UA;
    }
    if matches!(ua_fam, 1..=3)
        && !has_accept_lang
        && !has_sec_ch_ua
        && !has_sf_site
        && !has_sf_mode
        && !has_sf_dest
    {
        canonical_flags |= FLAG_UA_COHERENCE_MISMATCH;
    }

    let static_features = [
        scaled_q8(usize::from(m_bucket)),                          // [0]  -> idx 2
        scaled_q8(path_depth),                                     // [1]  -> idx 3
        log2_q8((req.path.len() as u64).saturating_add(1)),        // [2]  -> idx 4
        log2_q8((query.len() as u64).saturating_add(1)),           // [3]  -> idx 5
        clamp_q8((query_params.min(32) as i32).saturating_mul(128)), // [4]  -> idx 6 (count / 2.0)
        shannon_entropy_q8(req.path.as_bytes()),                   // [5]  -> idx 7
        shannon_entropy_q8(query.as_bytes()),                      // [6]  -> idx 8
        scaled_q8(usize::from(p_class)),                           // [7]  -> idx 9
        scaled_q8(usize::from(prefix_bucket)),                     // [8]  -> idx 10
        if is_static { Q8_ONE } else { 0 },                        // [9]  -> idx 13
        if !referer.is_empty() { Q8_ONE } else { 0 },              // [10] -> idx 14
        if referer_same { Q8_ONE } else { 0 },                     // [11] -> idx 15
        if has_cookie { Q8_ONE } else { 0 },                       // [12] -> idx 16
        clamp_q8((client_headers.min(64) as i32).saturating_mul(64)), // [13] -> idx 17 (count / 4.0)
        log2_q8((ua.len() as u64).saturating_add(1)),              // [14] -> idx 18
        scaled_q8(usize::from(ua_fam)),                            // [15] -> idx 19
        scaled_q8(sec_fetch_coherence),                            // [16] -> idx 20
        if accept_html { Q8_ONE } else { 0 },                      // [17] -> idx 21
        if accept_json { Q8_ONE } else { 0 },                      // [18] -> idx 22
        if accept_enc_modern { Q8_ONE } else { 0 },                // [19] -> idx 23
        if has_sec_ch_ua { Q8_ONE } else { 0 },                    // [20] -> idx 24
        if has_accept_lang { Q8_ONE } else { 0 },                  // [21] -> idx 25
        scaled_q8(auth_or_origin),                                 // [22] -> idx 26
        clamp_q8(canonical_flags as i32),                          // [23] -> idx 31
    ];

    ExtractedStaticFeatures {
        static_features,
        path_hash: hash32(req.path.as_bytes()),
        ua_hash: hash32(ua.as_bytes()),
        canonical_flags,
    }
}
