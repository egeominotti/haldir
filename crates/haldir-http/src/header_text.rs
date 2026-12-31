//! One reading of header values for every scanner, so that none of them skips what a backend accepts.

use std::borrow::Cow;

use axum::http::{HeaderMap, HeaderValue};
use haldir_core::{CanaryEngine, CanaryKind, CanaryMatch, is_outdated_bait};

use crate::state::{HttpConfigSnapshot, HttpState};

/// Where a request carries a key. A request has few headers, so going over them once is cheaper than looking for each of these.
fn may_hold_key_str(name: &str) -> bool {
    matches!(name, "authorization" | "cookie" | "x-api-key" | "api-key" | "x-auth-token" | "x-access-token" | "private-token" | "x-vault-token")
}

/// A header value as text, or `None` when it is not UTF-8. See [`readable_headers`] for those.
pub(crate) fn header_text(value: &HeaderValue) -> Option<&str> {
    std::str::from_utf8(value.as_bytes()).ok()
}

fn readable_headers_owned(headers: &HeaderMap) -> HeaderMap {
    let mut readable = headers.clone();
    for value in readable.values_mut() {
        if let Ok(text) = HeaderValue::from_bytes(String::from_utf8_lossy(value.as_bytes()).as_bytes()) {
            *value = text;
        }
    }
    readable
}

/// The headers as the scanners must read them. A backend also accepts a value that is not UTF-8, so
/// U+FFFD takes the place of its invalid bytes: skipping the value would hide the rest of it.
/// Ordinary headers are borrowed, without an allocation.
pub(crate) fn readable_headers(headers: &HeaderMap) -> Cow<'_, HeaderMap> {
    if headers.values().all(|value| header_text(value).is_some()) {
        return Cow::Borrowed(headers);
    }
    Cow::Owned(readable_headers_owned(headers))
}

/// Decodes every header name/value ONCE into a stack slice (zero heap allocations for `<= 32`
/// valid UTF-8 headers), falling back to lossy U+FFFD replacement when any value is non-UTF-8.
pub(crate) fn with_readable_pairs<R>(
    headers: &HeaderMap,
    f: impl FnOnce(&[(&str, &str)]) -> R,
) -> R {
    let (mut stack, mut len, mut overflow) = ([("", ""); 32], 0usize, Vec::new());
    let mut all_utf8 = true;
    for (name, value) in headers {
        let Ok(val) = std::str::from_utf8(value.as_bytes()) else {
            all_utf8 = false;
            break;
        };
        let pair = (name.as_str(), val);
        if !overflow.is_empty() {
            overflow.push(pair);
        } else if let Some(slot) = stack.get_mut(len) {
            *slot = pair;
            len += 1;
        } else {
            overflow.extend_from_slice(&stack);
            overflow.push(pair);
        }
    }
    if all_utf8 {
        let pairs = if !overflow.is_empty() { &overflow[..] } else { stack.get(..len).unwrap_or(&[]) };
        return f(pairs);
    }
    let owned = readable_headers_owned(headers);
    let pairs: Vec<(&str, &str)> = owned
        .iter()
        .filter_map(|(name, value)| Some((name.as_str(), header_text(value)?)))
        .collect();
    f(&pairs)
}

/// Looks for a canary in the path, the query and the credential headers of a request.
pub(crate) fn scan_for_canary(
    engine: &CanaryEngine,
    canonical_path: &str,
    query: Option<&str>,
    headers: &HeaderMap,
) -> Option<CanaryMatch> {
    with_readable_pairs(headers, |pairs| scan_for_canary_pairs(engine, canonical_path, query, pairs))
}

pub(crate) fn scan_for_canary_pairs(
    engine: &CanaryEngine,
    canonical_path: &str,
    query: Option<&str>,
    pairs: &[(&str, &str)],
) -> Option<CanaryMatch> {
    let keys = pairs.iter().copied().filter(|(name, _)| may_hold_key_str(name));
    engine.scan_http_headers_and_uri_iter(canonical_path, query, keys)
}

/// What a request to this site brings of ours. A trap link of an older version is an address that no longer exists.
pub(crate) fn scan_request(
    state: &HttpState, snap: &HttpConfigSnapshot, canonical_path: &str, query: Option<&str>, headers: &HeaderMap,
) -> Option<CanaryMatch> {
    with_readable_pairs(headers, |pairs| scan_request_pairs(state, snap, canonical_path, query, pairs))
}

pub(crate) fn scan_request_pairs(
    state: &HttpState, snap: &HttpConfigSnapshot, canonical_path: &str, query: Option<&str>, pairs: &[(&str, &str)],
) -> Option<CanaryMatch> {
    let found = scan_for_canary_pairs(&snap.canary_engine, canonical_path, query, pairs)?;
    if found.kind == CanaryKind::SemanticNonce && is_outdated_bait(&state.node_secret, &snap.cached_web_bait.bait_prefix, canonical_path) {
        return scan_for_canary_pairs(&snap.canary_engine, "/", query, pairs);
    }
    Some(found)
}
