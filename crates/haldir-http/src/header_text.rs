//! One reading of header values for every scanner, so that none of them skips what a backend accepts.

use std::borrow::Cow;

use axum::http::{HeaderMap, HeaderName, HeaderValue};
use haldir_core::{CanaryEngine, CanaryKind, CanaryMatch, is_outdated_bait};

use crate::state::{HttpConfigSnapshot, HttpState};

/// Where a request carries a key. A request has few headers, so going over them once is cheaper than looking for each of these.
fn may_hold_key(name: &HeaderName) -> bool {
    matches!(name.as_str(), "authorization" | "cookie" | "x-api-key" | "api-key" | "x-auth-token" | "x-access-token" | "private-token" | "x-vault-token")
}

/// A header value as text, or `None` when it is not UTF-8. See [`readable_headers`] for those.
pub(crate) fn header_text(value: &HeaderValue) -> Option<&str> {
    std::str::from_utf8(value.as_bytes()).ok()
}

/// The headers as the scanners must read them. A backend also accepts a value that is not UTF-8, so
/// U+FFFD takes the place of its invalid bytes: skipping the value would hide the rest of it.
/// Ordinary headers are borrowed, without an allocation.
pub(crate) fn readable_headers(headers: &HeaderMap) -> Cow<'_, HeaderMap> {
    if headers.values().all(|value| header_text(value).is_some()) {
        return Cow::Borrowed(headers);
    }
    let mut readable = headers.clone();
    for value in readable.values_mut() {
        if let Ok(text) = HeaderValue::from_bytes(String::from_utf8_lossy(value.as_bytes()).as_bytes()) {
            *value = text;
        }
    }
    Cow::Owned(readable)
}

/// Every value of the given headers, by name.
pub(crate) fn header_texts<'a>(
    headers: &'a HeaderMap,
    names: &'a [HeaderName],
) -> impl Iterator<Item = (&'a str, &'a str)> {
    names.iter().flat_map(move |name| {
        headers.get_all(name).iter().filter_map(move |value| Some((name.as_str(), header_text(value)?)))
    })
}

/// Looks for a canary in the path, the query and the credential headers of a request.
pub(crate) fn scan_for_canary(
    engine: &CanaryEngine,
    canonical_path: &str,
    query: Option<&str>,
    headers: &HeaderMap,
) -> Option<CanaryMatch> {
    let headers = readable_headers(headers);
    let keys = headers.iter().filter(|(name, _)| may_hold_key(name)).filter_map(|(name, value)| Some((name.as_str(), header_text(value)?)));
    engine.scan_http_headers_and_uri_iter(canonical_path, query, keys)
}

/// What a request to this site brings of ours. A trap link of an older version is an address that no longer exists.
pub(crate) fn scan_request(
    state: &HttpState, snap: &HttpConfigSnapshot, canonical_path: &str, query: Option<&str>, headers: &HeaderMap,
) -> Option<CanaryMatch> {
    let found = scan_for_canary(&snap.canary_engine, canonical_path, query, headers)?;
    if found.kind == CanaryKind::SemanticNonce && is_outdated_bait(&state.node_secret, &snap.cached_web_bait.bait_prefix, canonical_path) {
        return scan_for_canary(&snap.canary_engine, "/", query, headers);
    }
    Some(found)
}
