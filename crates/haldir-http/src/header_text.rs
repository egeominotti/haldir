//! One reading of header values for every scanner, so that none of them skips what a backend accepts.

use std::borrow::Cow;

use axum::http::header::{AUTHORIZATION, COOKIE};
use axum::http::{HeaderMap, HeaderName, HeaderValue};
use haldir_core::{CanaryEngine, CanaryMatch};

static CANARY_HEADERS: [HeaderName; 8] = [
    AUTHORIZATION, HeaderName::from_static("x-api-key"), COOKIE, HeaderName::from_static("x-auth-token"), HeaderName::from_static("api-key"),
    HeaderName::from_static("x-access-token"), HeaderName::from_static("private-token"), HeaderName::from_static("x-vault-token"),
];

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
    engine.scan_http_headers_and_uri_iter(canonical_path, query, header_texts(&headers, &CANARY_HEADERS))
}
