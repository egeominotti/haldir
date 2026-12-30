//! What Haldir answers itself. It may stay in no cache on the way: a trap also looks at headers that a cache does not tell answers
//! apart by, so a decoy could take the place of a file of the site for everybody. And it carries the headers that every answer
//! of the app has, because an answer without them would be known by that.

use std::sync::atomic::{AtomicU64, Ordering};

use arc_swap::ArcSwapOption;
use axum::http::header::{
    ACCEPT_RANGES, AGE, ALLOW, CACHE_CONTROL, CONNECTION, CONTENT_DISPOSITION, CONTENT_ENCODING, CONTENT_LANGUAGE, CONTENT_LENGTH, CONTENT_LOCATION,
    CONTENT_RANGE, CONTENT_TYPE, DATE, ETAG, EXPIRES, LAST_MODIFIED, LINK, LOCATION, PRAGMA, REFERRER_POLICY, RETRY_AFTER, SERVER, SET_COOKIE,
    STRICT_TRANSPORT_SECURITY, TRAILER, TRANSFER_ENCODING, VARY, VIA, WWW_AUTHENTICATE, X_CONTENT_TYPE_OPTIONS, X_FRAME_OPTIONS, X_XSS_PROTECTION,
};
use axum::http::{HeaderMap, HeaderName, HeaderValue};
use axum::response::Response;

/// Marks an answer that came from the app, which decides itself how long it is kept.
#[derive(Clone, Copy)]
pub(crate) struct OfTheApp;

/// For every answer that leaves, so that none is forgotten: whatever is not marked is made up.
pub(crate) fn keep_from_caches(mut answer: Response) -> Response {
    if answer.extensions().get::<OfTheApp>().is_none() {
        answer.headers_mut().insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    }
    answer
}

/// Headers about the one answer that they came with, and not about the site.
const OF_ONE_ANSWER: [HeaderName; 26] = [
    ACCEPT_RANGES, AGE, ALLOW, CACHE_CONTROL, CONNECTION, CONTENT_DISPOSITION, CONTENT_ENCODING, CONTENT_LANGUAGE, CONTENT_LENGTH, CONTENT_LOCATION,
    CONTENT_RANGE, CONTENT_TYPE, DATE, ETAG, EXPIRES, LAST_MODIFIED, LINK, LOCATION, PRAGMA, RETRY_AFTER, SET_COOKIE, TRAILER, TRANSFER_ENCODING,
    VARY, WWW_AUTHENTICATE, HeaderName::from_static("x-request-id"),
];

/// Headers that a server or a framework puts on all of its answers.
const OF_THE_SITE: [HeaderName; 12] = [
    SERVER, VIA, STRICT_TRANSPORT_SECURITY, X_FRAME_OPTIONS, X_CONTENT_TYPE_OPTIONS, REFERRER_POLICY, X_XSS_PROTECTION,
    HeaderName::from_static("x-powered-by"), HeaderName::from_static("permissions-policy"), HeaderName::from_static("x-permitted-cross-domain-policies"),
    HeaderName::from_static("x-download-options"), HeaderName::from_static("x-dns-prefetch-control"),
];

/// A decoy in place of an answer of the app takes over its headers.
pub(crate) fn dress(mut decoy: Response, of_the_app: &HeaderMap) -> Response {
    let headers = decoy.headers_mut();
    for name in of_the_app.keys().filter(|name| !OF_ONE_ANSWER.contains(name)) {
        if !headers.contains_key(name) {
            for value in of_the_app.get_all(name) { headers.append(name.clone(), value.clone()); }
        }
    }
    decoy
}

/// The headers of the last answer of the app that was looked at, for answers that the app was not asked for.
#[derive(Default)]
pub(crate) struct SiteHeaders { last: ArcSwapOption<HeaderMap>, looked_at_ms: AtomicU64 }

impl SiteHeaders {
    /// Every ten seconds is enough: they change when the operator changes something.
    const PAUSE_MS: u64 = 10_000;

    /// `answer` as it goes out. One of the app teaches, one of Haldir is dressed.
    pub(crate) fn pass(&self, answer: Response, now_ms: u64) -> Response {
        if answer.extensions().get::<OfTheApp>().is_none() {
            return match self.last.load().as_deref() { Some(site) => dress(answer, site), None => answer };
        }
        let before = self.looked_at_ms.load(Ordering::Relaxed);
        if now_ms.saturating_sub(before) >= Self::PAUSE_MS && self.looked_at_ms.compare_exchange(before, now_ms, Ordering::Relaxed, Ordering::Relaxed).is_ok() {
            let mut site = HeaderMap::new();
            for name in OF_THE_SITE { for value in answer.headers().get_all(&name) { site.append(name.clone(), value.clone()); } }
            self.last.store(Some(std::sync::Arc::new(site)));
        }
        answer
    }
}
