//! What Haldir answers itself. It may stay in no cache on the way: a trap also looks at headers that a cache does not tell answers
//! apart by, so a decoy could take the place of a file of the site for everybody. And it carries the headers that every answer
//! of the app has, because an answer without them would be known by that.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use arc_swap::ArcSwapOption;
use axum::body::Body;
use axum::http::header::{
    ACCEPT_RANGES, AGE, ALLOW, CACHE_CONTROL, CONNECTION, CONTENT_DISPOSITION, CONTENT_ENCODING, CONTENT_LANGUAGE, CONTENT_LENGTH, CONTENT_LOCATION,
    CONTENT_RANGE, CONTENT_TYPE, DATE, ETAG, EXPIRES, HOST, LAST_MODIFIED, LINK, LOCATION, PRAGMA, REFERRER_POLICY, RETRY_AFTER, SERVER, SET_COOKIE,
    STRICT_TRANSPORT_SECURITY, TRAILER, TRANSFER_ENCODING, VARY, VIA, WWW_AUTHENTICATE, X_CONTENT_TYPE_OPTIONS, X_FRAME_OPTIONS, X_XSS_PROTECTION,
};
use axum::http::{HeaderMap, HeaderName, HeaderValue, Request};
use axum::response::Response;

use crate::context::is_told_by_proxy;
use crate::state::{HttpState, PeerInfo};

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

/// Orders to a cache or to a web server on the way, and checksums. A network that delivers files listens to `CDN-Cache-Control` and
/// its like before `Cache-Control`, and would give the keys of one reader to everybody.
fn is_order(name: &HeaderName) -> bool {
    let name = name.as_str();
    ["cache-control", "edge-control", "digest", "surrogate-control", "content-md5", "cache-tag", "cache-tags", "surrogate-key", "x-key", "xkey"].iter().any(|end| name.ends_with(end))
        || ["x-accel-", "x-sendfile", "x-lighttpd-send-file", "x-litespeed-"].iter().any(|start| name.starts_with(start))
}

/// Headers that a server or a framework puts on all of its answers.
const OF_THE_SITE: [HeaderName; 12] = [
    SERVER, VIA, STRICT_TRANSPORT_SECURITY, X_FRAME_OPTIONS, X_CONTENT_TYPE_OPTIONS, REFERRER_POLICY, X_XSS_PROTECTION,
    HeaderName::from_static("x-powered-by"), HeaderName::from_static("permissions-policy"), HeaderName::from_static("x-permitted-cross-domain-policies"),
    HeaderName::from_static("x-download-options"), HeaderName::from_static("x-dns-prefetch-control"),
];

/// A decoy in place of an answer of the app takes over its headers.
pub(crate) fn dress(mut decoy: Response, of_the_app: &HeaderMap) -> Response {
    let headers = decoy.headers_mut();
    for name in of_the_app.keys().filter(|name| !OF_ONE_ANSWER.contains(name) && !is_order(name)) {
        if !headers.contains_key(name) {
            for value in of_the_app.get_all(name) { headers.append(name.clone(), value.clone()); }
        }
    }
    decoy
}

/// One of the sites behind this node, by the name that was asked for.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct Site(u64);

impl Site {
    /// A proxy in front may ask by another name than the visitor did, and says so.
    pub(crate) fn of(state: &HttpState, req: &Request<Body>) -> Self {
        let told = req.headers().get_all("x-forwarded-host").iter().next_back();
        let told = told.filter(|_| req.extensions().get::<PeerInfo>().is_some_and(|peer| is_told_by_proxy(*peer, state)));
        let asked = || req.uri().authority().map(|name| name.as_str().as_bytes()).or_else(|| req.headers().get(HOST).map(HeaderValue::as_bytes));
        Self::named(told.map(HeaderValue::as_bytes).or_else(asked).unwrap_or_default())
    }

    /// FNV-1a. If two names are taken for one, a decoy has the headers of the other site.
    fn named(name: &[u8]) -> Self {
        Self(name.iter().fold(0xcbf2_9ce4_8422_2325, |hash, byte| (hash ^ u64::from(byte.to_ascii_lowercase())).wrapping_mul(0x0100_0000_01b3)))
    }
}

struct Seen { site: Site, looked_at_ms: AtomicU64, headers: HeaderMap }

/// The headers of the last answer of the app that was looked at, for answers that the app was not asked for. What it says on one site
/// is not said on another one.
pub(crate) struct Sites(Box<[ArcSwapOption<Seen>]>);

impl Default for Sites {
    fn default() -> Self { Self((0..Self::PLACES).map(|_| ArcSwapOption::empty()).collect()) }
}

impl Sites {
    /// A visitor can ask for any name, so there is a fixed number of places.
    const PLACES: usize = 256;
    /// Every ten seconds is enough: they change when the operator changes something.
    const PAUSE_MS: u64 = 10_000;
    /// A site that has visitors keeps its place.
    const FORGET_MS: u64 = 60_000;

    /// Each site may have one of four places, so that two of them seldom contend for the same.
    fn places(&self, site: Site) -> impl Iterator<Item = &ArcSwapOption<Seen>> {
        site.0.to_le_bytes().into_iter().take(4).filter_map(|at| self.0.get(usize::from(at)))
    }

    /// `answer` as it goes out. One of the app teaches, one of Haldir is dressed.
    pub(crate) fn pass(&self, site: Site, answer: Response, now_ms: u64) -> Response {
        let own = self.places(site).map(|place| (place, place.load())).find(|(_, seen)| seen.as_deref().is_some_and(|seen| seen.site == site));
        if answer.extensions().get::<OfTheApp>().is_none() {
            return match own.as_ref().and_then(|(_, seen)| seen.as_deref()) { Some(own) => dress(answer, &own.headers), None => answer };
        }
        let pause = if own.is_some() { Self::PAUSE_MS } else { Self::FORGET_MS };
        let is_due = |seen: Option<&Seen>| seen.is_none_or(|seen| {
            let before = seen.looked_at_ms.load(Ordering::Relaxed);
            // Of many answers at once, one teaches.
            now_ms.saturating_sub(before) >= pause && seen.looked_at_ms.compare_exchange(before, now_ms, Ordering::Relaxed, Ordering::Relaxed).is_ok()
        });
        let due = match own {
            Some((place, seen)) => is_due(seen.as_deref()).then_some(place),
            None => self.places(site).find(|place| is_due(place.load().as_deref())),
        };
        if let Some(place) = due {
            let mut headers = HeaderMap::new();
            for name in OF_THE_SITE { for value in answer.headers().get_all(&name) { headers.append(name.clone(), value.clone()); } }
            place.store(Some(Arc::new(Seen { site, looked_at_ms: AtomicU64::new(now_ms), headers })));
        }
        answer
    }
}

#[cfg(test)]
mod tests {
    use axum::response::{IntoResponse, Response};

    use super::{OfTheApp, Site, Sites};

    fn of_the_app(server: &str) -> Response {
        let mut answer = [("server", server)].into_response();
        answer.extensions_mut().insert(OfTheApp);
        answer
    }

    /// Whoever delivers pages for forty customers has all of them behind one node.
    #[test]
    fn many_sites_have_a_place_each() {
        let sites = Sites::default();
        let names: Vec<String> = (0..40_u32).map(|n| format!("{}.example", blake3::hash(&n.to_le_bytes()).to_hex().get(..9).unwrap_or_default())).collect();
        for name in &names { sites.pass(Site::named(name.as_bytes()), of_the_app(name), 1_000); }
        let forgotten: Vec<&String> = names.iter().filter(|name| sites.pass(Site::named(name.as_bytes()), "refused".into_response(), 2_000).headers().get("server").is_none_or(|server| server != name.as_str())).collect();
        assert!(forgotten.is_empty(), "{forgotten:?}");
    }

    #[test]
    fn names_that_nobody_visits_do_not_push_out_a_site_and_take_no_memory() {
        let sites = Sites::default();
        let site = |name: &str| Site::named(name.as_bytes());
        let server = |name: &str, now_ms: u64| sites.pass(site(name), "refused".into_response(), now_ms).headers().get("server").map(|value| value.to_str().expect("text").to_owned());
        let shop = "shop.example";
        sites.pass(site(shop), of_the_app("nginx"), 1_000);
        for second in 1..120u64 {
            let now_ms = 1_000 + second * 1_000;
            for n in 0..50 { sites.pass(site(&format!("n{second}-{n}.example")), of_the_app("other"), now_ms); }
            assert_eq!(server("SHOP.example", now_ms).as_deref(), Some("nginx"), "{second}");
            // The shop has few visitors.
            if second % 30 == 0 { sites.pass(site(shop), of_the_app("nginx"), now_ms); }
        }
        assert_eq!(sites.0.len(), 256);
        // What the operator changes is seen after a moment.
        sites.pass(site(shop), of_the_app("Caddy"), 200_000);
        assert_eq!(server(shop, 200_000).as_deref(), Some("Caddy"));
    }
}
