//! Tells a visitor about the invented company of this node, with keys that are theirs alone.

use std::borrow::Cow;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, Weak};

use axum::http::header::CONTENT_TYPE;
use axum::http::{HeaderMap, HeaderValue, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use haldir_core::decoys::{Links, Page, api_root, check_path, export_link, render_page};
use haldir_core::{CanaryEngine, CanaryKind, Company, DEFAULT_HTTP_SEMANTIC_SCOPE, ExploitDecoyResponse, ReaderKeys, Story};

use crate::invented::Sites;
use crate::persist::{deterministic_canary_id, now_unix_ms};
use crate::proxy_headers::visited_host;
use crate::sealed_archive::SealedArchive;
use crate::seldom::Seldom;
use crate::state::{HttpConfigSnapshot, HttpState, RequestContext};

struct CachedArchive {
    engine: Weak<CanaryEngine>,
    engine_key: usize,
    archive: Arc<SealedArchive>,
}

/// What all decoys of a node share. It follows from the node secret, so it outlives a change of the configuration.
pub(crate) struct Stage {
    pub(crate) company: Company,
    /// Path of the visual check.
    pub(crate) check_path: String,
    /// Where the internal API begins that the decoys name.
    pub(crate) api_root: String,
    pub(crate) seldom: Seldom,
    pub(crate) sites: Sites,
    archive: Mutex<Option<CachedArchive>>,
}

impl Stage {
    pub(crate) fn of(node_secret: &[u8; 32]) -> Self {
        let company = Company::of(node_secret);
        Self { check_path: check_path(&company), api_root: api_root(&company), company, seldom: Seldom::default(), sites: Sites::default(), archive: Mutex::new(None) }
    }

    /// The newest copy of the invented database. It is encrypted when the first visitor gets that far and when a newer one is
    /// due, which is once a day at most (or immediately upon canary key rotation): that takes milliseconds, and nobody can ask for it more often.
    pub(crate) fn archive(&self, state: &HttpState, snap: &HttpConfigSnapshot, now_ms: u64) -> Option<Arc<SealedArchive>> {
        let mut kept = self.archive.lock().unwrap_or_else(|e| e.into_inner());
        let made = haldir_core::decoys::archive_made(&self.company, now_ms);
        let engine_key = Arc::as_ptr(&snap.canary_engine) as usize;
        if kept.as_ref().is_none_or(|c| {
            c.engine_key != engine_key || c.engine.strong_count() == 0 || c.archive.made != made
        }) {
            let origin = &snap.policy.http.allowed_origin;
            *kept = SealedArchive::seal(&self.company, &snap.canary_engine, &state.node_secret, origin, now_ms)
                .map(|arc| CachedArchive {
                    engine: Arc::downgrade(&snap.canary_engine),
                    engine_key,
                    archive: Arc::new(arc),
                });
        }
        kept.as_ref().map(|c| Arc::clone(&c.archive))
    }
}

/// Who reads a decoy, and at which address they see the site.
#[derive(Clone)]
pub(crate) struct Reader {
    pub(crate) ip: IpAddr,
    /// The host that they asked for, and whether over HTTPS. `None` if the configuration names the site.
    site: Option<(HeaderValue, bool)>,
}

impl Reader {
    pub(crate) fn of(state: &HttpState, ctx: &RequestContext, uri: &Uri, headers: &HeaderMap) -> Self {
        // Nobody who left `http.allowed_origin` as it was has a site there. In a decoy it would give the node away.
        let is_named = !is_loopback(&state.policy().http.allowed_origin);
        let site = if is_named { None } else { visited_site(state, ctx, uri, headers) };
        Self { ip: ctx.client_ip, site }
    }

    pub(crate) fn origin<'a>(&self, snap: &'a HttpConfigSnapshot) -> Cow<'a, str> {
        let visited = self.site.as_ref().and_then(|(host, https)| Some((host.to_str().ok()?, https)));
        visited.map_or(Cow::Borrowed(snap.policy.http.allowed_origin.as_str()), |(host, https)| Cow::Owned(format!("{}://{host}", if *https { "https" } else { "http" })))
    }
}

fn is_loopback(origin: &str) -> bool {
    let host = origin.split("://").nth(1).unwrap_or(origin);
    ["127.0.0.1", "localhost", "[::1]"].iter().any(|own| host.strip_prefix(own).is_some_and(|rest| matches!(rest.bytes().next(), None | Some(b':' | b'/'))))
}

fn visited_site(state: &HttpState, ctx: &RequestContext, uri: &Uri, headers: &HeaderMap) -> Option<(HeaderValue, bool)> {
    let host = visited_host(uri, headers).filter(|host| host.len() <= 253 && host.as_bytes().iter().all(|b| b.is_ascii_alphanumeric() || b".-:[]".contains(b)))?;
    let told = headers.get("x-forwarded-proto").filter(|_| ctx.effective_peer_trusted).and_then(|v| v.to_str().ok());
    let https = told.map_or_else(|| state.tls_acceptor.load().is_some(), |proto| proto.eq_ignore_ascii_case("https"));
    Some((host, https))
}

/// Has a decoy written for `reader`.
pub(crate) fn tell<T>(state: &HttpState, snap: &HttpConfigSnapshot, reader: &Reader, write: impl FnOnce(&Story<'_>) -> T) -> T {
    let keys = ReaderKeys::of(&snap.canary_engine, &state.node_secret, reader.ip);
    write(&Story { company: &state.stage.company, keys: &keys, now_ms: now_unix_ms(), origin: &reader.origin(snap) })
}

/// A path of the internal API that only decoys name, another one for each `place` where it is written. Whoever follows it comes
/// into the tarpit, where that API answers.
pub(crate) fn trap_link(state: &HttpState, snap: &HttpConfigSnapshot, place: &str) -> String {
    let id = deterministic_canary_id(&state.node_secret, "decoy link", place);
    export_link(&state.stage.company, &snap.canary_engine.mint_stateless(CanaryKind::SemanticNonce, id, DEFAULT_HTTP_SEMANTIC_SCOPE))
}

/// Answers with a page of the site itself. Only the path of the visual check is filled in here.
pub(crate) fn page(state: &HttpState, snap: &HttpConfigSnapshot, reader: &Reader, page: Page, path: &str, links: &Links<'_>) -> Response {
    let links = Links { challenge: &state.stage.check_path, ..*links };
    respond(tell(state, snap, reader, |story| render_page(page, path, &links, story)))
}

pub(crate) fn respond(decoy: ExploitDecoyResponse) -> Response {
    (StatusCode::OK, [(CONTENT_TYPE, HeaderValue::from_static(decoy.content_type))], decoy.body.as_str().to_owned()).into_response()
}

#[cfg(test)]
mod tests {
    use super::is_loopback;

    #[test]
    fn only_an_address_of_this_machine_is_no_site() {
        for own in ["http://127.0.0.1:8080", "http://localhost", "https://localhost/", "http://[::1]:80", "http://127.0.0.1"] { assert!(is_loopback(own), "{own}"); }
        for site in ["https://shop.example", "http://127.0.0.1.shop.example", "https://localhost.example", "http://10.0.0.1"] { assert!(!is_loopback(site), "{site}"); }
    }
}
