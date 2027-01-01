//! Lists that no visitor should see: accounts, settings, and the users that WordPress tells everybody about.

use std::borrow::Cow;

use axum::Router;
use axum::extract::{Extension, State};
use axum::http::header::{AUTHORIZATION, COOKIE};
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, Uri};
use axum::response::Response;
use axum::routing::{MethodRouter, get};
use haldir_core::decoys::{Links, Page, rest_headers};
use haldir_core::{ActorKey, CanaryId, CanaryKind, CanaryMatch, normalize_path_cow, reader_bytes, reader_key_ids};

use crate::audit_log::AuditRequest;
use crate::http_guards::not_found;
use crate::note::note;
use crate::persist::{deterministic_canary_id, now_unix_ms, sha256_bytes};
use crate::standalone::guard_or_ctx;
use crate::state::{HttpConfigSnapshot, HttpState, PeerInfo, RequestContext};
use crate::story::{Reader, page, trap_link};
use crate::tarpit_stream::apply_tarpit_headers;
use crate::trapped::taking_id;

pub(crate) const INTERNAL_API_USERS_PATH: &str = "/admin/api/users";
pub(crate) const INTERNAL_API_CONFIG_PATH: &str = "/internal/config";
pub(crate) const WP_REST_USERS_PATH: &str = "/wp-json/wp/v2/users";
const WP_REST_USERS_DOMAIN: &str = "wp-rest-users";
const X_WP_NONCE: HeaderName = HeaderName::from_static("x-wp-nonce");
const SEC_FETCH_SITE: HeaderName = HeaderName::from_static("sec-fetch-site");

pub(crate) fn is_internal_api_decoy_path(path: &str) -> bool {
    matches!(path, INTERNAL_API_USERS_PATH | INTERNAL_API_CONFIG_PATH)
}

/// Returns `true` for `GET`/`HEAD` requests of somebody who is not logged in and probes the WordPress REST user list
/// (`/wp-json/wp/v2/users` or `rest_route=/wp/v2/users`, in any encoding of the query; `path` must
/// already be canonical). What a page of the site itself asks for, and what comes with a login cookie of WordPress, a nonce or an
/// `Authorization` header, is left to the site: any other cookie would only tell the visitor that the answer depends on it.
pub fn is_wp_users_enum_request(
    method: &str,
    path: &str,
    query: Option<&str>,
    headers: &HeaderMap,
) -> bool {
    if !method.eq_ignore_ascii_case("GET") && !method.eq_ignore_ascii_case("HEAD") {
        return false;
    }
    let route_path = strip_index_php_prefix(path);
    let targets_users = (route_path
        .get(..WP_REST_USERS_PATH.len())
        .is_some_and(|head| head.eq_ignore_ascii_case(WP_REST_USERS_PATH))
        && matches!(route_path.as_bytes().get(WP_REST_USERS_PATH.len()), None | Some(b'/')))
        || query.is_some_and(|q| q.split('&').any(is_wp_users_rest_route));
    if !targets_users {
        return false;
    }
    let has_value = |name: HeaderName| headers.get(name).is_some_and(|v: &HeaderValue| !v.as_bytes().trim_ascii().is_empty());
    // A theme or a headless front end has the browser ask for the authors, whoever visits. Anybody can write the header, but a page
    // that shows its visitors invented people is worse than a list that WordPress gives away anyhow.
    if headers.get(SEC_FETCH_SITE).is_some_and(|site| site.as_bytes().trim_ascii() == b"same-origin") { return false; }
    !(has_value(AUTHORIZATION) || has_value(X_WP_NONCE) || headers.get_all(COOKIE).iter().any(is_wp_login))
}

fn strip_index_php_prefix(path: &str) -> &str {
    const PREFIX: &str = "/index.php";
    if path.get(..PREFIX.len()).is_some_and(|head| head.eq_ignore_ascii_case(PREFIX))
        && matches!(path.as_bytes().get(PREFIX.len()), Some(b'/'))
    {
        path.get(PREFIX.len()..).unwrap_or(path)
    } else {
        path
    }
}

/// Whether one of the cookies is the one that WordPress sets for whoever is logged in.
fn is_wp_login(cookies: &HeaderValue) -> bool {
    cookies.as_bytes().split(|&b| b == b';').map(<[u8]>::trim_ascii)
        .any(|cookie| [&b"wordpress_logged_in_"[..], b"wordpress_sec_"].iter().any(|login| cookie.starts_with(login)))
}

/// Normalising the whole `name=value` pair decodes both and adds the leading slash.
fn is_wp_users_rest_route(pair: &str) -> bool {
    const ROUTES: [&str; 2] = ["/rest_route=/wp/v2/users", "/rest_route=wp/v2/users"];
    let bytes = pair.as_bytes();
    if !bytes.contains(&b'%') && !bytes.contains(&b'.')
        && (bytes.len() < 22 || !pair.get(..11).is_some_and(|h| h.eq_ignore_ascii_case("rest_route=")))
    {
        return false;
    }
    normalize_path_cow(pair).is_ok_and(|p| {
        ROUTES.iter().any(|route| {
            p.get(..route.len()).is_some_and(|head| head.eq_ignore_ascii_case(route))
                && matches!(p.as_bytes().get(route.len()), None | Some(b'/'))
        })
    })
}

/// Serves the user list of a WordPress site about the invented company when `http.wp_users_decoy` is
/// enabled, to callers who are not allowlisted and not logged in (blocking clean-IP `webfetch` recon).
pub(crate) fn maybe_handle_wp_users_decoy(
    state: &HttpState,
    ctx: &RequestContext,
    method: &str,
    uri: &Uri,
    headers: &HeaderMap,
) -> Option<Response> {
    let snap = state.snapshot();
    if !snap.policy.http.wp_users_decoy
        || snap.policy.shadow_mode
        || snap.policy.is_allowlisted(ctx.client_ip)
    {
        return None;
    }
    let path = normalize_path_cow(uri.path()).unwrap_or(Cow::Borrowed(uri.path()));
    if !is_wp_users_enum_request(method, &path, uri.query(), headers) {
        return None;
    }
    let ids = ["author-a", "author-b"].map(|name| deterministic_canary_id(&state.node_secret, WP_REST_USERS_DOMAIN, name));
    let authors = ids.map(|id| snap.canary_engine.mint_author(id));
    let reader = Reader::of(state, ctx, uri, headers);
    let links = Links { authors: [&authors[0], &authors[1]], ..Links::default() };
    let mut answer = page(state, &snap, &reader, Page::WordpressUsers, &path, &links);
    apply_tarpit_headers(answer.headers_mut(), "application/json; charset=UTF-8", None, rest_headers(&reader.origin(&snap), 2, 1));
    tracing::warn!(event = "wp_users_decoy", route = WP_REST_USERS_PATH, client_ip = %ctx.client_ip, "unauthenticated WP REST users recon intercepted");
    metrics::counter!("haldir_internal_api_decoys_total", "route" => "wp_rest_users").increment(1);
    crate::behavior_hook::maybe_emit(
        state, ctx, haldir_core::BehaviorSurface::Inline, method, uri.path(), uri.query(), headers,
        now_unix_ms(), haldir_core::SinkSubmissionKind::None, haldir_core::BehaviorReaction::WpDecoy,
        "wp_users_decoy", false, None, Some(200),
    );
    note_list_read(state, ctx.actor_key.clone(), ctx, WP_REST_USERS_PATH, taking_id(state, ctx, WP_REST_USERS_DOMAIN), Vec::new());
    Some(answer)
}

/// Mounts standalone fake internal API decoy endpoints behind `guard_or_ctx`.
pub(crate) fn mount_standalone_internal_api_routes(router: Router<HttpState>) -> Router<HttpState> {
    router
        .route(INTERNAL_API_USERS_PATH, handle_internal_api_route(INTERNAL_API_USERS_PATH))
        .route(INTERNAL_API_CONFIG_PATH, handle_internal_api_route(INTERNAL_API_CONFIG_PATH))
}

fn handle_internal_api_route(path: &'static str) -> MethodRouter<HttpState> {
    get(
        move |State(state): State<HttpState>,
              peer_ext: Option<Extension<PeerInfo>>,
              method: Method,
              uri: Uri,
              headers: HeaderMap| async move {
            let ctx = match guard_or_ctx(&state, peer_ext, &method, &uri, &headers) {
                Ok(ctx) => ctx,
                Err(resp) => return resp,
            };
            let snap = state.snapshot();
            let reader = Reader::of(&state, &ctx, &uri, &headers);
            render_internal_api_decoy(&state, &snap, &ctx, &reader, path).unwrap_or_else(not_found)
        },
    )
}

/// The staff list or the settings of the invented company, as `/admin/api/users` and `/internal/config` would give them away.
/// It is recorded, because it is one step of a chain that the correlator puts together.
pub(crate) fn render_internal_api_decoy(
    state: &HttpState, snap: &HttpConfigSnapshot, ctx: &RequestContext, reader: &Reader, path: &str,
) -> Option<Response> {
    let (route, what) = match path {
        INTERNAL_API_USERS_PATH => ("admin_api_users", Page::Staff),
        INTERNAL_API_CONFIG_PATH => ("internal_config", Page::Settings),
        _ => return None,
    };
    let trap = trap_link(state, snap, route);
    tracing::warn!(event = "internal_api_decoy", route = path, client_ip = %ctx.client_ip, "internal API decoy accessed");
    metrics::counter!("haldir_internal_api_decoys_total", "route" => route).increment(1);
    let given = reader_key_ids(&state.node_secret, ctx.client_ip);
    note_list_read(state, ActorKey::Ip(ctx.client_ip), ctx, path, given[2], given.to_vec());
    Some(page(state, snap, reader, what, path, &Links { trap: &trap, ..Links::default() }))
}

/// Once an hour for each reader and list.
fn note_list_read(state: &HttpState, actor: ActorKey, ctx: &RequestContext, path: &str, canary_id: CanaryId, given: Vec<CanaryId>) {
    if !state.stage.seldom.is_due(&[b"list read", &reader_bytes(ctx.client_ip), path.as_bytes()], now_unix_ms()) { return; }
    let reason = format!("internal_api:{path}");
    let token_hash = sha256_bytes(format!("{reason}:{}", ctx.client_ip).as_bytes());
    let canary = CanaryMatch { canary_id, kind: CanaryKind::ApiKey, token_hash, source: reason.clone() };
    note(state, actor, canary, &reason, "internal_api_decoy", AuditRequest::reported(path), given);
}
