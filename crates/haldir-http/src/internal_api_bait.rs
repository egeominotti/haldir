//! Lists that no visitor should see: accounts, settings, and the users that WordPress tells everybody about.

use std::borrow::Cow;

use axum::Router;
use axum::extract::{Extension, State};
use axum::http::header::{AUTHORIZATION, COOKIE};
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::routing::{MethodRouter, get};
use haldir_core::decoys::{Links, Page, WpUsersTarget, render_wp_users, rest_headers, rest_single_headers};
use haldir_core::{ActorKey, CanaryId, CanaryKind, CanaryMatch, normalize_path_cow, reader_bytes, reader_key_ids};

use crate::audit_log::AuditRequest;
use crate::http_guards::not_found;
use crate::note::note;
use crate::persist::{deterministic_canary_id, now_unix_ms, sha256_bytes};
use crate::standalone::guard_or_ctx;
use crate::state::{HttpConfigSnapshot, HttpState, PeerInfo, RequestContext};
use crate::story::{Reader, page, tell, trap_link};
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
/// (`/wp-json/wp/v2/users*`, `rest_route=/wp/v2/users*`, or `/wp-sitemap-users-*.xml` / `?sitemap=users`; `path` must
/// already be canonical). What a page of the site itself asks for, and what comes with a login cookie of WordPress, a nonce or an
/// `Authorization` header, is left to the site: any other cookie would only tell the visitor that the answer depends on it.
pub fn is_wp_users_enum_request(
    method: &str,
    path: &str,
    query: Option<&str>,
    headers: &HeaderMap,
) -> bool {
    wp_users_target(method, path, query, headers).is_some()
}

fn wp_users_target(
    method: &str,
    path: &str,
    query: Option<&str>,
    headers: &HeaderMap,
) -> Option<WpUsersTarget> {
    if !method.eq_ignore_ascii_case("GET") && !method.eq_ignore_ascii_case("HEAD") {
        return None;
    }
    let route_path = strip_index_php_prefix(path);
    let target = match_wp_users_path(route_path)
        .or_else(|| query.and_then(|q| q.split('&').find_map(match_wp_users_rest_route)))
        .or_else(|| match_wp_users_sitemap(path, route_path, query))?;
    let has_value = |name: HeaderName| headers.get(name).is_some_and(|v: &HeaderValue| !v.as_bytes().trim_ascii().is_empty());
    // A theme or a headless front end has the browser ask for the authors, whoever visits. Anybody can write the header, but a page
    // that shows its visitors invented people is worse than a list that WordPress gives away anyhow.
    if headers.get(SEC_FETCH_SITE).is_some_and(|site| site.as_bytes().trim_ascii() == b"same-origin") { return None; }
    if has_value(AUTHORIZATION) || has_value(X_WP_NONCE) || headers.get_all(COOKIE).iter().any(is_wp_login) {
        return None;
    }
    Some(target)
}

fn match_wp_users_path(route_path: &str) -> Option<WpUsersTarget> {
    if route_path.get(..WP_REST_USERS_PATH.len()).is_some_and(|head| head.eq_ignore_ascii_case(WP_REST_USERS_PATH))
        && matches!(route_path.as_bytes().get(WP_REST_USERS_PATH.len()), None | Some(b'/'))
    {
        return Some(parse_users_subpath(&route_path[WP_REST_USERS_PATH.len()..]));
    }
    None
}

fn parse_users_subpath(rest: &str) -> WpUsersTarget {
    if rest.is_empty() || rest == "/" {
        return WpUsersTarget::List;
    }
    let trimmed = rest.strip_prefix('/').unwrap_or(rest);
    let seg = trimmed.strip_suffix('/').unwrap_or(trimmed);
    if seg.is_empty() {
        return WpUsersTarget::List;
    }
    if seg.contains('/') {
        return WpUsersTarget::InvalidSubpath;
    }
    if seg.eq_ignore_ascii_case("me") {
        return WpUsersTarget::Me;
    }
    if seg.bytes().all(|b| b.is_ascii_digit()) {
        return seg.parse::<u64>().map_or(WpUsersTarget::InvalidSubpath, WpUsersTarget::ById);
    }
    WpUsersTarget::InvalidSubpath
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
fn match_wp_users_rest_route(pair: &str) -> Option<WpUsersTarget> {
    const ROUTES: [&str; 2] = ["/rest_route=/wp/v2/users", "/rest_route=wp/v2/users"];
    let bytes = pair.as_bytes();
    if !bytes.contains(&b'%') && !bytes.contains(&b'.')
        && (bytes.len() < 22 || !pair.get(..11).is_some_and(|h| h.eq_ignore_ascii_case("rest_route=")))
    {
        return None;
    }
    let normalized = normalize_path_cow(pair).ok()?;
    for route in ROUTES {
        if normalized.get(..route.len()).is_some_and(|head| head.eq_ignore_ascii_case(route))
            && matches!(normalized.as_bytes().get(route.len()), None | Some(b'/'))
        {
            return Some(parse_users_subpath(&normalized[route.len()..]));
        }
    }
    None
}

fn match_wp_users_sitemap(path: &str, route_path: &str, query: Option<&str>) -> Option<WpUsersTarget> {
    const PREFIX: &str = "/wp-sitemap-users";
    const SUFFIX: &str = ".xml";
    if route_path.len() >= PREFIX.len() + SUFFIX.len()
        && route_path.get(..PREFIX.len()).is_some_and(|h| h.eq_ignore_ascii_case(PREFIX))
        && route_path.get(route_path.len() - SUFFIX.len()..).is_some_and(|t| t.eq_ignore_ascii_case(SUFFIX))
    {
        let mid = &route_path[PREFIX.len()..route_path.len() - SUFFIX.len()];
        if mid.is_empty() || mid.strip_prefix('-').is_some_and(|d| !d.is_empty() && d.bytes().all(|b| b.is_ascii_digit())) {
            return Some(WpUsersTarget::SitemapXml);
        }
    }
    let is_root_entry = route_path == "/" || path.eq_ignore_ascii_case("/index.php");
    if is_root_entry && query.is_some_and(|q| q.split('&').any(is_wp_users_sitemap_query)) {
        return Some(WpUsersTarget::SitemapXml);
    }
    None
}

fn is_wp_users_sitemap_query(pair: &str) -> bool {
    let bytes = pair.as_bytes();
    if !bytes.contains(&b'%') && (bytes.len() != 13 || !pair.eq_ignore_ascii_case("sitemap=users")) {
        return false;
    }
    normalize_path_cow(pair).is_ok_and(|p| p.eq_ignore_ascii_case("/sitemap=users"))
}

/// Serves WordPress-faithful decoy responses for unauthenticated user enumeration when `http.wp_users_decoy` is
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
    let target = wp_users_target(method, &path, uri.query(), headers)?;
    let ids = ["author-a", "author-b"].map(|name| deterministic_canary_id(&state.node_secret, WP_REST_USERS_DOMAIN, name));
    let authors = ids.map(|id| snap.canary_engine.mint_author(id));
    let reader = Reader::of(state, ctx, uri, headers);
    let links = Links { authors: [&authors[0], &authors[1]], ..Links::default() };
    let rendered = tell(state, &snap, &reader, |story| render_wp_users(target, &links, story));
    let status = StatusCode::from_u16(rendered.status).unwrap_or(StatusCode::OK);
    let mut answer = (status, rendered.body.as_str().to_owned()).into_response();
    let extra = if target == WpUsersTarget::SitemapXml {
        vec![("x-robots-tag", "noindex".to_owned())]
    } else if rendered.is_collection {
        rest_headers(&reader.origin(&snap), 2, 1)
    } else {
        rest_single_headers(&reader.origin(&snap))
    };
    apply_tarpit_headers(answer.headers_mut(), rendered.content_type, None, extra);
    let (metric_route, reason) = if target == WpUsersTarget::SitemapXml {
        ("wp_users_sitemap", "wp_users_sitemap")
    } else {
        tracing::warn!(event = "wp_users_decoy", route = WP_REST_USERS_PATH, client_ip = %ctx.client_ip, "unauthenticated WP REST users recon intercepted");
        note_list_read(state, ctx.actor_key.clone(), ctx, WP_REST_USERS_PATH, taking_id(state, ctx, WP_REST_USERS_DOMAIN), Vec::new());
        ("wp_rest_users", "wp_users_decoy")
    };
    metrics::counter!("haldir_internal_api_decoys_total", "route" => metric_route).increment(1);
    crate::behavior_hook::maybe_emit(
        state, ctx, haldir_core::BehaviorSurface::Inline, method, uri.path(), uri.query(), headers,
        now_unix_ms(), haldir_core::SinkSubmissionKind::None, haldir_core::BehaviorReaction::WpDecoy,
        reason, false, None, Some(rendered.status),
    );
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
