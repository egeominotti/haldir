use std::net::IpAddr;

use haldir_core::decoys::{
    Links, WpUsersTarget, render_wp_users, rest_headers, rest_single_headers,
};
use haldir_core::{CanaryEngine, CanaryId, Company, ReaderKeys, Story, normalize_path_cow};

const WP_REST_USERS_PATH: &str = "/wp-json/wp/v2/users";
const WP_REST_USERS_DOMAIN: &str = "wp-rest-users";

pub(crate) struct WpDecoyReply {
    pub(crate) status: u16,
    pub(crate) headers: Vec<(String, String)>,
    pub(crate) body: String,
    pub(crate) reason: &'static str,
}

pub(crate) fn wp_users_target(
    method: &str,
    canonical_path: &str,
    query: Option<&str>,
    headers: &[(String, String)],
) -> Option<WpUsersTarget> {
    if !method.eq_ignore_ascii_case("GET") && !method.eq_ignore_ascii_case("HEAD") {
        return None;
    }
    let route_path = strip_index_php_prefix(canonical_path);
    let target = match_wp_users_path(route_path)
        .or_else(|| query.and_then(|q| q.split('&').find_map(match_wp_users_rest_route)))
        .or_else(|| match_wp_users_sitemap(canonical_path, route_path, query))?;
    if has_header_eq(headers, "sec-fetch-site", "same-origin") {
        return None;
    }
    if has_nonempty_header(headers, "authorization")
        || has_nonempty_header(headers, "x-wp-nonce")
        || has_wp_login_cookie(headers)
    {
        return None;
    }
    Some(target)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn render_wp_decoy_reply(
    node_secret: &[u8; 32],
    company: &Company,
    engine: &CanaryEngine,
    origin: &str,
    client_ip: IpAddr,
    now_ms: u64,
    target: WpUsersTarget,
) -> WpDecoyReply {
    let ids = ["author-a", "author-b"]
        .map(|name| deterministic_canary_id(node_secret, WP_REST_USERS_DOMAIN, name));
    let authors = ids.map(|id| engine.mint_author(id));
    let keys = ReaderKeys::of(engine, node_secret, client_ip);
    let story = Story { company, keys: &keys, now_ms, origin };
    let links = Links { authors: [&authors[0], &authors[1]], ..Links::default() };
    let rendered = render_wp_users(target, &links, &story);
    let mut headers = vec![
        ("content-type".to_owned(), rendered.content_type.to_owned()),
        ("cache-control".to_owned(), "no-store".to_owned()),
    ];
    let extra = if target == WpUsersTarget::SitemapXml {
        vec![("x-robots-tag", "noindex".to_owned())]
    } else if rendered.is_collection {
        rest_headers(origin, 2, 1)
    } else {
        rest_single_headers(origin)
    };
    for (k, v) in extra {
        headers.push((k.to_owned(), v));
    }
    let reason = if target == WpUsersTarget::SitemapXml {
        "wp_users_sitemap"
    } else {
        "wp_users_decoy"
    };
    WpDecoyReply {
        status: rendered.status,
        headers,
        body: rendered.body.as_str().to_owned(),
        reason,
    }
}

pub(crate) fn deterministic_canary_id(node_secret: &[u8; 32], domain: &str, name: &str) -> CanaryId {
    let mut hasher = blake3::Hasher::new_keyed(node_secret);
    hasher.update(domain.as_bytes());
    hasher.update(&[0]);
    hasher.update(name.as_bytes());
    let digest = hasher.finalize();
    let mut id = [0u8; 8];
    id.copy_from_slice(&digest.as_bytes()[..8]);
    CanaryId(id)
}

fn match_wp_users_path(route_path: &str) -> Option<WpUsersTarget> {
    if route_path
        .get(..WP_REST_USERS_PATH.len())
        .is_some_and(|h| h.eq_ignore_ascii_case(WP_REST_USERS_PATH))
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
    if path.get(..PREFIX.len()).is_some_and(|h| h.eq_ignore_ascii_case(PREFIX))
        && matches!(path.as_bytes().get(PREFIX.len()), Some(b'/'))
    {
        path.get(PREFIX.len()..).unwrap_or(path)
    } else {
        path
    }
}

fn match_wp_users_rest_route(pair: &str) -> Option<WpUsersTarget> {
    const ROUTES: [&str; 2] = ["/rest_route=/wp/v2/users", "/rest_route=wp/v2/users"];
    let bytes = pair.as_bytes();
    if !bytes.contains(&b'%')
        && !bytes.contains(&b'.')
        && (bytes.len() < 22 || !pair.get(..11).is_some_and(|h| h.eq_ignore_ascii_case("rest_route=")))
    {
        return None;
    }
    let normalized = normalize_path_cow(pair).ok()?;
    for route in ROUTES {
        if normalized.get(..route.len()).is_some_and(|h| h.eq_ignore_ascii_case(route))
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
        if mid.is_empty()
            || mid.strip_prefix('-').is_some_and(|d| !d.is_empty() && d.bytes().all(|b| b.is_ascii_digit()))
        {
            return Some(WpUsersTarget::SitemapXml);
        }
    }
    let is_root = route_path == "/" || path.eq_ignore_ascii_case("/index.php");
    if is_root && query.is_some_and(|q| q.split('&').any(is_wp_sitemap_query)) {
        return Some(WpUsersTarget::SitemapXml);
    }
    None
}

fn is_wp_sitemap_query(pair: &str) -> bool {
    let bytes = pair.as_bytes();
    if !bytes.contains(&b'%') && (bytes.len() != 13 || !pair.eq_ignore_ascii_case("sitemap=users")) {
        return false;
    }
    normalize_path_cow(pair).is_ok_and(|p| p.eq_ignore_ascii_case("/sitemap=users"))
}

fn has_nonempty_header(headers: &[(String, String)], name: &str) -> bool {
    headers.iter().any(|(k, v)| k.eq_ignore_ascii_case(name) && !v.trim().is_empty())
}

fn has_header_eq(headers: &[(String, String)], name: &str, want: &str) -> bool {
    headers.iter().any(|(k, v)| k.eq_ignore_ascii_case(name) && v.trim() == want)
}

fn has_wp_login_cookie(headers: &[(String, String)]) -> bool {
    headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("cookie"))
        .any(|(_, val)| {
            val.split(';')
                .map(str::trim)
                .any(|c| c.starts_with("wordpress_logged_in_") || c.starts_with("wordpress_sec_"))
        })
}
