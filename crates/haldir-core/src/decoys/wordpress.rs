//! `/wp-json/wp/v2/users` (collection, single user, `/me`, invalid subpaths) and users sitemap decoy responses.

use super::{JSON, Links, Object, Story, TEXT, answer, list};
use crate::{Company, SafeDeceptionPayload};

/// Which WordPress user-enumeration target an unauthenticated request asked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WpUsersTarget {
    /// Collection: `/wp-json/wp/v2/users` or `rest_route=/wp/v2/users`.
    List,
    /// Authenticated self probe: `/wp-json/wp/v2/users/me` -> 401 `rest_not_logged_in`.
    Me,
    /// Single user by numeric ID: `/wp-json/wp/v2/users/{id}` -> 200 object or 404 `rest_user_invalid_id`.
    ById(u64),
    /// Unknown non-numeric subpath: `/wp-json/wp/v2/users/{other}` -> 404 `rest_no_route`.
    InvalidSubpath,
    /// WordPress core users sitemap (`/wp-sitemap-users-*.xml` or `?sitemap=users`) -> 404 (crawler-safe).
    SitemapXml,
}

/// Rendered WordPress user-enumeration decoy response, sanitized through `PassiveOnlySanitizer`.
#[derive(Debug, Clone)]
pub struct WpUsersAnswer {
    pub status: u16,
    pub content_type: &'static str,
    pub is_collection: bool,
    pub body: SafeDeceptionPayload,
}

/// Number of a user. `at`: which of the people of the company, from 1 on.
pub(crate) fn author_id(company: &Company, at: usize) -> u64 {
    company.people.iter().skip(1).take(at).map(|person| company.number(&format!("author id {}", person.login), 1, 6)).sum()
}

/// Base WordPress REST API headers for single-item or error responses (without `X-WP-Total*`).
pub fn rest_single_headers(origin: &str) -> Vec<(&'static str, String)> {
    [
        ("x-robots-tag", "noindex"), ("x-content-type-options", "nosniff"), ("access-control-expose-headers", "X-WP-Total, X-WP-TotalPages, Link"),
        ("access-control-allow-headers", "Authorization, X-WP-Nonce, Content-Disposition, Content-MD5, Content-Type"), ("allow", "GET"), ("vary", "Origin"),
    ].map(|(name, value)| (name, value.to_owned())).into_iter().chain([
        ("link", format!("<{}/wp-json/>; rel=\"https://api.w.org/\"", origin.trim_end_matches('/'))),
    ]).collect()
}

/// The headers that WordPress sends with every list of its REST API, for one of `total` entries on `pages` pages.
pub fn rest_headers(origin: &str, total: u64, pages: u64) -> Vec<(&'static str, String)> {
    let mut headers = rest_single_headers(origin);
    let link = headers.pop();
    headers.push(("x-wp-total", total.to_string()));
    headers.push(("x-wp-totalpages", pages.to_string()));
    if let Some(link) = link { headers.push(link); }
    headers
}

fn user_object(at: usize, slug: &str, story: &Story<'_>) -> (u64, String) {
    let (company, origin) = (story.company, story.origin.trim_end_matches('/'));
    let all = format!("{origin}/wp-json/wp/v2/users");
    let (person, id) = (&company.people[at % 4], author_id(company, at));
    let own = Object::new().with("href", format!("{all}/{id}")).raw("targetHints", &Object::new().with("allow", ["GET"]).end()).end();
    let links = Object::new().raw("self", &list([own])).raw("collection", &list([Object::new().with("href", &all).end()])).end();
    let obj = Object::new()
        .with("id", id)
        .with("name", person.full_name())
        .with("url", "")
        .with("description", "")
        .with("link", format!("{origin}/author/{slug}/"))
        .with("slug", slug)
        .raw("meta", "[]")
        .raw("_links", &links)
        .end();
    (id, obj)
}

pub(super) fn users(links: &Links<'_>, story: &Story<'_>) -> String {
    let rows = (1..).zip(links.authors).map(|(at, slug)| user_object(at, slug, story).1);
    // PHP writes every slash with a backslash in front.
    list(rows).replace('/', "\\/")
}

/// Renders a WordPress-faithful response for the matched user-enumeration target.
pub fn render_wp_users(target: WpUsersTarget, links: &Links<'_>, story: &Story<'_>) -> WpUsersAnswer {
    const WP_JSON: &str = "application/json; charset=UTF-8";
    let (status, content_type, is_collection, raw) = match target {
        WpUsersTarget::List => (200, WP_JSON, true, users(links, story)),
        WpUsersTarget::Me => (
            401,
            WP_JSON,
            false,
            r#"{"code":"rest_not_logged_in","message":"You are not currently logged in.","data":{"status":401}}"#.to_owned(),
        ),
        WpUsersTarget::ById(wanted) => {
            if let Some((_, obj)) = (1..).zip(links.authors).map(|(at, slug)| user_object(at, slug, story)).find(|(id, _)| *id == wanted) {
                (200, WP_JSON, false, obj.replace('/', "\\/"))
            } else {
                (
                    404,
                    WP_JSON,
                    false,
                    r#"{"code":"rest_user_invalid_id","message":"Invalid user ID.","data":{"status":404}}"#.to_owned(),
                )
            }
        }
        WpUsersTarget::InvalidSubpath => (
            404,
            WP_JSON,
            false,
            r#"{"code":"rest_no_route","message":"No route was found matching the URL and request method.","data":{"status":404}}"#.to_owned(),
        ),
        WpUsersTarget::SitemapXml => (404, TEXT, false, "Not Found\n".to_owned()),
    };
    let sanitize_ct = if content_type == WP_JSON { JSON } else { TEXT };
    let body = answer((sanitize_ct, raw), story.origin).body;
    WpUsersAnswer { status, content_type, is_collection, body }
}
