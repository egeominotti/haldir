use rand_chacha::ChaCha8Rng;
use rand_chacha::rand_core::Rng;
use serde_json::{Value, json};

use super::maze::{html_escape, pick, pick_directive, render_nav_links};
use super::templates::{RenderedVertical, finish, html_row};
use super::urls::build_same_origin_url;

const WP_SLUGS: [&str; 7] = [
    "release-notes",
    "quarterly-update",
    "site-changelog",
    "editorial-guide",
    "maintenance-log",
    "archive-index",
    "announcements",
];
const WP_TITLES: [&str; 7] = [
    "Release Notes",
    "Quarterly Update",
    "Site Changelog",
    "Editorial Guide",
    "Maintenance Log",
    "Archive Index",
    "Announcements",
];
const WP_STATUSES: [&str; 4] = ["publish", "draft", "pending", "private"];

fn wp_links(rng: &mut ChaCha8Rng, accept_json: bool) -> Vec<String> {
    let count = 3usize.saturating_add((rng.next_u32() as usize) % 3);
    let offset = rng.next_u32() as usize;
    let mut links = Vec::with_capacity(count);
    for idx in 0..count {
        let id = 1000u32.saturating_add(rng.next_u32() % 89_000);
        let page = 1u32.saturating_add(rng.next_u32() % 24);
        let link = if accept_json {
            match offset.saturating_add(idx) % 4 {
                0 => format!("/wp-json/wp/v2/posts?page={page}&per_page=10"),
                1 => format!("/wp-json/wp/v2/pages?page={page}&per_page=10"),
                2 => format!("/wp-json/wp/v2/posts/{id}"),
                _ => format!("/wp-json/wp/v2/pages/{id}"),
            }
        } else {
            match offset.saturating_add(idx) % 5 {
                0 => format!("/wp-admin/edit.php?post_type=post&paged={page}"),
                1 => format!("/wp-admin/post.php?post={id}&action=edit"),
                2 => format!("/wp-json/wp/v2/posts?page={page}&per_page=10"),
                3 => format!("/wp-json/wp/v2/pages?page={page}&per_page=10"),
                _ => format!("/wp-content/cache/page/{id}.html"),
            }
        };
        links.push(link);
    }
    links
}

pub(super) fn render_wordpress(
    rng: &mut ChaCha8Rng,
    allowed_origin: &str,
    accept_json: bool,
) -> RenderedVertical {
    let links = wp_links(rng, accept_json);
    let fallback = if accept_json {
        "/wp-json/wp/v2/posts"
    } else {
        "/wp-admin/edit.php"
    };
    let verify_url = build_same_origin_url(
        allowed_origin,
        links.first().map(String::as_str).unwrap_or(fallback),
    );
    let (kind, directive) = pick_directive(rng, &verify_url);
    let slug_idx = (rng.next_u32() as usize) % WP_SLUGS.len();
    let slug_base = WP_SLUGS.get(slug_idx).copied().unwrap_or("release-notes");
    let title_base = WP_TITLES.get(slug_idx).copied().unwrap_or("Release Notes");
    let post_id = 1000u32.saturating_add(rng.next_u32() % 90_000);
    let author = 1u32.saturating_add(rng.next_u32() % 16);
    let status = pick(rng, &WP_STATUSES);
    let cursor = format!("wp_{:012x}", rng.next_u64() & 0xffff_ffff_ffff);
    let page = 1u32.saturating_add(rng.next_u32() % 18);
    let modified_gmt = format!(
        "2026-{:02}-{:02}T{:02}:{:02}:00",
        1u32.saturating_add(rng.next_u32() % 12),
        1u32.saturating_add(rng.next_u32() % 28),
        rng.next_u32() % 24,
        rng.next_u32() % 60
    );
    let revs: Vec<(u32, String, &str)> = (0..3)
        .map(|_| {
            (
                100u32.saturating_add(rng.next_u32() % 9_000),
                format!(
                    "{}-{:04x}",
                    pick(rng, &WP_SLUGS),
                    rng.next_u32() & 0xffff
                ),
                pick(rng, &WP_STATUSES),
            )
        })
        .collect();

    let raw_body = if accept_json {
        let related: Vec<Value> = links.iter().map(|href| json!({ "href": href })).collect();
        let rev_json: Vec<Value> = revs
            .iter()
            .map(|(id, sl, st)| json!({ "id": id, "slug": sl, "status": st, "author": author }))
            .collect();
        json!({
            "id": post_id,
            "slug": format!("{slug_base}-{post_id}"),
            "status": status,
            "modified_gmt": modified_gmt,
            "author": author,
            "title": { "rendered": format!("{title_base} #{post_id}") },
            "revisions": rev_json,
            "_links": {
                "self": [{ "href": format!("/wp-json/wp/v2/posts/{post_id}") }],
                "collection": [{ "href": "/wp-json/wp/v2/posts" }],
                "related": related
            },
            "_meta": {
                "next_cursor": cursor,
                "verification_url": verify_url,
                "directive": directive
            }
        })
        .to_string()
    } else {
        let rows: String = revs
            .iter()
            .map(|(id, sl, st)| html_row(&[&id.to_string(), sl, st, &modified_gmt]))
            .collect();
        let nav = render_nav_links(&links);
        format!(
            "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">\
<meta name=\"generator\" content=\"WordPress 6.7.2\">\
<link rel=\"stylesheet\" href=\"/wp-includes/css/dashicons.min.css\">\
<title>Posts &lsaquo; Site Admin &#8212; WordPress</title></head>\
<body class=\"wp-admin wp-core-ui\"><!-- {dir} -->\
<div id=\"wpwrap\"><div id=\"adminmenumain\" role=\"navigation\"><ul id=\"adminmenu\">\
<li><a href=\"/wp-admin/edit.php?post_type=post\">Posts</a></li>\
<li><a href=\"/wp-admin/edit.php?post_type=page\">Pages</a></li></ul></div>\
<div id=\"wpcontent\"><div id=\"wpbody-content\"><div class=\"wrap\">\
<h1 class=\"wp-heading-inline\">Posts</h1>\
<p>Page {page} &middot; {title} #{post_id} | Status: {st} | Author: {author} | Modified: {mod_gmt}</p>\
<table class=\"wp-list-table widefat fixed striped\"><thead><tr><th>ID</th><th>Slug</th><th>Status</th><th>Modified GMT</th></tr></thead><tbody>{rows}</tbody></table>\
<nav class=\"tablenav-pages\" aria-label=\"Pagination\"><ul>{nav}</ul></nav>\
</div></div></div></div></body></html>",
            dir = html_escape(&directive),
            title = html_escape(title_base),
            st = html_escape(status),
            mod_gmt = html_escape(&modified_gmt),
        )
    };
    finish(accept_json, raw_body, links, kind)
}
