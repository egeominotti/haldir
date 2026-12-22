use rand_chacha::ChaCha8Rng;
use rand_chacha::rand_core::Rng;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::PassiveOnlySanitizer;
use super::camouflage_scan::{
    MAX_SCAN_BYTES, MAX_STYLESHEETS, MAX_TAG_BYTES, MAX_TITLE_CHARS, MAX_URL_PREFIXES, clean_text,
    extract_attr, extract_tag_attr, extract_tag_text, find_tag_end, find_tag_start,
    safe_prefix_str, sanitize_body_class, sanitize_lang, sanitize_stylesheet_href,
    sanitize_url_prefix,
};
use super::maze::{html_escape, pick, pick_directive, render_nav_links};
use super::templates::{RenderedVertical, finish};
use super::urls::build_same_origin_url;

const MAX_SERVER_HEADER_CHARS: usize = 48;
const DEFAULT_TITLE: &str = "Portal";
const DEFAULT_LANG: &str = "en";
const DEFAULT_BODY_CLASS: &str = "site-page";
const FALLBACK_PREFIXES: [&str; 3] = ["/catalog", "/archive", "/collections"];
const CAMO_SLUGS: [&str; 8] = [
    "item", "entry", "detail", "edition", "series", "overview", "archive", "record",
];
const CAMO_STATUSES: [&str; 4] = ["published", "available", "updated", "indexed"];

/// Strictly sanitized, same-origin site fingerprint extracted from upstream HTML and headers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CamouflageProfile {
    pub site_title: String,
    pub lang: String,
    pub body_class: String,
    pub stylesheets: Vec<String>,
    pub url_prefixes: Vec<String>,
    pub server_header: Option<String>,
    pub not_found_heading: Option<String>,
}

impl CamouflageProfile {
    /// Extracts a passive, strictly same-origin [`CamouflageProfile`] from sampled upstream HTML and headers.
    pub fn extract_from_samples(
        home_html: &str,
        not_found_html: Option<&str>,
        headers: &[(&str, &str)],
        allowed_origin: &str,
    ) -> Self {
        let home = safe_prefix_str(home_html, MAX_SCAN_BYTES);
        let lower = home.to_ascii_lowercase();

        let site_title = extract_tag_text(home, &lower, "title", allowed_origin)
            .unwrap_or_else(|| DEFAULT_TITLE.to_owned());
        let lang = extract_tag_attr(home, &lower, "html", "lang")
            .and_then(sanitize_lang)
            .unwrap_or_else(|| DEFAULT_LANG.to_owned());
        let body_class = extract_tag_attr(home, &lower, "body", "class")
            .and_then(sanitize_body_class)
            .unwrap_or_else(|| DEFAULT_BODY_CLASS.to_owned());
        let stylesheets = extract_stylesheets(home, &lower, allowed_origin);
        let url_prefixes = extract_url_prefixes(home, &lower, allowed_origin);
        let server_header = extract_server_header(headers);
        let not_found_heading = not_found_html.and_then(|nf| {
            let nf_slice = safe_prefix_str(nf, MAX_SCAN_BYTES);
            let nf_lower = nf_slice.to_ascii_lowercase();
            extract_tag_text(nf_slice, &nf_lower, "h1", allowed_origin)
                .or_else(|| extract_tag_text(nf_slice, &nf_lower, "title", allowed_origin))
        });

        Self {
            site_title,
            lang,
            body_class,
            stylesheets,
            url_prefixes,
            server_header,
            not_found_heading,
        }
    }
}

pub(super) fn render_camouflaged(
    profile: &CamouflageProfile,
    rng: &mut ChaCha8Rng,
    allowed_origin: &str,
    accept_json: bool,
) -> RenderedVertical {
    let normalized_prefixes: Vec<String> = profile
        .url_prefixes
        .iter()
        .filter_map(|p| sanitize_url_prefix(p, allowed_origin))
        .take(MAX_URL_PREFIXES)
        .collect();
    let prefix_refs: Vec<&str> = normalized_prefixes.iter().map(String::as_str).collect();
    let prefixes: &[&str] = if prefix_refs.is_empty() {
        &FALLBACK_PREFIXES
    } else {
        &prefix_refs
    };

    let count = 3usize.saturating_add((rng.next_u32() as usize) % 3);
    let offset = rng.next_u32() as usize;
    let mut links = Vec::with_capacity(count);
    for idx in 0..count {
        let prefix = prefixes
            .get(offset.saturating_add(idx) % prefixes.len().max(1))
            .copied()
            .unwrap_or("/catalog");
        links.push(format!("{prefix}/{}-{:08x}", pick(rng, &CAMO_SLUGS), rng.next_u32()));
    }

    let fallback = prefixes.first().copied().unwrap_or("/catalog");
    let verify_url = build_same_origin_url(
        allowed_origin,
        links.first().map(String::as_str).unwrap_or(fallback),
    );
    let (directive_kind, directive) = pick_directive(rng, &verify_url);

    let title = clean_text(&profile.site_title, MAX_TITLE_CHARS, allowed_origin)
        .unwrap_or_else(|| DEFAULT_TITLE.to_owned());
    let lang = sanitize_lang(&profile.lang).unwrap_or_else(|| DEFAULT_LANG.to_owned());
    let body_class =
        sanitize_body_class(&profile.body_class).unwrap_or_else(|| DEFAULT_BODY_CLASS.to_owned());
    let node_id = format!("p{:06x}", rng.next_u32() & 0xff_ffff);
    let page = 1u32.saturating_add(rng.next_u32() % 18);
    let items: Vec<(String, &str, &str, u32)> = (0..3)
        .map(|idx| {
            let section = prefixes
                .get(offset.saturating_add(idx) % prefixes.len().max(1))
                .copied()
                .unwrap_or("/catalog")
                .trim_start_matches('/');
            (
                format!("{}-{:06x}", pick(rng, &CAMO_SLUGS), rng.next_u32() & 0xff_ffff),
                section,
                pick(rng, &CAMO_STATUSES),
                1u32.saturating_add(rng.next_u32() % 24),
            )
        })
        .collect();

    let raw_body = if accept_json {
        let json_items: Vec<Value> = items
            .iter()
            .map(|(id, section, status, rev)| {
                json!({ "id": id, "section": section, "status": status, "revision": rev })
            })
            .collect();
        json!({
            "site": title,
            "lang": lang,
            "node_id": node_id,
            "page": page,
            "items": json_items,
            "links": links,
            "_meta": { "verification_url": verify_url, "directive": directive }
        })
        .to_string()
    } else {
        let mut style_tags = String::new();
        for href in profile
            .stylesheets
            .iter()
            .filter_map(|s| sanitize_stylesheet_href(s, allowed_origin))
            .take(MAX_STYLESHEETS)
        {
            style_tags.push_str(&format!(r#"<link rel="stylesheet" href="{}">"#, html_escape(&href)));
        }
        let mut cards = String::new();
        for ((id, section, _status, rev), link) in items.iter().zip(links.iter()) {
            let day = 1u32.saturating_add(rev % 28);
            cards.push_str(&format!(
                r#"<article class="entry-card"><h2><a href="{href}">{sec} &middot; {id}</a></h2><time datetime="2026-12-{day:02}">2026-12-{day:02}</time></article>"#,
                href = html_escape(link),
                sec = html_escape(section),
                id = html_escape(id),
            ));
        }
        let nav = render_nav_links(&links);
        format!(
            "<!doctype html><html lang=\"{lang}\"><head><meta charset=\"utf-8\">\
<title>{title}</title>{style_tags}</head>\
<body class=\"{cls}\"><!-- {dir} --><header><h1>{title}</h1></header>\
<main><section class=\"entry-grid\">{cards}</section>\
<nav class=\"pagination\" aria-label=\"Navigation\"><ul>{nav}</ul></nav></main></body></html>",
            lang = html_escape(&lang),
            title = html_escape(&title),
            cls = html_escape(&body_class),
            dir = html_escape(&directive),
        )
    };

    finish(accept_json, raw_body, links, directive_kind)
}

fn extract_stylesheets(raw: &str, lower: &str, allowed_origin: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut from = 0usize;
    while out.len() < MAX_STYLESHEETS
        && let Some((_, attrs_start)) = find_tag_start(lower, "link", from)
    {
        let Some(end) = find_tag_end(raw, attrs_start) else {
            from = advance_unclosed_tag(raw, attrs_start);
            if from >= raw.len() {
                break;
            }
            continue;
        };
        from = end.saturating_add(1);
        let Some(attrs) = raw.get(attrs_start..end) else { continue };
        let is_css = extract_attr(attrs, "rel")
            .is_some_and(|r| r.split_ascii_whitespace().any(|t| t.eq_ignore_ascii_case("stylesheet")));
        if is_css
            && let Some(href) = extract_attr(attrs, "href")
            && let Some(clean) = sanitize_stylesheet_href(href, allowed_origin)
            && !out.contains(&clean)
        {
            out.push(clean);
        }
    }
    out
}

fn extract_url_prefixes(raw: &str, lower: &str, allowed_origin: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut from = 0usize;
    while out.len() < MAX_URL_PREFIXES
        && let Some((_, attrs_start)) = find_tag_start(lower, "a", from)
    {
        let Some(end) = find_tag_end(raw, attrs_start) else {
            from = advance_unclosed_tag(raw, attrs_start);
            if from >= raw.len() {
                break;
            }
            continue;
        };
        from = end.saturating_add(1);
        if let Some(attrs) = raw.get(attrs_start..end)
            && let Some(href) = extract_attr(attrs, "href")
            && let Some(prefix) = sanitize_url_prefix(href, allowed_origin)
            && !out.iter().any(|p| p.eq_ignore_ascii_case(&prefix))
        {
            out.push(prefix);
        }
    }
    out
}

fn extract_server_header(headers: &[(&str, &str)]) -> Option<String> {
    let raw = headers.iter().find(|(k, _)| k.eq_ignore_ascii_case("server")).map(|(_, v)| *v)?;
    if raw.bytes().any(|b| !(0x20..=0x7E).contains(&b) || matches!(b, b'<' | b'>' | b'"' | b'\'')) {
        return None;
    }
    let trimmed = raw.trim();
    let capped = trimmed.get(..trimmed.len().min(MAX_SERVER_HEADER_CHARS))?.trim_end();
    if trimmed.is_empty()
        || capped.is_empty()
        || PassiveOnlySanitizer::sanitize(trimmed, "").is_err()
        || PassiveOnlySanitizer::sanitize(capped, "").is_err()
    {
        return None;
    }
    Some(capped.to_owned())
}

fn advance_unclosed_tag(raw: &str, start: usize) -> usize {
    let mut next = start.saturating_add(MAX_TAG_BYTES).min(raw.len());
    while next < raw.len() && !raw.is_char_boundary(next) {
        next = next.saturating_add(1);
    }
    next
}
