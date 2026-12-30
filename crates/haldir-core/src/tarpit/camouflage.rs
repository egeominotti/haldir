use serde::{Deserialize, Serialize};

use crate::Company;
use crate::company::capital;

use super::PassiveOnlySanitizer;
use super::camouflage_scan::{
    MAX_SCAN_BYTES, MAX_STYLESHEETS, MAX_TAG_BYTES, MAX_TITLE_CHARS, MAX_URL_PREFIXES, clean_text,
    extract_attr, extract_tag_attr, extract_tag_text, find_tag_end, find_tag_start,
    safe_prefix_str, sanitize_body_class, sanitize_lang, sanitize_stylesheet_href,
    sanitize_url_prefix,
};
use super::look::{Row, link, row_json, rows_json};
use super::maze::{Asked, Rendered, html_escape};
use super::shelf::Shelf;

const MAX_SERVER_HEADER_CHARS: usize = 48;
const DEFAULT_TITLE: &str = "Portal";
const DEFAULT_LANG: &str = "en";
const DEFAULT_BODY_CLASS: &str = "site-page";
const FALLBACK_PREFIXES: [&str; 3] = ["/catalog", "/archive", "/collections"];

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

/// Entries of the sections that the app links to. They have a number and no name, which reads right in every language.
pub(super) fn camouflaged(profile: &CamouflageProfile, company: &Company, asked: &Asked<'_>) -> Rendered {
    let mut sections: Vec<String> = profile.url_prefixes.iter().filter_map(|p| sanitize_url_prefix(p, asked.origin)).take(MAX_URL_PREFIXES).collect();
    if sections.is_empty() { sections = FALLBACK_PREFIXES.map(str::to_owned).to_vec(); }
    let (place, id) = asked.place().unwrap_or_default();
    let known = sections.iter().position(|section| *section == place);
    let shown = known.unwrap_or(company.number("section", 0, sections.len() as u64) as usize) % sections.len();
    let section = sections.get(shown).map_or("/archive", String::as_str);
    let shelf = Shelf::of(company, section, asked.now_ms);
    let named = |section: &str, id: u64| format!("{} {id}", capital(section.trim_start_matches('/')));
    let state = company.choose("entry state", ["published", "active", "visible", "public", "online"]);
    let entry = |record: u64| Row {
        id: shelf.id(record), link: format!("{section}/{}", shelf.id(record)), what: named(section, shelf.id(record)),
        who: company.people[shelf.number(record, "who", 0, 4) as usize % 4].login.clone(), when: shelf.made(record), state,
    };
    let one = known.and(id).and_then(|id| shelf.record(id));
    let first = one.unwrap_or(shelf.total);
    // Newest first, or those that came before the one that is shown.
    let rows: Vec<Row> = (0..5).map(|back| entry(first.saturating_sub(back + u64::from(one.is_some())).max(1))).collect();
    let links: Vec<String> = rows.iter().map(|row| row.link.clone()).collect();
    if asked.json {
        let Some(record) = one else { return Rendered::new(true, rows_json(company, &rows, 1, shelf.total, None), links); };
        let others = shelf.neighbours(record).map(|record| entry(record).link);
        return Rendered::new(true, row_json(company, &entry(record), &[], [&others[0], &others[1]]), others.to_vec());
    }
    let title = clean_text(&profile.site_title, MAX_TITLE_CHARS, asked.origin).unwrap_or_else(|| DEFAULT_TITLE.to_owned());
    let lang = sanitize_lang(&profile.lang).unwrap_or_else(|| DEFAULT_LANG.to_owned());
    let body_class = sanitize_body_class(&profile.body_class).unwrap_or_else(|| DEFAULT_BODY_CLASS.to_owned());
    let styles: String = profile.stylesheets.iter().filter_map(|s| sanitize_stylesheet_href(s, asked.origin)).take(MAX_STYLESHEETS)
        .map(|href| format!("<link rel=\"stylesheet\" href=\"{}\">", html_escape(&href))).collect();
    let [card, grid] = company.choose("camouflage classes", [["card", "cards"], ["item", "items"], ["entry", "entries"], ["teaser", "teasers"], ["tile", "tiles"]]);
    let time = |row: &Row| format!("<time datetime=\"{day}\">{day}</time>", day = row.when.day());
    let cards: String = rows.iter().map(|row| format!("<article class=\"{card}\"><h2>{}</h2>{}</article>\n", link(&row.link, &row.what), time(row))).collect();
    let own = one.map(|record| { let row = entry(record); format!("<h2>{}</h2>{}\n", html_escape(&row.what), time(&row)) }).unwrap_or_default();
    let title = html_escape(&title);
    let menu: Vec<String> = sections.iter().map(|to| link(to, &capital(to.trim_start_matches('/')))).collect();
    let body = format!(
        "<!doctype html><html lang=\"{}\"><head><meta charset=\"utf-8\"><title>{title}</title>{styles}</head>\n<body class=\"{}\"><header><h1><a href=\"/\">{title}</a></h1><nav>{}</nav></header>\n<main>{own}<section class=\"{grid}\">\n{cards}</section></main></body></html>\n",
        html_escape(&lang), html_escape(&body_class), menu.join(" "),
    );
    Rendered::new(false, body, links.into_iter().chain(sections.iter().cloned()).collect())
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
