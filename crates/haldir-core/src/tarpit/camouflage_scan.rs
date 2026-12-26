use super::PassiveOnlySanitizer;
use super::html_entities::decode_html_entities;
use super::urls::{parse_origin, take_authority};

pub(super) const MAX_SCAN_BYTES: usize = 131_072;
pub(super) const MAX_TAG_BYTES: usize = 2_048;
pub(super) const MAX_TITLE_CHARS: usize = 80;
pub(super) const MAX_STYLESHEETS: usize = 4;
pub(super) const MAX_URL_PREFIXES: usize = 8;

const MAX_LANG_CHARS: usize = 16;
const MAX_BODY_CLASS_CHARS: usize = 80;
const MAX_HREF_BYTES: usize = 256;
const EXCLUDED_PREFIXES: [&str; 19] = [
    "_internal", "_haldir", "_next", "wp-json", "wp-admin", "wp-content", "wp-includes",
    "api", "admin", "static", "assets", "cdn-cgi", "mcp", "sse", "graphql", "openapi",
    "swagger", "metrics", "healthz",
];

pub(super) fn safe_prefix_str(input: &str, max_bytes: usize) -> &str {
    let mut end = input.len().min(max_bytes);
    while end > 0 && !input.is_char_boundary(end) {
        end = end.saturating_sub(1);
    }
    input.get(..end).unwrap_or("")
}

pub(super) fn find_tag_start(lower: &str, tag: &str, mut from: usize) -> Option<(usize, usize)> {
    let (bytes, tag_bytes) = (lower.as_bytes(), tag.as_bytes());
    while let Some(rel) = lower.get(from..)?.find('<') {
        let name_start = from.saturating_add(rel).saturating_add(1);
        let name_end = name_start.saturating_add(tag_bytes.len());
        if bytes.get(name_start..name_end) == Some(tag_bytes)
            && matches!(bytes.get(name_end).copied(), Some(b'>' | b'/' | b' ' | b'\t' | b'\n' | b'\r'))
        {
            return Some((name_start.saturating_sub(1), name_end));
        }
        from = name_start;
    }
    None
}

pub(super) fn find_tag_end(raw: &str, start: usize) -> Option<usize> {
    let bytes = raw.as_bytes();
    let limit = bytes.len().min(start.saturating_add(MAX_TAG_BYTES));
    let (mut i, mut quote) = (start, None);
    while i < limit {
        let b = *bytes.get(i)?;
        match quote {
            Some(q) if b == q => quote = None,
            Some(_) => {}
            None if b == b'"' || b == b'\'' => quote = Some(b),
            None if b == b'>' => return Some(i),
            None => {}
        }
        i = i.saturating_add(1);
    }
    None
}

pub(super) fn extract_attr<'a>(attrs: &'a str, target: &str) -> Option<&'a str> {
    let bytes = attrs.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        while bytes.get(i).is_some_and(|b| b.is_ascii_whitespace() || *b == b'/') {
            i = i.saturating_add(1);
        }
        let name_start = i;
        while bytes.get(i).is_some_and(|b| b.is_ascii_alphanumeric() || matches!(*b, b'-' | b'_' | b':')) {
            i = i.saturating_add(1);
        }
        if i == name_start {
            i = i.saturating_add(attrs.get(i..)?.chars().next().map_or(1, char::len_utf8));
            continue;
        }
        let name = attrs.get(name_start..i)?;
        while bytes.get(i).is_some_and(u8::is_ascii_whitespace) { i = i.saturating_add(1); }
        if bytes.get(i) != Some(&b'=') { continue; }
        i = i.saturating_add(1);
        while bytes.get(i).is_some_and(u8::is_ascii_whitespace) { i = i.saturating_add(1); }
        let val = if let Some(&q @ (b'"' | b'\'')) = bytes.get(i) {
            i = i.saturating_add(1);
            let val_start = i;
            while i < bytes.len() && bytes.get(i) != Some(&q) { i = i.saturating_add(1); }
            let val_end = i;
            i = i.saturating_add(usize::from(bytes.get(i) == Some(&q)));
            attrs.get(val_start..val_end)?
        } else {
            let val_start = i;
            while bytes.get(i).is_some_and(|b| !b.is_ascii_whitespace() && *b != b'>') { i = i.saturating_add(1); }
            attrs.get(val_start..i)?
        };
        if name.eq_ignore_ascii_case(target) { return Some(val); }
    }
    None
}

pub(super) fn extract_tag_attr<'a>(raw: &'a str, lower: &str, tag: &str, attr: &str) -> Option<&'a str> {
    let (_, attrs_start) = find_tag_start(lower, tag, 0)?;
    extract_attr(raw.get(attrs_start..find_tag_end(raw, attrs_start)?)?, attr)
}

pub(super) fn extract_tag_text(raw: &str, lower: &str, tag: &str, allowed_origin: &str) -> Option<String> {
    let (_, attrs_start) = find_tag_start(lower, tag, 0)?;
    let content_start = find_tag_end(raw, attrs_start)?.saturating_add(1);
    let inner = match lower.get(content_start..)?.find(&format!("</{tag}")) {
        Some(rel) => raw.get(content_start..content_start.saturating_add(rel))?,
        None => safe_prefix_str(raw.get(content_start..)?, 512),
    };
    clean_decoded(&decode_html_entities(&strip_html_tags(inner)), MAX_TITLE_CHARS, allowed_origin)
}

fn strip_html_tags(raw: &str) -> String {
    let (lower, mut out, mut i) = (raw.to_ascii_lowercase(), String::with_capacity(raw.len()), 0usize);
    let bytes = lower.as_bytes();
    while i < bytes.len() {
        if bytes.get(i) == Some(&b'<') {
            let tail = lower.get(i..).unwrap_or("");
            let mut skipped_block = false;
            for (open_pat, close_pat) in [("<script", "</script"), ("<style", "</style")] {
                if tail.starts_with(open_pat)
                    && matches!(tail.as_bytes().get(open_pat.len()).copied(), Some(b'>' | b'/' | b' ' | b'\t' | b'\n' | b'\r'))
                {
                    i = tail.find(close_pat).map_or(bytes.len(), |rel| {
                        find_tag_end(raw, i.saturating_add(rel)).map_or(bytes.len(), |e| e.saturating_add(1))
                    });
                    skipped_block = true;
                    break;
                }
            }
            if skipped_block {
                out.push(' ');
                continue;
            }
            let Some(end) = find_tag_end(raw, i.saturating_add(1)) else { break };
            i = end.saturating_add(1);
            out.push(' ');
        } else {
            let next_lt = lower.get(i..).and_then(|s| s.find('<')).map_or(bytes.len(), |r| i.saturating_add(r));
            if let Some(chunk) = raw.get(i..next_lt) {
                out.push_str(chunk);
            }
            i = next_lt;
        }
    }
    out
}

/// Cleans a stored title for a page. Its entities were decoded when it was sampled, so a `&` left
/// in it is a plain character.
pub(super) fn clean_text(raw: &str, max_chars: usize, allowed_origin: &str) -> Option<String> {
    clean_decoded(&strip_html_tags(raw), max_chars, allowed_origin)
}

fn clean_decoded(stripped: &str, max_chars: usize, allowed_origin: &str) -> Option<String> {
    let (mut out, mut last_space, mut count) = (String::new(), true, 0usize);
    for ch in stripped.chars() {
        if ch == '<' || ch == '>' {
            continue;
        }
        if ch.is_control() || ch.is_whitespace() {
            if !last_space && count < max_chars {
                out.push(' ');
                count = count.saturating_add(1);
                last_space = true;
            }
            continue;
        }
        if count >= max_chars {
            break;
        }
        out.push(ch);
        count = count.saturating_add(1);
        last_space = false;
    }
    let trimmed = out.trim().to_owned();
    (!trimmed.is_empty() && PassiveOnlySanitizer::sanitize(&trimmed, allowed_origin).is_ok()).then_some(trimmed)
}

pub(super) fn sanitize_lang(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || !trimmed.bytes().all(|b| b.is_ascii_alphabetic() || b == b'-')
        || !trimmed.as_bytes().first().is_some_and(u8::is_ascii_alphabetic)
    {
        return None;
    }
    let capped = trimmed.get(..trimmed.len().min(MAX_LANG_CHARS))?.trim_end_matches('-');
    (!capped.is_empty() && PassiveOnlySanitizer::sanitize(capped, "").is_ok()).then(|| capped.to_owned())
}

pub(super) fn sanitize_body_class(raw: &str) -> Option<String> {
    let mut out = String::new();
    for tok in raw.split_ascii_whitespace() {
        if !tok.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_') {
            continue;
        }
        let needed = tok.len().saturating_add(usize::from(!out.is_empty()));
        if out.len().saturating_add(needed) > MAX_BODY_CLASS_CHARS {
            if out.is_empty() && let Some(part) = tok.get(..MAX_BODY_CLASS_CHARS) {
                out.push_str(part);
            }
            break;
        }
        if !out.is_empty() {
            out.push(' ');
        }
        out.push_str(tok);
    }
    (!out.is_empty() && PassiveOnlySanitizer::sanitize(&out, "").is_ok()).then_some(out)
}

fn same_origin_relative<'a>(raw_href: &'a str, allowed_origin: &str) -> Option<&'a str> {
    if raw_href.is_empty()
        || raw_href.len() > MAX_HREF_BYTES
        || raw_href.bytes().any(|b| !(0x21..=0x7E).contains(&b) || matches!(b, b'"' | b'\'' | b'<' | b'>' | b'\\'))
    {
        return None;
    }
    if raw_href.starts_with('/') {
        return (!raw_href.starts_with("//")).then_some(raw_href);
    }
    let scheme_len = if raw_href.get(..7).is_some_and(|s| s.eq_ignore_ascii_case("http://")) { 7 }
        else if raw_href.get(..8).is_some_and(|s| s.eq_ignore_ascii_case("https://")) { 8 }
        else { return None };
    let (allowed, href_origin) = (parse_origin(allowed_origin)?, parse_origin(raw_href)?);
    if !(allowed.scheme.as_deref().is_none_or(|s| href_origin.scheme.as_deref() == Some(s))
        && allowed.host == href_origin.host
        && allowed.port.is_none_or(|p| href_origin.port == Some(p)))
    {
        return None;
    }
    let rest = raw_href.get(scheme_len..)?;
    let slash_rel = rest.find('/')?;
    let auth = rest.get(..slash_rel)?;
    if auth.is_empty()
        || take_authority(rest).len() != slash_rel
        || !auth.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':' | b'[' | b']'))
    {
        return None;
    }
    let path = rest.get(slash_rel..)?;
    (!path.starts_with("//")).then_some(path)
}

pub(super) fn sanitize_stylesheet_href(raw_href: &str, allowed_origin: &str) -> Option<String> {
    let rel = same_origin_relative(raw_href, allowed_origin)?;
    if rel.contains("://") || rel.contains("..") || rel.contains("//") {
        return None;
    }
    let (path, tail) = rel.find(['?', '#']).map_or((rel, ""), |i| {
        (rel.get(..i).unwrap_or(""), rel.get(i.saturating_add(1)..).unwrap_or(""))
    });
    if !tail.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'=' | b'&' | b'.' | b'-' | b'_' | b'~'))
        || path.len() < 2
        || !path.starts_with('/')
        || !path.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'.' | b'-' | b'_'))
    {
        return None;
    }
    PassiveOnlySanitizer::sanitize(path, "").ok()?;
    Some(path.to_owned())
}

pub(super) fn sanitize_url_prefix(raw_href: &str, allowed_origin: &str) -> Option<String> {
    let rel = same_origin_relative(raw_href, allowed_origin)?;
    if rel.contains("://") || rel.contains("..") || rel.contains("//") {
        return None;
    }
    let path = rel.find(['?', '#']).and_then(|i| rel.get(..i)).unwrap_or(rel);
    let seg = path.trim_start_matches('/').split('/').next()?;
    if !(2..=24).contains(&seg.len())
        || !seg.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        || EXCLUDED_PREFIXES.iter().any(|ex| ex.eq_ignore_ascii_case(seg))
    {
        return None;
    }
    let prefix = format!("/{seg}");
    PassiveOnlySanitizer::sanitize(&format!("{prefix}/"), "").ok()?;
    Some(prefix)
}
