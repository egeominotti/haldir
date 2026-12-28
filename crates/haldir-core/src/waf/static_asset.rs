//! Which requests only fetch a picture, stylesheet, script or font, as browsers do in bursts.

use super::anomaly::contains_ascii_ci;

const MAX_STATIC_CACHE_QUERY_BYTES: usize = 64;
const MAX_STATIC_CACHE_QUERY_PARAMS: usize = 3;
const STATIC_ASSET_EXTENSIONS: [&str; 21] = [
    "css", "js", "mjs", "png", "jpg", "jpeg", "webp", "gif", "ico", "avif",
    "woff", "woff2", "ttf", "eot", "otf", "mp4", "webm", "ogg", "mp3", "svg", "map",
];
/// The image services of Next.js, Vercel and Astro. They answer with a resized image, or an error.
const IMAGE_SERVICE_PATHS: [&str; 3] = ["/_next/image", "/_vercel/image", "/_image"];
const IMAGE_SERVICE_PARAMS: [&str; 7] = ["url", "href", "w", "h", "q", "f", "dpl"];
const MAX_IMAGE_SERVICE_QUERY_BYTES: usize = 1024;
const SCRIPT_PATH_INFO_EXTENSIONS: [&str; 9] = [
    ".php", ".phtml", ".phar", ".asp", ".aspx", ".jsp", ".cgi", ".pl", ".py",
];

/// Returns `true` iff this request is a clean `GET`/`HEAD` static-asset fetch (images,
/// stylesheets, scripts, fonts) without traversal, executable `PATH_INFO` segments, or
/// non-cache-buster query payloads. Used solely to exempt browser asset bursts from
/// [`AdaptiveRateGuard`] while keeping syntactic WAF, canary, and ban checks fully enforced.
pub fn is_clean_static_asset_request(method: &str, path: &str, query: Option<&str>) -> bool {
    if !method.eq_ignore_ascii_case("GET") && !method.eq_ignore_ascii_case("HEAD") {
        return false;
    }
    if path.is_empty()
        || path.contains("..") || path.contains('\\') || path.contains('\0')
        || path.contains('?') || path.contains('#')
        || contains_ascii_ci(path, "%2e") || contains_ascii_ci(path, "%2f")
        || contains_ascii_ci(path, "%5c") || contains_ascii_ci(path, "%00")
    {
        return false;
    }
    if IMAGE_SERVICE_PATHS.contains(&path) { return query.is_some_and(is_image_service_query); }
    let Some(last_slash) = path.rfind('/') else { return false };
    let (dir_part, tail) = path.split_at(last_slash);
    if dir_part.split('/').any(|seg| SCRIPT_PATH_INFO_EXTENSIONS.iter().any(|e| ends_with_ascii_ci(seg, e))) {
        return false;
    }
    let filename = tail.strip_prefix('/').unwrap_or(tail);
    let Some((stem, ext)) = filename.rsplit_once('.') else { return false };
    if stem.is_empty()
        || SCRIPT_PATH_INFO_EXTENSIONS.iter().any(|s| ends_with_ascii_ci(stem, s))
        || !STATIC_ASSET_EXTENSIONS.iter().any(|allowed| ext.eq_ignore_ascii_case(allowed))
    {
        return false;
    }
    query.is_none_or(is_clean_static_cache_query)
}

fn ends_with_ascii_ci(s: &str, lower_suffix: &str) -> bool {
    s.len() >= lower_suffix.len()
        && s.get(s.len() - lower_suffix.len()..).is_some_and(|t| t.eq_ignore_ascii_case(lower_suffix))
}

/// One picture and how to show it, each parameter once and nothing else.
fn is_image_service_query(raw_q: &str) -> bool {
    let q = raw_q.strip_prefix('?').unwrap_or(raw_q);
    if q.len() > MAX_IMAGE_SERVICE_QUERY_BYTES
        || !q.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-=&%~+/:,".contains(&b))
    {
        return false;
    }
    let (mut seen, mut picture) = ([false; IMAGE_SERVICE_PARAMS.len()], false);
    for param in q.split('&') {
        let Some((name, value)) = param.split_once('=') else { return false };
        let Some(known) = IMAGE_SERVICE_PARAMS.iter().position(|known| *known == name) else { return false };
        let Some(seen) = seen.get_mut(known) else { return false };
        if std::mem::replace(seen, true) { return false; }
        picture |= matches!(name, "url" | "href") && !value.is_empty();
    }
    picture
}

fn is_clean_static_cache_query(raw_q: &str) -> bool {
    let q = raw_q.strip_prefix('?').unwrap_or(raw_q);
    if q.is_empty() { return true; }
    if q.len() > MAX_STATIC_CACHE_QUERY_BYTES
        || !q.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'=' | b'&'))
    {
        return false;
    }
    let mut count = 0usize;
    for seg in q.split('&') {
        count += 1;
        if seg.is_empty() || count > MAX_STATIC_CACHE_QUERY_PARAMS { return false; }
    }
    true
}
