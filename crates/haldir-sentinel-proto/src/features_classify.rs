//! Pure helper classifiers for proxy-invariant HTTP feature extraction.

const MAX_STATIC_CACHE_QUERY_BYTES: usize = 64;
const MAX_STATIC_CACHE_QUERY_PARAMS: usize = 3;
const STATIC_ASSET_EXTENSIONS: [&str; 21] = [
    "css", "js", "mjs", "png", "jpg", "jpeg", "webp", "gif", "ico", "avif",
    "woff", "woff2", "ttf", "eot", "otf", "mp4", "webm", "ogg", "mp3", "svg", "map",
];
const SCRIPT_PATH_INFO_EXTENSIONS: [&str; 9] = [
    ".php", ".phtml", ".phar", ".asp", ".aspx", ".jsp", ".cgi", ".pl", ".py",
];

pub(crate) fn hash32(bytes: &[u8]) -> u32 {
    let digest = blake3::hash(bytes);
    let b = digest.as_bytes();
    u32::from_le_bytes([b[0], b[1], b[2], b[3]])
}

pub(crate) fn contains_ascii_ci(haystack: &str, lower_needle: &str) -> bool {
    let (h, n) = (haystack.as_bytes(), lower_needle.as_bytes());
    !n.is_empty()
        && h.len() >= n.len()
        && (0..=h.len() - n.len()).any(|i| {
            h.get(i..i + n.len())
                .is_some_and(|w| w.iter().zip(n).all(|(a, b)| a.to_ascii_lowercase() == *b))
        })
}

fn ends_with_ascii_ci(s: &str, lower_suffix: &str) -> bool {
    s.len() >= lower_suffix.len()
        && s.get(s.len() - lower_suffix.len()..)
            .is_some_and(|t| t.eq_ignore_ascii_case(lower_suffix))
}

fn starts_with_ascii_ci(s: &str, lower_prefix: &str) -> bool {
    s.len() >= lower_prefix.len()
        && s.get(..lower_prefix.len())
            .is_some_and(|t| t.eq_ignore_ascii_case(lower_prefix))
}

pub(crate) fn method_bucket(method: &str) -> u8 {
    if method.eq_ignore_ascii_case("GET") {
        0
    } else if method.eq_ignore_ascii_case("HEAD") {
        1
    } else if method.eq_ignore_ascii_case("POST") {
        2
    } else if method.eq_ignore_ascii_case("PUT") || method.eq_ignore_ascii_case("PATCH") {
        3
    } else if method.eq_ignore_ascii_case("DELETE") {
        4
    } else if method.eq_ignore_ascii_case("OPTIONS") {
        5
    } else {
        6
    }
}

pub(crate) fn canonical_path_invalid(path: &str) -> bool {
    path.is_empty()
        || !path.starts_with('/')
        || path.contains("..")
        || path.contains('\\')
        || path.contains('\0')
        || path.bytes().any(|b| b < 0x20 || b == 0x7f)
        || contains_ascii_ci(path, "%00")
        || contains_ascii_ci(path, "%2e%2e")
        || contains_ascii_ci(path, "%5c")
}

pub(crate) fn is_clean_static_asset_request(method: &str, path: &str, query: Option<&str>) -> bool {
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

fn is_clean_static_cache_query(raw_q: &str) -> bool {
    let q = raw_q.strip_prefix('?').unwrap_or(raw_q);
    if q.is_empty() {
        return true;
    }
    if q.len() > MAX_STATIC_CACHE_QUERY_BYTES
        || !q.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'=' | b'&'))
    {
        return false;
    }
    let mut count = 0usize;
    for seg in q.split('&') {
        count += 1;
        if seg.is_empty() || count > MAX_STATIC_CACHE_QUERY_PARAMS {
            return false;
        }
    }
    true
}

pub(crate) fn first_segment_prefix_bucket(path: &str) -> u8 {
    let seg = path.split('/').find(|s| !s.is_empty()).unwrap_or("");
    if seg.is_empty() {
        0
    } else {
        (hash32(seg.as_bytes()) % 16) as u8
    }
}

pub(crate) fn has_query_api_auth(query: &str) -> bool {
    if query.is_empty() {
        return false;
    }
    let has_ck = contains_ascii_ci(query, "consumer_key=") && contains_ascii_ci(query, "consumer_secret=");
    let has_oauth = contains_ascii_ci(query, "oauth_signature=");
    has_ck || has_oauth
}

pub(crate) fn classify_path(path: &str, query: Option<&str>, is_static: bool) -> u8 {
    if is_static {
        return 5;
    }
    if path == "/" {
        if query.is_some_and(|q| contains_ascii_ci(q, "wc-ajax=")) {
            return 2;
        }
        return 0;
    }
    const PROBES: [&str; 8] = [
        "/.env", "/.git", "/wp-config", "/xmlrpc.php", "/phpmyadmin", "/.aws", "/etc/passwd", "..",
    ];
    if PROBES.iter().any(|p| contains_ascii_ci(path, p)) {
        return 7;
    }
    if starts_with_ascii_ci(path, "/admin")
        || starts_with_ascii_ci(path, "/wp-admin")
        || starts_with_ascii_ci(path, "/internal")
    {
        return 6;
    }
    const AUTH: [&str; 7] = ["/login", "/signin", "/auth", "/wp-login", "/my-account", "/oauth", "/token"];
    if AUTH.iter().any(|p| contains_ascii_ci(path, p)) {
        return 3;
    }
    if starts_with_ascii_ci(path, "/api")
        || starts_with_ascii_ci(path, "/wp-json")
        || starts_with_ascii_ci(path, "/wc-api")
        || starts_with_ascii_ci(path, "/graphql")
        || starts_with_ascii_ci(path, "/v1/")
        || starts_with_ascii_ci(path, "/v2/")
        || contains_ascii_ci(path, "/webhook")
        || ends_with_ascii_ci(path, ".json")
    {
        return 4;
    }
    const CART: [&str; 5] = ["/cart", "/checkout", "/basket", "/order", "/wc-ajax"];
    if CART.iter().any(|p| contains_ascii_ci(path, p)) {
        return 2;
    }
    const CATALOG: [&str; 8] = [
        "/product", "/shop", "/category", "/blog", "/post", "/article", "/item", "/p/",
    ];
    if CATALOG.iter().any(|p| starts_with_ascii_ci(path, p)) {
        return 1;
    }
    8
}

pub(crate) fn ua_family(ua: &str) -> u8 {
    if ua.trim().is_empty() {
        return 0;
    }
    const BOTS: [&str; 15] = [
        "googlebot", "bingbot", "duckduckbot", "yandexbot", "baiduspider",
        "applebot", "slurp", "crawler", "spider", "bot/",
        "facebookexternalhit", "uptimerobot", "twitterbot", "linkedinbot", "whatsapp",
    ];
    if BOTS.iter().any(|t| contains_ascii_ci(ua, t)) {
        return 6;
    }
    const CLI: [&str; 17] = [
        "curl/", "wget/", "python-", "aiohttp", "httpx", "go-http-client", "java/",
        "okhttp", "axios", "node-fetch", "undici", "scrapy", "libwww",
        "playwright", "puppeteer", "headlesschrome", "selenium",
    ];
    if CLI.iter().any(|t| contains_ascii_ci(ua, t)) {
        return 5;
    }
    const MOBILE: [&str; 4] = ["android", "iphone", "ipad", "mobile"];
    if MOBILE.iter().any(|t| contains_ascii_ci(ua, t)) {
        return 4;
    }
    if contains_ascii_ci(ua, "firefox/") {
        return 3;
    }
    if contains_ascii_ci(ua, "chrome/") || contains_ascii_ci(ua, "chromium/") || contains_ascii_ci(ua, "edg/") {
        return 1;
    }
    if contains_ascii_ci(ua, "safari/") {
        return 2;
    }
    7
}

fn extract_host(raw: &str) -> Option<&str> {
    let trimmed = raw.trim();
    let without_scheme = if let Some(rest) = trimmed.get(7..).filter(|_| starts_with_ascii_ci(trimmed, "http://")) {
        rest
    } else if let Some(rest) = trimmed.get(8..).filter(|_| starts_with_ascii_ci(trimmed, "https://")) {
        rest
    } else {
        trimmed
    };
    let authority = without_scheme
        .split(['/', '?', '#'])
        .next()
        .filter(|s| !s.is_empty())?;
    let host_port = authority.rsplit_once('@').map_or(authority, |(_, hp)| hp);
    let host = if host_port.starts_with('[') {
        let end = host_port.find(']')?;
        host_port.get(..=end)?
    } else {
        host_port.split(':').next()?
    };
    (!host.is_empty()).then_some(host)
}

pub(crate) fn referer_matches_origin(
    referer: &str,
    req_host: Option<&str>,
    allowed_origin: Option<&str>,
) -> bool {
    let Some(ref_host) = extract_host(referer) else {
        return false;
    };
    if let Some(h) = req_host.and_then(extract_host)
        && ref_host.eq_ignore_ascii_case(h)
    {
        return true;
    }
    allowed_origin
        .and_then(extract_host)
        .is_some_and(|orig| ref_host.eq_ignore_ascii_case(orig))
}
