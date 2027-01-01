use std::pin::Pin;
use std::time::Duration;

use axum::body::Bytes;
use axum::http::header::{CONTENT_LENGTH, ETAG, LINK};
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode};
use axum::response::Response;
use futures_util::{Stream, StreamExt};
use haldir_core::{
    CanaryEngine, CanaryKind, DEFAULT_HTTP_API_KEY_SCOPE, DEFAULT_HTTP_SEMANTIC_SCOPE, HttpConfig,
    PassiveOnlySanitizer, derive_polymorphic_canary_id, derive_stealth_bait_prefix,
    format_stealth_bait_path, format_stealth_html_comment, format_stealth_link_header,
    polymorphic_time_bucket, stealth_hidden_link, stealth_json_ld, stealth_json_names, stealth_link_rel,
};

use crate::invented::OfTheApp;
use crate::bound_body::permit_bound_body;
use crate::inline_permit::InlinePermit;
pub(crate) use crate::json_canary::{finish_json_canary_bytes, handle_inline_json_canary};
use crate::request_id::request_id;
use crate::state::CachedWebBait;

pub(crate) const HEADER_REQUEST_ID: HeaderName = HeaderName::from_static("x-request-id");
const HEADER_CONTENT_MD5: HeaderName = HeaderName::from_static("content-md5");
const HEADER_DIGEST: HeaderName = HeaderName::from_static("digest");
const HEADER_CONTENT_DIGEST: HeaderName = HeaderName::from_static("content-digest");
const HEADER_REPR_DIGEST: HeaderName = HeaderName::from_static("repr-digest");
pub const MAX_INLINE_JSON_CANARY_BYTES: usize = 256 * 1024;
pub(crate) const JSON_CANARY_BUFFER_TIMEOUT: Duration = Duration::from_secs(5);

/// Polymorphic, time- and path-scoped stateless web-bait bundle with zero Haldir fingerprints.
#[derive(Debug, Clone)]
pub struct PolymorphicWebBait {
    pub token: String, pub stealth_path: String, pub html_comment: String,
    pub json_ld_api_key: String, pub link_header_value: Option<HeaderValue>,
    pub request_id_header_value: Option<HeaderValue>, pub html_suffix_bytes: Bytes,
}

/// Lightweight header-only polymorphic web-bait bundle (zero HTML/JSON-LD or sanitizer work).
#[derive(Debug, Clone)]
pub struct StealthHeaderBait {
    pub link_header_value: Option<HeaderValue>, pub request_id_header_value: Option<HeaderValue>,
}

/// Lightweight HTML page bait (reuses 60s cached `Link` + pre-sanitized HTML suffix, fresh `X-Request-Id`).
#[derive(Debug, Clone)]
pub(crate) struct HtmlPageBait {
    pub(crate) link_header_value: Option<HeaderValue>,
    pub(crate) request_id_header_value: Option<HeaderValue>,
    pub(crate) html_suffix_bytes: Bytes,
}

/// Core polymorphic web-bait bundle for JSON callers (skips HTML suffix and JSON-LD generation).
#[derive(Debug, Clone)]
pub(crate) struct PolymorphicCoreBait {
    pub(crate) token: String, pub(crate) stealth_path: String,
    pub(crate) link_header_value: Option<HeaderValue>, pub(crate) request_id_header_value: Option<HeaderValue>,
    pub(crate) json_names: [&'static str; 3],
}

fn build_link_header_value(prefix: &str, rel: &str, token: &[u8]) -> Option<HeaderValue> {
    let clean = prefix.trim().trim_end_matches('/');
    let folder = if clean.is_empty() || !clean.starts_with('/') { "/assets/v2/manifest" } else { clean };
    let parts: [&[u8]; 7] = [b"<", folder.as_bytes(), b"/", token, b">; rel=\"", rel.as_bytes(), b"\""];
    let (mut stack, mut at) = ([0u8; 256], 0);
    for part in parts {
        let Some(room) = stack.get_mut(at..at + part.len()) else { return HeaderValue::from_bytes(&parts.concat()).ok() };
        room.copy_from_slice(part);
        at += part.len();
    }
    HeaderValue::from_bytes(stack.get(..at)?).ok()
}

/// Mints only the `Link` and `X-Request-Id` headers, caching the deterministic 60-second `Link`
/// per `(bucket, path)` while keeping `X-Request-Id` strictly unique per request.
pub(crate) fn mint_stealth_headers(
    node_secret: &[u8; 32], engine: &CanaryEngine, web: &CachedWebBait, path: &str, now_ms: u64,
) -> StealthHeaderBait {
    let bucket = polymorphic_time_bucket(now_ms);
    let link_header_value = web.poly_cache.get_or_mint_link(path, bucket, || {
        let sem_id = derive_polymorphic_canary_id(node_secret, "web-bait-poly", path, bucket);
        let tb = engine.mint_stateless_bytes(CanaryKind::SemanticNonce, sem_id, DEFAULT_HTTP_SEMANTIC_SCOPE)?;
        build_link_header_value(&web.bait_prefix, web.link_rel, &tb)
    });
    let request_id_header_value = link_header_value.as_ref().and_then(|_| request_id(node_secret));
    StealthHeaderBait { link_header_value, request_id_header_value }
}

/// Mints or reuses the 60-second cached `(Link, sanitized HTML suffix)` for an inline HTML page,
/// always generating a fresh per-request `X-Request-Id`.
pub(crate) fn mint_html_page_bait(
    node_secret: &[u8; 32], engine: &CanaryEngine, web: &CachedWebBait, path: &str, now_ms: u64,
) -> HtmlPageBait {
    let bucket = polymorphic_time_bucket(now_ms);
    let (link_header_value, html_suffix_bytes) = web.poly_cache.get_or_mint_html(path, bucket, || {
        let sem_id = derive_polymorphic_canary_id(node_secret, "web-bait-poly", path, bucket);
        let api_id = derive_polymorphic_canary_id(node_secret, "json-ld-poly", path, bucket);
        let token = engine.mint_stateless(CanaryKind::SemanticNonce, sem_id, DEFAULT_HTTP_SEMANTIC_SCOPE);
        let json_ld_api_key = engine.mint_stateless(CanaryKind::ApiKey, api_id, DEFAULT_HTTP_API_KEY_SCOPE);
        let stealth_path = format_stealth_bait_path(&web.bait_prefix, &token);
        let link = build_link_header_value(&web.bait_prefix, web.link_rel, token.as_bytes());
        let html_comment = format_stealth_html_comment(node_secret, &token, &stealth_path);
        let suffix = build_stealth_html_suffix(
            node_secret, &html_comment, &stealth_path, &json_ld_api_key, &web.allowed_origin,
        );
        (link, suffix)
    });
    HtmlPageBait {
        link_header_value,
        request_id_header_value: request_id(node_secret),
        html_suffix_bytes,
    }
}

/// Mints polymorphic `token`, `stealth_path`, and header values without HTML/JSON-LD suffix generation.
pub(crate) fn mint_polymorphic_core(
    node_secret: &[u8; 32], engine: &CanaryEngine, web: &CachedWebBait, path: &str, now_ms: u64,
) -> PolymorphicCoreBait {
    let sem_id = derive_polymorphic_canary_id(node_secret, "web-bait-poly", path, polymorphic_time_bucket(now_ms));
    let token = engine.mint_stateless_bytes(CanaryKind::SemanticNonce, sem_id, DEFAULT_HTTP_SEMANTIC_SCOPE)
        .and_then(|b| std::str::from_utf8(&b).ok().map(str::to_owned)).unwrap_or_default();
    let stealth_path = format_stealth_bait_path(&web.bait_prefix, &token);
    let link_header_value = build_link_header_value(&web.bait_prefix, web.link_rel, token.as_bytes());
    PolymorphicCoreBait { token, stealth_path, link_header_value, request_id_header_value: request_id(node_secret), json_names: stealth_json_names(node_secret) }
}

/// Mints a time-bucketed (60s), path-scoped polymorphic web-bait bundle using strictly
/// stateless HMAC-SHA256 canaries so both current and historical tokens trip `CanaryEngine`.
pub fn mint_polymorphic_bait(
    node_secret: &[u8; 32],
    engine: &CanaryEngine,
    http_cfg: &HttpConfig,
    path: &str,
    now_ms: u64,
) -> PolymorphicWebBait {
    let bucket = polymorphic_time_bucket(now_ms);
    let sem_id = derive_polymorphic_canary_id(node_secret, "web-bait-poly", path, bucket);
    let api_id = derive_polymorphic_canary_id(node_secret, "json-ld-poly", path, bucket);
    let token =
        engine.mint_stateless(CanaryKind::SemanticNonce, sem_id, DEFAULT_HTTP_SEMANTIC_SCOPE);
    let json_ld_api_key =
        engine.mint_stateless(CanaryKind::ApiKey, api_id, DEFAULT_HTTP_API_KEY_SCOPE);
    let prefix = derive_stealth_bait_prefix(node_secret, http_cfg.bait_path_prefix.as_deref());
    let stealth_path = format_stealth_bait_path(&prefix, &token);
    let link_header_value = HeaderValue::from_str(&format_stealth_link_header(stealth_link_rel(node_secret), &stealth_path)).ok();
    let request_id_header_value = request_id(node_secret);
    let html_comment = format_stealth_html_comment(node_secret, &token, &stealth_path);
    let html_suffix_bytes = build_stealth_html_suffix(
        node_secret, &html_comment, &stealth_path, &json_ld_api_key, &http_cfg.allowed_origin,
    );
    PolymorphicWebBait {
        token, stealth_path, html_comment, json_ld_api_key,
        link_header_value, request_id_header_value, html_suffix_bytes,
    }
}

/// Builds the sanitized HTML suffix with the comment, the hidden link and the JSON-LD of the node.
pub(crate) fn build_stealth_html_suffix(
    node_secret: &[u8; 32], html_comment: &str, stealth_path: &str,
    json_ld_api_key: &str, allowed_origin: &str,
) -> Bytes {
    let base_suffix = format!("\n{html_comment}\n{}", stealth_hidden_link(node_secret, stealth_path));
    // Without a link in it that a crawler could follow: the name of the vocabulary is none, see `tarpit::namespaces`.
    let json_ld = stealth_json_ld(node_secret, json_ld_api_key);
    let raw_suffix =
        format!("{base_suffix}\n<script type=\"application/ld+json\">{json_ld}</script>");
    let sanitized = PassiveOnlySanitizer::sanitize(&raw_suffix, allowed_origin)
        .or_else(|_| PassiveOnlySanitizer::sanitize(&base_suffix, allowed_origin))
        .map(|safe| safe.as_str().to_owned())
        .unwrap_or_default();
    Bytes::from(sanitized)
}

/// Mints a polymorphic, time-bucketed stateless discovery bait `(token, stealth_path)` for
/// `robots.txt`, `sitemap.xml`, `agent.json`, or `llms.txt`.
pub(crate) fn mint_discovery_bait_with(
    node_secret: &[u8; 32], engine: &CanaryEngine, http_cfg: &HttpConfig, surface: &str, now_ms: u64,
) -> (String, String) {
    let bucket = polymorphic_time_bucket(now_ms);
    let canary_id = derive_polymorphic_canary_id(node_secret, "discovery-bait", surface, bucket);
    let token =
        engine.mint_stateless(CanaryKind::SemanticNonce, canary_id, DEFAULT_HTTP_SEMANTIC_SCOPE);
    let prefix = derive_stealth_bait_prefix(node_secret, http_cfg.bait_path_prefix.as_deref());
    let stealth_path = format_stealth_bait_path(&prefix, &token);
    (token, stealth_path)
}

/// Appends the RFC 8288 `Link` to the bait without overwriting existing
/// upstream `Link` headers (e.g., WordPress `rel="https://api.w.org/"`).
pub(crate) fn append_stealth_link_header(headers: &mut HeaderMap, link_hv: Option<&HeaderValue>) {
    let Some(hv) = link_hv else { return; };
    if !headers.get_all(LINK).iter().any(|existing| existing == hv) {
        headers.append(LINK, hv.clone());
    }
}

/// Inserts `X-Request-Id` only when absent.
pub(crate) fn insert_request_id_if_absent(headers: &mut HeaderMap, req_id_hv: Option<&HeaderValue>) {
    if !headers.contains_key(&HEADER_REQUEST_ID) && let Some(hv) = req_id_hv {
        headers.insert(HEADER_REQUEST_ID, hv.clone());
    }
}

/// Attaches standard `Link` (`append`) and `X-Request-Id` (`insert` if absent) stealth headers.
pub(crate) fn attach_stealth_headers(
    headers: &mut HeaderMap, link_hv: Option<&HeaderValue>, req_id_hv: Option<&HeaderValue>,
) {
    append_stealth_link_header(headers, link_hv);
    insert_request_id_if_absent(headers, req_id_hv);
}

/// Strips entity validators and integrity digests whenever inline bait mutates response bytes.
pub(crate) fn strip_body_validators(headers: &mut HeaderMap) {
    headers.remove(ETAG);
    headers.remove(&HEADER_CONTENT_MD5);
    headers.remove(&HEADER_DIGEST);
    headers.remove(&HEADER_CONTENT_DIGEST);
    headers.remove(&HEADER_REPR_DIGEST);
}

pub(crate) fn inject_html_canary_parts(
    link_hv: Option<&HeaderValue>, req_id_hv: Option<&HeaderValue>, html_suffix: &Bytes, out_headers: &mut HeaderMap,
) -> Bytes {
    attach_stealth_headers(out_headers, link_hv, req_id_hv);
    out_headers.remove(CONTENT_LENGTH);
    strip_body_validators(out_headers);
    html_suffix.clone()
}

pub(crate) enum BufferOutcome<S> {
    Complete(Bytes),
    Passthrough { prefix: Vec<u8>, rest: S },
    StreamErr { prefix: Vec<u8>, err: reqwest::Error },
}

pub(crate) async fn buffer_bounded_stream<S: Stream<Item = Result<Bytes, reqwest::Error>>>(
    mut stream: Pin<Box<S>>, max_bytes: usize, timeout: Duration, hint_bytes: Option<usize>,
) -> BufferOutcome<Pin<Box<S>>> {
    let deadline = tokio::time::Instant::now() + timeout;
    let mut first: Option<Bytes> = None;
    let mut buf: Option<Vec<u8>> = None;
    loop {
        match tokio::time::timeout_at(deadline, stream.next()).await {
            Ok(Some(Ok(chunk))) => {
                if chunk.is_empty() { continue; }
                if let Some(vec) = buf.as_mut() {
                    vec.extend_from_slice(&chunk);
                    if vec.len() > max_bytes { return BufferOutcome::Passthrough { prefix: std::mem::take(vec), rest: stream }; }
                } else if let Some(prev) = first.take() {
                    let needed = prev.len().saturating_add(chunk.len());
                    let cap = hint_bytes.map_or(needed, |h| h.min(max_bytes).max(needed));
                    let mut vec = Vec::with_capacity(cap);
                    vec.extend_from_slice(&prev);
                    vec.extend_from_slice(&chunk);
                    if vec.len() > max_bytes { return BufferOutcome::Passthrough { prefix: vec, rest: stream }; }
                    buf = Some(vec);
                } else if chunk.len() > max_bytes {
                    return BufferOutcome::Passthrough { prefix: chunk.to_vec(), rest: stream };
                } else {
                    first = Some(chunk);
                }
            }
            Ok(Some(Err(err))) => {
                let prefix = buf.unwrap_or_else(|| first.map_or_else(Vec::new, |b| b.to_vec()));
                return BufferOutcome::StreamErr { prefix, err };
            }
            Ok(None) => {
                let out = buf.map(Bytes::from).or(first).unwrap_or_default();
                return BufferOutcome::Complete(out);
            }
            Err(_) => {
                let prefix = buf.unwrap_or_else(|| first.map_or_else(Vec::new, |b| b.to_vec()));
                return BufferOutcome::Passthrough { prefix, rest: stream };
            }
        }
    }
}

pub(crate) fn stream_upstream<S: Stream<Item = Result<Bytes, reqwest::Error>> + Send + 'static>(
    status: StatusCode, out_headers: HeaderMap, prefix: Option<Bytes>, rest: S, permit: InlinePermit,
) -> Response {
    let mapped = rest.map(|res| res.map_err(std::io::Error::other));
    let body = match prefix {
        Some(buf) if !buf.is_empty() => permit_bound_body(futures_util::stream::once(async move { Ok::<Bytes, std::io::Error>(buf) }).chain(mapped), &out_headers, permit),
        _ => permit_bound_body(mapped, &out_headers, permit),
    };
    let mut resp = Response::new(body);
    (*resp.status_mut(), *resp.headers_mut()) = (status, out_headers);
    resp.extensions_mut().insert(OfTheApp);
    resp
}
