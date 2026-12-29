use std::pin::Pin;
use std::time::Duration;

use axum::body::{Body, Bytes};
use axum::http::header::{CONTENT_LENGTH, LINK};
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode};
use axum::response::Response;
use futures_util::{Stream, StreamExt};
use haldir_core::{
    CanaryEngine, CanaryKind, DEFAULT_HTTP_API_KEY_SCOPE, DEFAULT_HTTP_SEMANTIC_SCOPE, HttpConfig,
    PassiveOnlySanitizer, derive_polymorphic_canary_id, derive_stealth_bait_prefix,
    format_stealth_bait_path, format_stealth_html_comment, format_stealth_link_header,
    polymorphic_time_bucket, stealth_anchor_label, stealth_json_ld_metadata,
};

use crate::bound_body::permit_bound_body;
use crate::inline_permit::InlinePermit;

pub(crate) const HEADER_REQUEST_ID: HeaderName = HeaderName::from_static("x-request-id");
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

/// Core polymorphic web-bait bundle for JSON callers (skips HTML suffix and JSON-LD generation).
#[derive(Debug, Clone)]
pub(crate) struct PolymorphicCoreBait {
    pub(crate) token: String, pub(crate) stealth_path: String,
    pub(crate) link_header_value: Option<HeaderValue>, pub(crate) request_id_header_value: Option<HeaderValue>,
}

fn write_link_header_bytes(dst: &mut [u8], eff: &[u8], token: &[u8], suffix: &[u8]) {
    let (p_end, t_start) = (1 + eff.len(), 2 + eff.len());
    let t_end = t_start + token.len();
    if let Some(b) = dst.first_mut() { *b = b'<'; }
    if let Some(s) = dst.get_mut(1..p_end) { s.copy_from_slice(eff); }
    if let Some(b) = dst.get_mut(p_end) { *b = b'/'; }
    if let Some(s) = dst.get_mut(t_start..t_end) { s.copy_from_slice(token); }
    if let Some(s) = dst.get_mut(t_end..t_end + suffix.len()) { s.copy_from_slice(suffix); }
}

fn build_link_header_value(prefix: &str, token: &[u8]) -> Option<HeaderValue> {
    const SUFFIX: &[u8] = b">; rel=\"describedby\"";
    let clean = prefix.trim().trim_end_matches('/');
    let eff = if clean.is_empty() || !clean.starts_with('/') { b"/assets/v2/manifest".as_slice() } else { clean.as_bytes() };
    let total = 2usize.checked_add(eff.len())?.checked_add(token.len())?.checked_add(SUFFIX.len())?;
    let mut stack = [0u8; 256];
    if total <= stack.len() {
        write_link_header_bytes(&mut stack, eff, token, SUFFIX);
        return HeaderValue::from_bytes(stack.get(..total)?).ok();
    }
    let mut buf = vec![0u8; total];
    write_link_header_bytes(&mut buf, eff, token, SUFFIX);
    HeaderValue::from_bytes(&buf).ok()
}

/// Mints only `Link` and `X-Request-Id` stealth headers using a precomputed `prefix` (zero HTML/sanitizer).
pub fn mint_stealth_headers_with_prefix(
    node_secret: &[u8; 32], engine: &CanaryEngine, prefix: &str, path: &str, now_ms: u64,
) -> StealthHeaderBait {
    let sem_id = derive_polymorphic_canary_id(node_secret, "web-bait-poly", path, polymorphic_time_bucket(now_ms));
    let Some(tb) = engine.mint_stateless_bytes(CanaryKind::SemanticNonce, sem_id, DEFAULT_HTTP_SEMANTIC_SCOPE) else {
        return StealthHeaderBait { link_header_value: None, request_id_header_value: None };
    };
    StealthHeaderBait {
        link_header_value: build_link_header_value(prefix, &tb),
        request_id_header_value: HeaderValue::from_bytes(&tb).ok(),
    }
}

/// Mints polymorphic `token`, `stealth_path`, and header values without HTML/JSON-LD suffix generation.
pub(crate) fn mint_polymorphic_core(
    node_secret: &[u8; 32], engine: &CanaryEngine, prefix: &str, path: &str, now_ms: u64,
) -> PolymorphicCoreBait {
    let sem_id = derive_polymorphic_canary_id(node_secret, "web-bait-poly", path, polymorphic_time_bucket(now_ms));
    let token = engine.mint_stateless_bytes(CanaryKind::SemanticNonce, sem_id, DEFAULT_HTTP_SEMANTIC_SCOPE)
        .and_then(|b| std::str::from_utf8(&b).ok().map(str::to_owned)).unwrap_or_default();
    let stealth_path = format_stealth_bait_path(prefix, &token);
    let link_header_value = build_link_header_value(prefix, token.as_bytes());
    let request_id_header_value = HeaderValue::from_bytes(token.as_bytes()).ok();
    PolymorphicCoreBait { token, stealth_path, link_header_value, request_id_header_value }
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
    let link_header_value = HeaderValue::from_str(&format_stealth_link_header(&stealth_path)).ok();
    let request_id_header_value = HeaderValue::from_str(&token).ok();
    let html_comment = format_stealth_html_comment(node_secret, &token, &stealth_path);
    let html_suffix_bytes = build_stealth_html_suffix(
        node_secret, &html_comment, &stealth_path, &json_ld_api_key, &http_cfg.allowed_origin,
    );
    PolymorphicWebBait {
        token, stealth_path, html_comment, json_ld_api_key,
        link_header_value, request_id_header_value, html_suffix_bytes,
    }
}

/// Builds the sanitized HTML suffix containing the node-varied comment, hidden off-screen
/// `aria-hidden="true"` `rel="nofollow"` anchor, and non-URL JSON-LD `PropertyValue` block.
pub(crate) fn build_stealth_html_suffix(
    node_secret: &[u8; 32], html_comment: &str, stealth_path: &str,
    json_ld_api_key: &str, allowed_origin: &str,
) -> Bytes {
    let anchor_label = stealth_anchor_label(node_secret);
    // A `Content-Security-Policy` can forbid `style` attributes. `hidden` works under every policy, and stands on an element
    // around the link because sites give their links a `display` of their own, which would undo it.
    let (ld_type, ld_name, ld_prop_name) = stealth_json_ld_metadata(node_secret);
    let base_suffix = format!(
        "\n{html_comment}\n\
<span hidden><a href=\"{stealth_path}\" rel=\"nofollow\" aria-hidden=\"true\" tabindex=\"-1\" style=\"position:absolute;left:-9999px;width:1px;height:1px;overflow:hidden\">{anchor_label}</a></span>"
    );
    // Strictly non-URL PropertyValue JSON-LD block (zero crawlable url/sameAs/target fields
    // and zero outbound http(s) references so search crawlers stay 0.00% FP and sanitizer passes).
    let json_ld = serde_json::json!({
        "@context": { "@vocab": "urn:schema:org:" }, "@type": ld_type, "name": ld_name,
        "additionalProperty": [{ "@type": "PropertyValue", "name": ld_prop_name, "value": json_ld_api_key }]
    }).to_string();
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

/// Appends RFC 8288 `Link: <<stealth_path>>; rel="describedby"` without overwriting existing
/// upstream `Link` headers (e.g., WordPress `rel="https://api.w.org/"`).
pub(crate) fn append_stealth_link_header(headers: &mut HeaderMap, link_hv: Option<&HeaderValue>) {
    let Some(hv) = link_hv else { return; };
    if !headers.get_all(LINK).iter().any(|existing| existing == hv) {
        headers.append(LINK, hv.clone());
    }
}

/// Inserts `X-Request-Id` with the polymorphic `SemanticNonce` only when absent.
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

/// Attaches standard `Link` + `X-Request-Id` headers, clears `Content-Length`, and returns the
/// sanitized polymorphic HTML suffix bytes.
pub(crate) fn inject_html_canary(bait: &PolymorphicWebBait, out_headers: &mut HeaderMap) -> Bytes {
    attach_stealth_headers(
        out_headers, bait.link_header_value.as_ref(), bait.request_id_header_value.as_ref(),
    );
    out_headers.remove(CONTENT_LENGTH);
    bait.html_suffix_bytes.clone()
}

/// Appends `"_trace": { "id": token, "ref": stealth_path }` to top-level JSON objects that
/// do not already define `_trace`, validated through [`PassiveOnlySanitizer::sanitize`].
pub(crate) fn inject_json_body_canary(
    buf: &[u8], bait: &PolymorphicCoreBait, allowed_origin: &str,
) -> Option<String> {
    let text = std::str::from_utf8(buf).ok()?;
    // Parsed to check it only: writing it out again would round numbers and reorder keys.
    let serde_json::Value::Object(map) = serde_json::from_str(text).ok()? else { return None; };
    if map.contains_key("_trace") {
        return None;
    }
    let head = text.trim_end().strip_suffix('}')?;
    let sep = if map.is_empty() { "" } else { "," };
    let trace = serde_json::json!({ "id": bait.token, "ref": bait.stealth_path });
    let raw = format!("{head}{sep}\"_trace\":{trace}}}");
    let safe = PassiveOnlySanitizer::sanitize(&raw, allowed_origin).ok()?;
    Some(safe.as_str().to_owned())
}

pub(crate) enum BufferOutcome<S> {
    Complete(Vec<u8>),
    Passthrough { prefix: Vec<u8>, rest: S },
    StreamErr { prefix: Vec<u8>, err: reqwest::Error },
}

pub(crate) async fn buffer_bounded_stream<S: Stream<Item = Result<Bytes, reqwest::Error>>>(
    mut stream: Pin<Box<S>>, max_bytes: usize, timeout: Duration,
) -> BufferOutcome<Pin<Box<S>>> {
    let (mut buf, deadline) = (Vec::new(), tokio::time::Instant::now() + timeout);
    loop {
        match tokio::time::timeout_at(deadline, stream.next()).await {
            Ok(Some(Ok(chunk))) => {
                buf.extend_from_slice(&chunk);
                if buf.len() > max_bytes { return BufferOutcome::Passthrough { prefix: buf, rest: stream }; }
            }
            Ok(Some(Err(err))) => return BufferOutcome::StreamErr { prefix: buf, err },
            Ok(None) => return BufferOutcome::Complete(buf),
            Err(_) => return BufferOutcome::Passthrough { prefix: buf, rest: stream },
        }
    }
}

/// Buffers up to `MAX_INLINE_JSON_CANARY_BYTES` (256 KiB) with a 5s timeout, injecting `_trace`
/// into JSON objects or failing open to the untouched upstream stream/bytes.
pub(crate) async fn handle_inline_json_canary(
    status: StatusCode, upstream: reqwest::Response, mut out_headers: HeaderMap,
    bait: PolymorphicCoreBait, allowed_origin: String, permit: InlinePermit,
) -> Response {
    let json = buffer_bounded_stream(Box::pin(upstream.bytes_stream()), MAX_INLINE_JSON_CANARY_BYTES, JSON_CANARY_BUFFER_TIMEOUT);
    let json = match permit.unless_reclaimed(json).await { Ok(json) => json, Err(busy) => return busy };
    match json {
        BufferOutcome::Passthrough { prefix, rest } => {
            stream_upstream(status, out_headers, Some(Bytes::from(prefix)), rest, permit)
        }
        BufferOutcome::StreamErr { prefix, err } => stream_upstream(
            status, out_headers, Some(Bytes::from(prefix)),
            futures_util::stream::once(async move { Err(err) }), permit,
        ),
        BufferOutcome::Complete(buf) => {
            let body = if let Some(decorated) = inject_json_body_canary(&buf, &bait, &allowed_origin) {
                out_headers.insert(CONTENT_LENGTH, HeaderValue::from(decorated.len()));
                Bytes::from(decorated)
            } else { Bytes::from(buf) };
            stream_upstream(status, out_headers, Some(body), futures_util::stream::empty(), permit)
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
    build_response(status, out_headers, body)
}
pub(crate) fn build_response(status: StatusCode, headers: HeaderMap, body: Body) -> Response {
    let mut resp = Response::new(body); *resp.status_mut() = status; *resp.headers_mut() = headers; resp
}
