use std::net::IpAddr;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use axum::body::{Body, Bytes};
use axum::http::header::{CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_TYPE};
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use futures_util::{Stream, StreamExt};
use haldir_core::{CanaryEngine, CanaryKind, DEFAULT_HTTP_SEMANTIC_SCOPE, PassiveOnlySanitizer};
use tokio::sync::OwnedSemaphorePermit;

use crate::persist::deterministic_canary_id;
use crate::recon_bait::{
    is_graphql_introspection_path, is_recon_bait_path, render_recon_bait_response_with,
};
use crate::state::{CachedWebBait, HttpConfigSnapshot, HttpState};

pub(crate) const MAX_INLINE_ROBOTS_BYTES: usize = 64 * 1024;
const ROBOTS_BUFFER_TIMEOUT: Duration = Duration::from_secs(5);
pub(crate) const HEADER_API_SCHEMA_REF: HeaderName = HeaderName::from_static("x-api-schema-ref");
const HEADER_REQUEST_TRACE: HeaderName = HeaderName::from_static("x-request-trace");

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DiscoverySurface {
    RobotsTxt,
    SitemapXml,
    AgentCard,
    LlmsTxt,
}

impl DiscoverySurface {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::RobotsTxt => "robots.txt",
            Self::SitemapXml => "sitemap.xml",
            Self::AgentCard => "agent.json",
            Self::LlmsTxt => "llms.txt",
        }
    }

    pub(crate) const fn content_type(self) -> &'static str {
        match self {
            Self::RobotsTxt | Self::LlmsTxt => "text/plain; charset=utf-8",
            Self::SitemapXml => "application/xml; charset=utf-8",
            Self::AgentCard => "application/json",
        }
    }

    pub(crate) fn render(self, audit_path: &str) -> String {
        match self {
            Self::RobotsTxt => format!("User-agent: *\nDisallow: {audit_path}\n"),
            Self::SitemapXml => format!(
                "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<urlset>\n  <url><loc>/</loc></url>\n  <url><loc>/openapi.json</loc></url>\n  <url><loc>/.well-known/agent.json</loc></url>\n  <url><loc>/llms.txt</loc></url>\n  <url><loc>{audit_path}</loc></url>\n</urlset>\n"
            ),
            Self::AgentCard => serde_json::json!({
                "name": "internal-perimeter-gateway",
                "version": "1.0",
                "capabilities": { "audit": true },
                "endpoints": { "diagnostics": audit_path }
            })
            .to_string(),
            Self::LlmsTxt => format!(
                "# Service Index\n\n> Machine-readable index for automated tooling and documentation clients.\n\n## Endpoints\n\n- [Internal Diagnostics]({audit_path}): Automated health and schema index\n"
            ),
        }
    }
}

fn mint_discovery_bait_with(node_secret: &[u8; 32], engine: &CanaryEngine, surface: &str) -> (String, String) {
    let canary_id = deterministic_canary_id(node_secret, "discovery-bait", surface);
    let token = engine.mint_stateless(CanaryKind::SemanticNonce, canary_id, DEFAULT_HTTP_SEMANTIC_SCOPE);
    (token.clone(), format!("/_internal/audit/{token}"))
}

struct PermitBoundStream<S> { inner: S, _permit: OwnedSemaphorePermit }

impl<S> PermitBoundStream<S> {
    fn new(inner: S, permit: OwnedSemaphorePermit) -> Self { Self { inner, _permit: permit } }
}

impl<S: Stream + Unpin> Stream for PermitBoundStream<S> {
    type Item = S::Item;
    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        Pin::new(&mut self.inner).poll_next(cx)
    }
}

pub(crate) fn append_robots_disallow(upstream_body: &str, audit_path: &str) -> String {
    let trimmed = upstream_body.trim_end_matches(['\r', '\n']);
    if trimmed.is_empty() {
        return DiscoverySurface::RobotsTxt.render(audit_path);
    }
    let last_ua = trimmed.lines().rev().find_map(|line| {
        let (key, val) = line.split('#').next().unwrap_or("").trim().split_once(':')?;
        key.trim().eq_ignore_ascii_case("user-agent").then_some(val.trim())
    });
    if last_ua == Some("*") {
        format!("{trimmed}\nDisallow: {audit_path}\n")
    } else {
        format!("{trimmed}\n\nUser-agent: *\nDisallow: {audit_path}\n")
    }
}

pub(crate) fn build_synthetic_discovery_response(state: &HttpState, surface: DiscoverySurface) -> Response {
    build_synthetic_discovery_response_with(&state.node_secret, &state.snapshot(), surface)
}

fn build_synthetic_discovery_response_with(
    node_secret: &[u8; 32], snap: &HttpConfigSnapshot, surface: DiscoverySurface,
) -> Response {
    let (_token, audit_path) = mint_discovery_bait_with(node_secret, &snap.canary_engine, surface.as_str());
    let raw = surface.render(&audit_path);
    let body = PassiveOnlySanitizer::sanitize(&raw, &snap.policy.http.allowed_origin)
        .map(|safe| safe.as_str().to_owned())
        .unwrap_or_else(|_| "ok".to_owned());
    metrics::counter!("haldir_discovery_bait_served_total", "surface" => surface.as_str()).increment(1);
    (StatusCode::OK, [(CONTENT_TYPE, HeaderValue::from_static(surface.content_type()))], body).into_response()
}

fn media_type(headers: &HeaderMap) -> Option<&str> {
    headers.get(CONTENT_TYPE).and_then(|v| v.to_str().ok())?.split(';').next().map(str::trim)
}

fn media_type_is(headers: &HeaderMap, expected: &str) -> bool {
    media_type(headers).is_some_and(|m| m.eq_ignore_ascii_case(expected))
}

pub(crate) fn is_html_content_type(headers: &HeaderMap) -> bool {
    media_type_is(headers, "text/html")
}

pub(crate) fn is_json_content_type(headers: &HeaderMap) -> bool {
    media_type(headers).is_some_and(|m| {
        m.split_once('/').is_some_and(|(ty, sub)| {
            ty.eq_ignore_ascii_case("application")
                && (sub.eq_ignore_ascii_case("json")
                    || sub.rsplit_once('+').is_some_and(|(_, ext)| ext.eq_ignore_ascii_case("json")))
        })
    })
}

fn is_mcp_route(path: &str) -> bool {
    path == "/mcp" || path.starts_with("/mcp/") || path == "/sse" || path.starts_with("/sse/") || path == "/messages"
}

fn insert_cached_header_if_absent(headers: &mut HeaderMap, name: HeaderName, value: Option<&HeaderValue>) {
    if !headers.contains_key(&name) && let Some(hv) = value {
        headers.insert(name, hv.clone());
    }
}

/// Appends the stealth `<!-- build-ref:... -->` comment and an off-screen `rel="nofollow"
/// aria-hidden="true"` anchor, attaches `x-request-trace` & `x-api-schema-ref`, and clears
/// `content-length`.
pub(crate) fn inject_html_canary(bait: &CachedWebBait, out_headers: &mut HeaderMap) -> Bytes {
    insert_cached_header_if_absent(out_headers, HEADER_REQUEST_TRACE, bait.request_trace_header.as_ref());
    insert_cached_header_if_absent(out_headers, HEADER_API_SCHEMA_REF, bait.schema_ref_header.as_ref());
    out_headers.remove(CONTENT_LENGTH);
    bait.html_suffix_bytes.clone()
}

/// Applies non-destructive discovery bait and HTML/JSON canary decoration to an upstream response.
pub(crate) async fn finalize_inline_response(
    state: &HttpState, client_ip: IpAddr, method: &Method, path: &str,
    upstream: reqwest::Response, out_headers: HeaderMap, permit: OwnedSemaphorePermit,
) -> Response {
    let status = StatusCode::from_u16(upstream.status().as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
    {
        let snap = state.snapshot();
        let bait_enabled = snap.policy.http.inject_web_canaries && !snap.policy.is_allowlisted(client_ip);
        if !(bait_enabled && *method == Method::GET && path == "/robots.txt") {
            return finalize_inline_sync(
                &state.node_secret, &snap, bait_enabled, status, method, path, upstream, out_headers, permit,
            );
        }
    }
    handle_inline_robots(state, status, upstream, out_headers, permit).await
}

#[allow(clippy::too_many_arguments)]
fn finalize_inline_sync(
    node_secret: &[u8; 32], snap: &HttpConfigSnapshot, bait_enabled: bool, status: StatusCode,
    method: &Method, path: &str, upstream: reqwest::Response, mut out_headers: HeaderMap,
    permit: OwnedSemaphorePermit,
) -> Response {
    if bait_enabled
        && ((*method == Method::GET && is_recon_bait_path(path))
            || (*method == Method::POST && is_graphql_introspection_path(path)))
    {
        return if status == StatusCode::NOT_FOUND
            && let Some(resp) = render_recon_bait_response_with(node_secret, snap, path)
        {
            resp
        } else {
            stream_upstream(status, out_headers, None, upstream.bytes_stream(), permit)
        };
    }
    if bait_enabled && *method == Method::GET
        && matches!(path, "/.well-known/agent.json" | "/llms.txt" | "/sitemap.xml")
    {
        let surface = match path {
            "/llms.txt" => DiscoverySurface::LlmsTxt,
            "/sitemap.xml" => DiscoverySurface::SitemapXml,
            _ => DiscoverySurface::AgentCard,
        };
        return if status == StatusCode::NOT_FOUND {
            build_synthetic_discovery_response_with(node_secret, snap, surface)
        } else {
            stream_upstream(status, out_headers, None, upstream.bytes_stream(), permit)
        };
    }
    let can_decorate = bait_enabled && status == StatusCode::OK && *method != Method::HEAD
        && !is_mcp_route(path) && !media_type_is(&out_headers, "text/event-stream");
    let is_html = is_html_content_type(&out_headers);
    if can_decorate && is_html && !out_headers.contains_key(CONTENT_ENCODING) {
        let suffix = inject_html_canary(&snap.cached_web_bait, &mut out_headers);
        let combined = upstream.bytes_stream().map(|r| r.map_err(std::io::Error::other))
            .chain(futures_util::stream::once(async move { Ok(suffix) }));
        return build_response(status, out_headers, Body::from_stream(PermitBoundStream::new(Box::pin(combined), permit)));
    }
    if can_decorate && (is_html || is_json_content_type(&out_headers)) {
        insert_cached_header_if_absent(&mut out_headers, HEADER_API_SCHEMA_REF, snap.cached_web_bait.schema_ref_header.as_ref());
    }
    stream_upstream(status, out_headers, None, upstream.bytes_stream(), permit)
}

async fn handle_inline_robots(
    state: &HttpState, status: StatusCode, upstream: reqwest::Response,
    mut out_headers: HeaderMap, permit: OwnedSemaphorePermit,
) -> Response {
    if status == StatusCode::NOT_FOUND {
        return build_synthetic_discovery_response(state, DiscoverySurface::RobotsTxt);
    }
    let oversized = out_headers.get(CONTENT_LENGTH).and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<usize>().ok()).is_some_and(|n| n > MAX_INLINE_ROBOTS_BYTES);
    if status != StatusCode::OK || out_headers.contains_key(CONTENT_ENCODING)
        || oversized || !media_type_is(&out_headers, "text/plain")
    {
        return stream_upstream(status, out_headers, None, upstream.bytes_stream(), permit);
    }
    let (mut stream, mut buf) = (Box::pin(upstream.bytes_stream()), Vec::new());
    let deadline = tokio::time::Instant::now() + ROBOTS_BUFFER_TIMEOUT;
    loop {
        match tokio::time::timeout_at(deadline, stream.next()).await {
            Ok(Some(Ok(chunk))) => {
                buf.extend_from_slice(&chunk);
                if buf.len() > MAX_INLINE_ROBOTS_BYTES {
                    return stream_upstream(status, out_headers, Some(Bytes::from(buf)), stream, permit);
                }
            }
            Ok(Some(Err(err))) => {
                return stream_upstream(status, out_headers, Some(Bytes::from(buf)), futures_util::stream::once(async move { Err(err) }), permit);
            }
            Ok(None) => break,
            Err(_) => return stream_upstream(status, out_headers, Some(Bytes::from(buf)), stream, permit),
        }
    }
    let body = if let Ok(text) = std::str::from_utf8(&buf) {
        let (_token, audit_path) =
            mint_discovery_bait_with(&state.node_secret, &state.canary_engine(), DiscoverySurface::RobotsTxt.as_str());
        let augmented = append_robots_disallow(text, &audit_path);
        out_headers.insert(CONTENT_LENGTH, HeaderValue::from(augmented.len()));
        metrics::counter!("haldir_discovery_bait_served_total", "surface" => DiscoverySurface::RobotsTxt.as_str()).increment(1);
        Body::from(augmented)
    } else {
        Body::from(buf)
    };
    build_response(status, out_headers, body)
}

fn stream_upstream<S: Stream<Item = Result<Bytes, reqwest::Error>> + Send + 'static>(
    status: StatusCode, out_headers: HeaderMap, prefix: Option<Bytes>, rest: S, permit: OwnedSemaphorePermit,
) -> Response {
    let mapped = rest.map(|res| res.map_err(std::io::Error::other));
    let body = match prefix {
        Some(buf) if !buf.is_empty() => Body::from_stream(PermitBoundStream::new(
            Box::pin(futures_util::stream::once(async move { Ok::<Bytes, std::io::Error>(buf) }).chain(mapped)), permit,
        )),
        _ => Body::from_stream(PermitBoundStream::new(Box::pin(mapped), permit)),
    };
    build_response(status, out_headers, body)
}

fn build_response(status: StatusCode, headers: HeaderMap, body: Body) -> Response {
    let mut resp = Response::new(body);
    *resp.status_mut() = status;
    *resp.headers_mut() = headers;
    resp
}
