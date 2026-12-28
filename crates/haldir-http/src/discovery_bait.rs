use std::net::IpAddr;
use std::time::Duration;

use axum::body::Bytes;
use axum::http::header::{CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_TYPE};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use futures_util::StreamExt;
use haldir_core::{ActorKey, PassiveOnlySanitizer, stealth_anchor_label};

use crate::bound_body::permit_bound_body;
use crate::inline_permit::InlinePermit;
use crate::internal_api_bait::{is_internal_api_decoy_path, render_internal_api_decoy_with};
use crate::persist::now_unix_ms;
use crate::recon_bait::{
    is_graphql_introspection_path, is_recon_bait_path, render_recon_bait_response_with,
};
use crate::response_dlp::inspect_inline_response;
use crate::state::{HttpConfigSnapshot, HttpState, RequestContext};
use crate::stealth_bait::{
    BufferOutcome, MAX_INLINE_JSON_CANARY_BYTES, PolymorphicCoreBait,
    attach_stealth_headers, buffer_bounded_stream, build_response, handle_inline_json_canary,
    inject_html_canary, mint_discovery_bait_with, mint_polymorphic_bait, mint_polymorphic_core,
    mint_stealth_headers_with_prefix, stream_upstream,
};

pub(crate) const MAX_INLINE_ROBOTS_BYTES: usize = 64 * 1024;
const ROBOTS_BUFFER_TIMEOUT: Duration = Duration::from_secs(5);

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

    pub(crate) fn render(self, stealth_path: &str, label: &str) -> String {
        match self {
            Self::RobotsTxt => format!("User-agent: *\nDisallow: {stealth_path}\n"),
            Self::SitemapXml => format!(
                "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<urlset>\n  <url><loc>/</loc></url>\n  <url><loc>/openapi.json</loc></url>\n  <url><loc>/.well-known/agent.json</loc></url>\n  <url><loc>/llms.txt</loc></url>\n  <url><loc>{stealth_path}</loc></url>\n</urlset>\n"
            ),
            Self::AgentCard => serde_json::json!({
                "name": "internal-perimeter-gateway",
                "version": "1.0",
                "capabilities": { "audit": true },
                "endpoints": { "diagnostics": stealth_path }
            })
            .to_string(),
            Self::LlmsTxt => format!(
                "# Service Index\n\n> Machine-readable index for automated tooling and documentation clients.\n\n## Endpoints\n\n- [{label}]({stealth_path}): Service schema and metadata index\n"
            ),
        }
    }
}

pub(crate) fn append_robots_disallow(upstream_body: &str, stealth_path: &str) -> String {
    let trimmed = upstream_body.trim_end_matches(['\r', '\n']);
    if trimmed.is_empty() {
        return DiscoverySurface::RobotsTxt.render(stealth_path, "");
    }
    let last_ua = trimmed.lines().rev().find_map(|line| {
        let (key, val) = line.split('#').next().unwrap_or("").trim().split_once(':')?;
        key.trim().eq_ignore_ascii_case("user-agent").then_some(val.trim())
    });
    if last_ua == Some("*") {
        format!("{trimmed}\nDisallow: {stealth_path}\n")
    } else {
        format!("{trimmed}\n\nUser-agent: *\nDisallow: {stealth_path}\n")
    }
}

pub(crate) fn build_synthetic_discovery_response(state: &HttpState, surface: DiscoverySurface) -> Response {
    build_synthetic_discovery_response_with(&state.node_secret, &state.snapshot(), surface)
}

fn build_synthetic_discovery_response_with(
    node_secret: &[u8; 32], snap: &HttpConfigSnapshot, surface: DiscoverySurface,
) -> Response {
    let (_token, stealth_path) = mint_discovery_bait_with(
        node_secret, &snap.canary_engine, &snap.policy.http, surface.as_str(), now_unix_ms(),
    );
    let raw = surface.render(&stealth_path, stealth_anchor_label(node_secret));
    let body = PassiveOnlySanitizer::sanitize(&raw, &snap.policy.http.allowed_origin)
        .map(|safe| safe.as_str().to_owned())
        .unwrap_or_else(|_| "ok".to_owned());
    metrics::counter!("haldir_discovery_bait_served_total", "surface" => surface.as_str()).increment(1);
    (StatusCode::OK, [(CONTENT_TYPE, HeaderValue::from_static(surface.content_type()))], body).into_response()
}

pub(crate) fn media_type(headers: &HeaderMap) -> Option<&str> {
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

fn content_length_exceeds(headers: &HeaderMap, limit: usize) -> bool {
    headers.get(CONTENT_LENGTH).and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<usize>().ok()).is_some_and(|n| n > limit)
}

struct JsonBodyPlan {
    upstream: reqwest::Response,
    out_headers: HeaderMap,
    bait: PolymorphicCoreBait,
    allowed_origin: String,
    permit: InlinePermit,
}

enum InlinePlan {
    Done(Response),
    Robots(Box<(reqwest::Response, HeaderMap, InlinePermit)>),
    JsonBody(Box<JsonBodyPlan>),
}

/// Applies non-destructive discovery bait, optional Response DLP guard, and polymorphic HTML/JSON
/// canary decoration to an upstream response.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn finalize_inline_response(
    state: &HttpState, ctx: &RequestContext, method: &Method, path: &str,
    inbound_headers: &HeaderMap, upstream: reqwest::Response, out_headers: HeaderMap,
    permit: InlinePermit,
) -> Response {
    let client_ip = ctx.client_ip;
    let status = StatusCode::from_u16(upstream.status().as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
    let snap = state.snapshot();
    if let Some(resp) = crate::waf_enforce::maybe_record_inline_404_probe(state, &snap.policy, ctx, method, path, status, inbound_headers) {
        return resp;
    }
    let upstream = match permit.unless_reclaimed(inspect_inline_response(state, ctx, &snap.policy, status, method, path, inbound_headers, upstream, &out_headers)).await {
        Ok(Ok(upstream)) => upstream,
        Ok(Err(resp)) | Err(resp) => return resp,
    };
    let allowlisted = snap.policy.is_allowlisted(client_ip);
    let bait_enabled = snap.policy.http.inject_web_canaries && !allowlisted;
    let plan = if bait_enabled && *method == Method::GET && path == "/robots.txt" {
        InlinePlan::Robots(Box::new((upstream, out_headers, permit)))
    } else {
        let json_body_enabled = snap.policy.http.inject_json_canaries && !allowlisted;
        finalize_inline_sync(
            state, client_ip, &snap, bait_enabled, json_body_enabled,
            status, method, path, upstream, out_headers, permit,
        )
    };
    match plan {
        InlinePlan::Done(resp) => resp,
        InlinePlan::Robots(plan) => {
            let (upstream, out_headers, permit) = *plan;
            handle_inline_robots(state, status, upstream, out_headers, permit).await
        }
        InlinePlan::JsonBody(plan) => {
            handle_inline_json_canary(
                status, plan.upstream, plan.out_headers, plan.bait, plan.allowed_origin, plan.permit,
            )
            .await
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn finalize_inline_sync(
    state: &HttpState, client_ip: IpAddr, snap: &HttpConfigSnapshot, bait_enabled: bool,
    json_body_enabled: bool, status: StatusCode, method: &Method, path: &str,
    upstream: reqwest::Response, mut out_headers: HeaderMap, permit: InlinePermit,
) -> InlinePlan {
    let node_secret = &state.node_secret;
    if bait_enabled
        && ((*method == Method::GET && is_recon_bait_path(path))
            || (*method == Method::POST && is_graphql_introspection_path(path)))
    {
        let decoy = if status == StatusCode::NOT_FOUND {
            if is_internal_api_decoy_path(path) {
                render_internal_api_decoy_with(state, snap, ActorKey::Ip(client_ip), client_ip, path)
            } else {
                render_recon_bait_response_with(node_secret, snap, path)
            }
        } else {
            None
        };
        return InlinePlan::Done(decoy.unwrap_or_else(|| {
            stream_upstream(status, out_headers, None, upstream.bytes_stream(), permit)
        }));
    }
    if bait_enabled && *method == Method::GET
        && matches!(path, "/.well-known/agent.json" | "/llms.txt" | "/sitemap.xml")
    {
        let surface = match path {
            "/llms.txt" => DiscoverySurface::LlmsTxt,
            "/sitemap.xml" => DiscoverySurface::SitemapXml,
            _ => DiscoverySurface::AgentCard,
        };
        return InlinePlan::Done(if status == StatusCode::NOT_FOUND {
            build_synthetic_discovery_response_with(node_secret, snap, surface)
        } else {
            stream_upstream(status, out_headers, None, upstream.bytes_stream(), permit)
        });
    }
    let eligible = status == StatusCode::OK && *method != Method::HEAD
        && !is_mcp_route(path) && !media_type_is(&out_headers, "text/event-stream");
    if !eligible || (!bait_enabled && !json_body_enabled) {
        return InlinePlan::Done(stream_upstream(status, out_headers, None, upstream.bytes_stream(), permit));
    }
    let is_html = is_html_content_type(&out_headers);
    let is_json = !is_html && is_json_content_type(&out_headers);
    let uncompressed = !out_headers.contains_key(CONTENT_ENCODING);
    if is_html && bait_enabled {
        if uncompressed {
            let bait = mint_polymorphic_bait(node_secret, &snap.canary_engine, &snap.policy.http, path, now_unix_ms());
            let suffix = inject_html_canary(&bait, &mut out_headers);
            let combined = upstream.bytes_stream().map(|r| r.map_err(std::io::Error::other))
                .chain(futures_util::stream::once(async move { Ok(suffix) }));
            let body = permit_bound_body(combined, &out_headers, permit); return InlinePlan::Done(build_response(status, out_headers, body));
        }
        let hdr = mint_stealth_headers_with_prefix(node_secret, &snap.canary_engine, &snap.cached_web_bait.bait_prefix, path, now_unix_ms());
        attach_stealth_headers(&mut out_headers, hdr.link_header_value.as_ref(), hdr.request_id_header_value.as_ref());
    } else if is_json && json_body_enabled && uncompressed && !content_length_exceeds(&out_headers, MAX_INLINE_JSON_CANARY_BYTES) {
        let bait = mint_polymorphic_core(node_secret, &snap.canary_engine, &snap.cached_web_bait.bait_prefix, path, now_unix_ms());
        if bait_enabled {
            attach_stealth_headers(&mut out_headers, bait.link_header_value.as_ref(), bait.request_id_header_value.as_ref());
        }
        return InlinePlan::JsonBody(Box::new(JsonBodyPlan {
            upstream, out_headers, bait, allowed_origin: snap.policy.http.allowed_origin.clone(), permit,
        }));
    } else if is_json && bait_enabled {
        let hdr = mint_stealth_headers_with_prefix(node_secret, &snap.canary_engine, &snap.cached_web_bait.bait_prefix, path, now_unix_ms());
        attach_stealth_headers(&mut out_headers, hdr.link_header_value.as_ref(), hdr.request_id_header_value.as_ref());
    }
    InlinePlan::Done(stream_upstream(status, out_headers, None, upstream.bytes_stream(), permit))
}

async fn handle_inline_robots(
    state: &HttpState, status: StatusCode, upstream: reqwest::Response,
    mut out_headers: HeaderMap, permit: InlinePermit,
) -> Response {
    if status == StatusCode::NOT_FOUND {
        return build_synthetic_discovery_response(state, DiscoverySurface::RobotsTxt);
    }
    if status != StatusCode::OK || out_headers.contains_key(CONTENT_ENCODING)
        || content_length_exceeds(&out_headers, MAX_INLINE_ROBOTS_BYTES) || !media_type_is(&out_headers, "text/plain")
    {
        return stream_upstream(status, out_headers, None, upstream.bytes_stream(), permit);
    }
    match permit.unless_reclaimed(buffer_bounded_stream(Box::pin(upstream.bytes_stream()), MAX_INLINE_ROBOTS_BYTES, ROBOTS_BUFFER_TIMEOUT)).await {
        Err(busy) => busy,
        Ok(BufferOutcome::Passthrough { prefix, rest }) => stream_upstream(status, out_headers, Some(Bytes::from(prefix)), rest, permit),
        Ok(BufferOutcome::StreamErr { prefix, err }) => stream_upstream(status, out_headers, Some(Bytes::from(prefix)), futures_util::stream::once(async move { Err(err) }), permit),
        Ok(BufferOutcome::Complete(buf)) => {
            let body = if let Ok(text) = std::str::from_utf8(&buf) {
                let snap = state.snapshot();
                let (_token, stealth_path) = mint_discovery_bait_with(
                    &state.node_secret, &snap.canary_engine, &snap.policy.http, DiscoverySurface::RobotsTxt.as_str(), now_unix_ms(),
                );
                let augmented = append_robots_disallow(text, &stealth_path);
                out_headers.insert(CONTENT_LENGTH, HeaderValue::from(augmented.len()));
                metrics::counter!("haldir_discovery_bait_served_total", "surface" => DiscoverySurface::RobotsTxt.as_str()).increment(1);
                Bytes::from(augmented)
            } else { Bytes::from(buf) };
            stream_upstream(status, out_headers, Some(body), futures_util::stream::empty(), permit)
        }
    }
}
