use std::time::Duration;

use axum::body::{Body, Bytes};
use axum::http::header::{CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_TYPE};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use haldir_core::decoys::{Links, Page};

use crate::inline_permit::InlinePermit;
use crate::internal_api_bait::render_internal_api_decoy;
use crate::invented::dress;
use crate::page_bait::{HtmlAnswer, finish_html, finish_html_buffered};
use crate::persist::now_unix_ms;
use crate::recon_bait::{is_graphql_introspection_path, is_recon_bait_path, render_recon_bait_response};
use crate::response_dlp::{InspectedUpstream, inspect_inline_response};
use crate::robots_bait::add_trap_rules;
use crate::state::{HttpConfigSnapshot, HttpState, RequestContext};
use crate::story::{Reader, page};
use crate::stealth_bait::{
    BufferOutcome, MAX_INLINE_JSON_CANARY_BYTES, PolymorphicCoreBait,
    attach_stealth_headers, buffer_bounded_stream, finish_json_canary_bytes,
    handle_inline_json_canary, mint_discovery_bait_with, mint_html_page_bait,
    mint_polymorphic_core, mint_stealth_headers, stream_upstream, strip_body_validators,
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

    const fn page(self) -> Option<Page> {
        match self {
            Self::RobotsTxt => None,
            Self::SitemapXml => Some(Page::Sitemap),
            Self::AgentCard => Some(Page::AgentCard),
            Self::LlmsTxt => Some(Page::Llms),
        }
    }
}

/// What a site that has none of it is made to say at this address.
pub(crate) fn build_synthetic_discovery_response(state: &HttpState, snap: &HttpConfigSnapshot, reader: &Reader, surface: DiscoverySurface) -> Response {
    let (_token, trap) = mint_discovery_bait_with(
        &state.node_secret, &snap.canary_engine, &snap.policy.http, surface.as_str(), now_unix_ms(),
    );
    metrics::counter!("haldir_discovery_bait_served_total", "surface" => surface.as_str()).increment(1);
    match surface.page() {
        Some(what) => page(state, snap, reader, what, "", &Links { trap: &trap, ..Links::default() }),
        None => ([(CONTENT_TYPE, HeaderValue::from_static("text/plain; charset=utf-8"))], add_trap_rules("", &trap)).into_response(),
    }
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
    upstream: axum::http::Response<Body>,
    out_headers: HeaderMap,
    bait: PolymorphicCoreBait,
    allowed_origin: String,
    permit: InlinePermit,
}

enum InlinePlan {
    Done(Response),
    Robots(Box<(InspectedUpstream, HeaderMap, InlinePermit)>),
    JsonBody(Box<JsonBodyPlan>),
    Html(Box<HtmlAnswer>),
}

fn stream_inspected(
    status: StatusCode, out_headers: HeaderMap, upstream: InspectedUpstream, permit: InlinePermit,
) -> Response {
    match upstream {
        InspectedUpstream::Stream(resp) => stream_upstream(status, out_headers, None, resp.into_body().into_data_stream(), permit),
        InspectedUpstream::Buffered(buf) => stream_upstream(status, out_headers, Some(buf), futures_util::stream::empty(), permit),
    }
}

/// Applies non-destructive discovery bait, optional Response DLP guard, and polymorphic HTML/JSON
/// canary decoration to an upstream response.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn finalize_inline_response(
    state: &HttpState, ctx: &RequestContext, reader: &Reader, method: &Method, path: &str,
    inbound_headers: &HeaderMap, wants_page: bool, upstream: axum::http::Response<Body>,
    out_headers: HeaderMap, permit: InlinePermit,
) -> Response {
    let status = StatusCode::from_u16(upstream.status().as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
    let snap = state.snapshot();
    if let Some(resp) = crate::waf_enforce::maybe_record_inline_404_probe(state, &snap.policy, ctx, method, path, status, inbound_headers) {
        return resp;
    }
    let upstream = match permit.unless_reclaimed(inspect_inline_response(state, ctx, &snap.policy, status, method, path, inbound_headers, upstream, &out_headers)).await {
        Ok(Ok(upstream)) => upstream,
        Ok(Err(resp)) | Err(resp) => return resp,
    };
    let allowlisted = snap.policy.is_allowlisted(ctx.client_ip);
    let bait_enabled = snap.policy.http.inject_web_canaries && !allowlisted;
    let plan = if bait_enabled && *method == Method::GET && path == "/robots.txt" {
        InlinePlan::Robots(Box::new((upstream, out_headers, permit)))
    } else {
        let json_body_enabled = snap.policy.http.inject_json_canaries && !allowlisted;
        finalize_inline_sync(
            state, ctx, reader, &snap, bait_enabled, json_body_enabled,
            status, method, path, wants_page, upstream, out_headers, permit,
        )
    };
    match plan {
        InlinePlan::Done(resp) => resp,
        InlinePlan::Html(answer) => finish_html(status, *answer).await,
        InlinePlan::Robots(plan) => {
            let (upstream, out_headers, permit) = *plan;
            handle_inline_robots(state, reader, status, upstream, out_headers, permit).await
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
    state: &HttpState, ctx: &RequestContext, reader: &Reader, snap: &HttpConfigSnapshot, bait_enabled: bool,
    json_body_enabled: bool, status: StatusCode, method: &Method, path: &str, wants_page: bool,
    upstream: InspectedUpstream, mut out_headers: HeaderMap, permit: InlinePermit,
) -> InlinePlan {
    let node_secret = &state.node_secret;
    if bait_enabled
        && ((*method == Method::GET && is_recon_bait_path(path))
            || (*method == Method::POST && is_graphql_introspection_path(path)))
    {
        let decoy = if status == StatusCode::NOT_FOUND {
            render_internal_api_decoy(state, snap, ctx, reader, path)
                .or_else(|| render_recon_bait_response(state, snap, ctx, reader, path))
                .map(|decoy| dress(decoy, &out_headers))
        } else {
            None
        };
        return InlinePlan::Done(decoy.unwrap_or_else(|| stream_inspected(status, out_headers, upstream, permit)));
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
            dress(build_synthetic_discovery_response(state, snap, reader, surface), &out_headers)
        } else {
            stream_inspected(status, out_headers, upstream, permit)
        });
    }
    let eligible = status == StatusCode::OK && *method != Method::HEAD
        && !is_mcp_route(path) && !media_type_is(&out_headers, "text/event-stream");
    if !eligible || (!bait_enabled && !json_body_enabled) {
        return InlinePlan::Done(stream_inspected(status, out_headers, upstream, permit));
    }
    let is_html = is_html_content_type(&out_headers);
    let is_json = !is_html && is_json_content_type(&out_headers);
    let uncompressed = !out_headers.contains_key(CONTENT_ENCODING);
    if is_html && bait_enabled {
        if uncompressed && wants_page {
            let bait = mint_html_page_bait(node_secret, &snap.canary_engine, &snap.cached_web_bait, path, now_unix_ms());
            return match upstream {
                InspectedUpstream::Buffered(buf) => InlinePlan::Done(finish_html_buffered(status, out_headers, buf, &bait, permit)),
                InspectedUpstream::Stream(resp) => InlinePlan::Html(Box::new(HtmlAnswer { upstream: resp, out_headers, bait, permit })),
            };
        }
        let hdr = mint_stealth_headers(node_secret, &snap.canary_engine, &snap.cached_web_bait, path, now_unix_ms());
        attach_stealth_headers(&mut out_headers, hdr.link_header_value.as_ref(), hdr.request_id_header_value.as_ref());
    } else if is_json && json_body_enabled && uncompressed && !content_length_exceeds(&out_headers, MAX_INLINE_JSON_CANARY_BYTES) {
        let bait = mint_polymorphic_core(node_secret, &snap.canary_engine, &snap.cached_web_bait, path, now_unix_ms());
        if bait_enabled {
            attach_stealth_headers(&mut out_headers, bait.link_header_value.as_ref(), bait.request_id_header_value.as_ref());
        }
        return match upstream {
            InspectedUpstream::Buffered(buf) => InlinePlan::Done(finish_json_canary_bytes(
                status, out_headers, buf, &bait, &snap.policy.http.allowed_origin, permit,
            )),
            InspectedUpstream::Stream(resp) => InlinePlan::JsonBody(Box::new(JsonBodyPlan {
                upstream: resp, out_headers, bait, allowed_origin: snap.policy.http.allowed_origin.clone(), permit,
            })),
        };
    } else if is_json && bait_enabled {
        let hdr = mint_stealth_headers(node_secret, &snap.canary_engine, &snap.cached_web_bait, path, now_unix_ms());
        attach_stealth_headers(&mut out_headers, hdr.link_header_value.as_ref(), hdr.request_id_header_value.as_ref());
    }
    InlinePlan::Done(stream_inspected(status, out_headers, upstream, permit))
}

async fn handle_inline_robots(
    state: &HttpState, reader: &Reader, status: StatusCode, upstream: InspectedUpstream,
    mut out_headers: HeaderMap, permit: InlinePermit,
) -> Response {
    if status == StatusCode::NOT_FOUND {
        return dress(build_synthetic_discovery_response(state, &state.snapshot(), reader, DiscoverySurface::RobotsTxt), &out_headers);
    }
    if status != StatusCode::OK || out_headers.contains_key(CONTENT_ENCODING)
        || content_length_exceeds(&out_headers, MAX_INLINE_ROBOTS_BYTES) || !media_type_is(&out_headers, "text/plain")
    {
        return stream_inspected(status, out_headers, upstream, permit);
    }
    let buf = match upstream {
        InspectedUpstream::Buffered(buf) => buf,
        InspectedUpstream::Stream(resp) => {
            let hint = out_headers.get(CONTENT_LENGTH).and_then(|v| v.to_str().ok()).and_then(|s| s.trim().parse::<usize>().ok());
            match permit.unless_reclaimed(buffer_bounded_stream(Box::pin(resp.into_body().into_data_stream()), MAX_INLINE_ROBOTS_BYTES, ROBOTS_BUFFER_TIMEOUT, hint)).await {
                Err(busy) => return busy,
                Ok(BufferOutcome::Passthrough { prefix, rest }) => return stream_upstream(status, out_headers, Some(Bytes::from(prefix)), rest, permit),
                Ok(BufferOutcome::StreamErr { prefix, err }) => return stream_upstream(status, out_headers, Some(Bytes::from(prefix)), futures_util::stream::once(async move { Err(err) }), permit),
                Ok(BufferOutcome::Complete(buf)) => buf,
            }
        }
    };
    let body = if let Ok(text) = std::str::from_utf8(&buf) {
        let snap = state.snapshot();
        let (_token, stealth_path) = mint_discovery_bait_with(
            &state.node_secret, &snap.canary_engine, &snap.policy.http, DiscoverySurface::RobotsTxt.as_str(), now_unix_ms(),
        );
        let augmented = add_trap_rules(text, &stealth_path);
        out_headers.insert(CONTENT_LENGTH, HeaderValue::from(augmented.len()));
        strip_body_validators(&mut out_headers);
        metrics::counter!("haldir_discovery_bait_served_total", "surface" => DiscoverySurface::RobotsTxt.as_str()).increment(1);
        Bytes::from(augmented)
    } else { buf };
    stream_upstream(status, out_headers, Some(body), futures_util::stream::empty(), permit)
}
