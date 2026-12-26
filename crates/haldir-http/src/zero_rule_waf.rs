use std::cell::Cell;
use std::time::Duration;

use axum::body::{Body, BodyDataStream, Bytes};
use axum::http::header::{ACCEPT, ACCEPT_LANGUAGE, CONTENT_TYPE, COOKIE, HOST, REFERER, USER_AGENT};
use axum::http::{HeaderMap, HeaderName, Method, Request, StatusCode, Uri, Version};
use axum::response::Response;
use futures_util::StreamExt;
use haldir_core::policy::MAX_WAF_INSPECT_POST_BODY_BYTES;
use haldir_core::{
    HaldirConfig, LoginPathClass, WafFinding, WafFindingKind, WafMode, WafRequestView, inspect_request,
    ipv6_prefix_cidr_for_ip, is_clean_static_asset_request, is_path_excluded,
    is_probeable_script_path, is_suspicious_secret_path, script_probe_path_hash,
};

use crate::auth_check::{block_response, tarpit_response};
use crate::decisions::count_waf_decision;
use crate::header_text::{header_text, header_texts, readable_headers};
use crate::http_guards::{body_read_error_response, drop_close_response};
use crate::login_attempts::check_login_submission;
use crate::persist::now_unix_ms;
use crate::proxy_headers::joined_cookies;
use crate::state::{HttpState, RequestContext};
use crate::waf_enforce::{apply_waf_finding, serve_waf_tarpit};

static WAF_INSPECTED_HEADERS: [HeaderName; 7] = [
    USER_AGENT, REFERER, COOKIE, CONTENT_TYPE, ACCEPT, ACCEPT_LANGUAGE, HOST,
];

/// What a request has been counted for. `/_haldir/check` inspects it twice when its two URI headers
/// differ: every limit must see the request, whichever header names it, but only once.
#[derive(Default)]
pub(crate) struct Counted {
    rate: Cell<bool>,
    login: Cell<Option<LoginPathClass>>,
}

/// Runs opt-in zero-rule WAF inspection for the `/_haldir/check` forward-auth sidecar. The HTTP version
/// is not judged, because it is that of the proxy's subrequest and never the visitor's.
#[allow(clippy::too_many_arguments)]
pub(crate) fn maybe_handle_check_waf(
    state: &HttpState, ctx: &RequestContext, method: &str, raw_path: &str, query: Option<&str>,
    headers: &HeaderMap, tarpit_status: StatusCode, counted: &Counted,
) -> Option<Response> {
    let policy = state.policy();
    let finding = detect_waf_finding(
        state, &policy, ctx, method, raw_path, query, headers, None, false, counted,
    )?;
    let mode = apply_waf_finding(state, &policy, ctx, raw_path, finding);
    count_waf_decision(mode);
    match mode {
        WafMode::Detect => None,
        WafMode::Tarpit => Some(tarpit_response(tarpit_status)),
        WafMode::Block => Some(block_response()),
    }
}

/// Runs opt-in zero-rule WAF inspection for standalone decoy routes.
pub(crate) fn maybe_handle_standalone_waf(
    state: &HttpState, ctx: &RequestContext, method: &str, uri: &Uri, headers: &HeaderMap,
    is_http10: bool,
) -> Option<Response> {
    enforce_surface_waf(state, ctx, method, uri, headers, None, is_http10).map(|(_, resp)| resp)
}

/// Inspects an inline reverse-proxy request with the opt-in zero-rule WAF, peeking up to
/// `waf.inspect_post_body_bytes` of non-binary write bodies while forwarding the complete
/// body byte-for-byte intact on clean or `detect`/`shadow_mode` requests.
pub(crate) async fn maybe_inspect_inline_request(
    state: &HttpState, ctx: &RequestContext, req: Request<Body>,
) -> Result<Request<Body>, Response> {
    let (inspect_limit, inspect_multipart, observe_only, skip) = {
        let policy = state.policy();
        let skip = !policy.waf.enabled
            || policy.is_allowlisted(ctx.client_ip)
            || is_path_excluded(req.uri().path(), &policy.waf.exclude_paths);
        (
            policy.waf.inspect_post_body_bytes.min(MAX_WAF_INSPECT_POST_BODY_BYTES),
            policy.waf.inspect_multipart,
            policy.shadow_mode || policy.waf.mode == WafMode::Detect,
            skip,
        )
    };
    if skip {
        return Ok(req);
    }

    let needs_body_peek = matches!(req.method(), &Method::POST | &Method::PUT | &Method::PATCH)
        && inspect_limit > 0
        && !is_non_inspectable_content_type(req.headers(), inspect_multipart);
    if !needs_body_peek {
        let is_http10 = req.version() == Version::HTTP_10;
        if let Some((mode, resp)) = enforce_surface_waf(
            state, ctx, req.method().as_str(), req.uri(), req.headers(), None, is_http10,
        ) {
            count_waf_decision(mode);
            return Err(resp);
        }
        return Ok(req);
    }

    let (parts, body) = req.into_parts();
    let (prefix, stream, eof) =
        peek_body_prefix(body, inspect_limit, state.body_read_timeout, observe_only).await?;
    let inspected = prefix.get(..prefix.len().min(inspect_limit)).unwrap_or(&prefix);
    let is_http10 = parts.version == Version::HTTP_10;
    if let Some((mode, resp)) = enforce_surface_waf(
        state, ctx, parts.method.as_str(), &parts.uri, &parts.headers, Some(inspected), is_http10,
    ) {
        count_waf_decision(mode);
        return Err(resp);
    }

    let body = if eof {
        Body::from(prefix)
    } else {
        let head = Bytes::from(prefix);
        Body::from_stream(
            futures_util::stream::once(async move { Ok::<Bytes, axum::Error>(head) }).chain(stream),
        )
    };
    Ok(Request::from_parts(parts, body))
}

fn enforce_surface_waf(
    state: &HttpState, ctx: &RequestContext, method: &str, uri: &Uri, headers: &HeaderMap,
    body: Option<&[u8]>, is_http10: bool,
) -> Option<(WafMode, Response)> {
    let policy = state.policy();
    let raw_path = uri.path();
    let finding = detect_waf_finding(
        state, &policy, ctx, method, raw_path, uri.query(), headers, body, is_http10, &Counted::default(),
    )?;
    let mode = apply_waf_finding(state, &policy, ctx, raw_path, finding);
    let resp = match mode {
        WafMode::Detect => return None,
        WafMode::Tarpit => serve_waf_tarpit(state, ctx, method, raw_path, headers),
        WafMode::Block => drop_close_response(),
    };
    Some((mode, resp))
}

/// Reads up to `limit` bytes to inspect. A body that takes longer than `timeout` is refused, or, when
/// the WAF only observes, inspected as far as it arrived and passed on.
async fn peek_body_prefix(
    body: Body, limit: usize, timeout: Duration, observe_only: bool,
) -> Result<(Vec<u8>, BodyDataStream, bool), Response> {
    let mut stream = body.into_data_stream();
    let mut prefix = Vec::new();
    let mut eof = false;
    let deadline = tokio::time::Instant::now() + timeout;
    while prefix.len() < limit {
        match tokio::time::timeout_at(deadline, stream.next()).await {
            Ok(Some(Ok(chunk))) => prefix.extend_from_slice(&chunk),
            Ok(Some(Err(_))) => return Err(body_read_error_response(StatusCode::BAD_REQUEST)),
            Ok(None) => { eof = true; break; }
            Err(_) if observe_only => break,
            Err(_) => return Err(body_read_error_response(StatusCode::REQUEST_TIMEOUT)),
        }
    }
    Ok((prefix, stream, eof))
}

#[allow(clippy::too_many_arguments)]
fn detect_waf_finding(
    state: &HttpState, policy: &HaldirConfig, ctx: &RequestContext, method: &str, path: &str,
    query: Option<&str>, headers: &HeaderMap, body: Option<&[u8]>, is_http10: bool, counted: &Counted,
) -> Option<WafFinding> {
    if !policy.waf.enabled
        || policy.is_allowlisted(ctx.client_ip)
        || is_path_excluded(path, &policy.waf.exclude_paths)
    {
        return None;
    }
    // Behind a trusted proxy this is the version of the proxy's own request, not the visitor's.
    let is_http10 = is_http10 && !ctx.effective_peer_trusted;
    let headers = readable_headers(headers);
    let joined_cookie = joined_cookies(&headers);
    let mut hdr_vec = Vec::with_capacity(WAF_INSPECTED_HEADERS.len());
    hdr_vec.extend(header_texts(&headers, &WAF_INSPECTED_HEADERS));
    // Several cookie fields reach the backend as one, so an attack must not hide in the seams.
    hdr_vec.extend(joined_cookie.as_ref().and_then(header_text).map(|val| ("cookie", val)));
    let view = WafRequestView { method, path, query, headers: &hdr_vec, body, is_http10 };
    if let Some(finding) = inspect_request(&policy.waf, &view) {
        return Some(finding);
    }
    if let Some(finding) = check_login_submission(state, policy, ctx, method, path, &counted.login) {
        return Some(finding);
    }
    if policy.waf.script_probe_threshold > 0 {
        let wp_cookie = headers
            .get_all(COOKIE)
            .iter()
            .filter_map(header_text)
            .find(|v| {
                v.as_bytes()
                    .windows(20)
                    .any(|w| w.eq_ignore_ascii_case(b"wordpress_logged_in_"))
            });
        let is_secret_file = is_suspicious_secret_path(path);
        if is_secret_file || is_probeable_script_path(path, wp_cookie) {
            let probe_key =
                ipv6_prefix_cidr_for_ip(ctx.client_ip, policy.enforce.ipv6_prefix_ban_len)
                    .map_or(ctx.client_ip, |c| c.network());
            let path_hash = script_probe_path_hash(path);
            let exceeded = state
                .waf_script_probe_guard
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .check_and_record(
                    probe_key,
                    path_hash,
                    now_unix_ms(),
                    policy.waf.script_probe_threshold,
                );
            if exceeded {
                return Some(WafFinding {
                    kind: WafFindingKind::ScriptProbeFlood,
                    fingerprint: if is_secret_file {
                        "probe:distinct_secret_files_exceeded"
                    } else {
                        "probe:distinct_scripts_exceeded"
                    },
                    location: "path",
                });
            }
        }
    }
    if policy.waf.rate_limit_rpm > 0
        && !is_clean_static_asset_request(method, path, query)
        && !counted.rate.replace(true)
    {
        let exceeded = state
            .waf_rate_guard
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .check_and_record(ctx.client_ip, now_unix_ms(), policy.waf.rate_limit_rpm);
        if exceeded {
            return Some(WafFinding {
                kind: WafFindingKind::AdaptiveRateLimit,
                fingerprint: "adaptive_rpm_exceeded",
                location: "rate_guard",
            });
        }
    }
    None
}

fn is_non_inspectable_content_type(headers: &HeaderMap, inspect_multipart: bool) -> bool {
    let Some(raw) = headers.get(CONTENT_TYPE).and_then(|v| v.to_str().ok()) else {
        return false;
    };
    let mime = raw.split(';').next().unwrap_or(raw).trim();
    if mime.eq_ignore_ascii_case("multipart/form-data") {
        return !inspect_multipart;
    }
    let starts_ci = |p: &str| mime.get(..p.len()).is_some_and(|h| h.eq_ignore_ascii_case(p));
    let is_svg = mime.as_bytes().windows(3).any(|w| w.eq_ignore_ascii_case(b"svg"));
    (starts_ci("image/") && !is_svg)
        || starts_ci("video/") || starts_ci("audio/") || starts_ci("font/")
        || ["application/octet-stream", "application/pdf", "application/zip", "application/gzip"]
            .iter()
            .any(|m| mime.eq_ignore_ascii_case(m))
}
