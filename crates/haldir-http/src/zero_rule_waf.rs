use std::cell::Cell;
use std::time::Duration;

use axum::body::{Body, BodyDataStream, Bytes};
use axum::http::{HeaderMap, Method, Request, StatusCode, Uri, Version};
use axum::response::Response;
use futures_util::StreamExt;
use haldir_core::policy::MAX_WAF_INSPECT_POST_BODY_BYTES;
use haldir_core::{
    HaldirConfig, LoginPathClass, MAX_AI_GUARD_SCAN_BYTES, WafFinding, WafFindingKind, WafMode,
    WafRequestView, inspect_request_checked, is_clean_static_asset_request, is_path_excluded,
    is_suspicious_secret_path, matches_ai_guard_path, script_probe_path_hash, script_probe_slot,
};

use crate::auth_check::{block_response, tarpit_response};
use crate::body_label::Reads;
use crate::context::{client_net, materialize_session_actor};
use crate::decisions::count_waf_decision;
use crate::header_text::with_readable_pairs;
use crate::http_guards::{body_read_error_response, drop_close_response};
use crate::login_attempts::check_login_submission;
use crate::persist::now_unix_ms;
use crate::places::Place;
use crate::state::{HttpState, RequestContext};
use crate::waf_enforce::{RATE_FINGERPRINT, apply_waf_finding, serve_waf_tarpit};
use crate::waiting_room::ReadAhead;

fn is_waf_header_str(name: &str) -> bool {
    matches!(
        name,
        "user-agent" | "referer" | "cookie" | "content-encoding" | "content-type" | "accept" | "accept-language" | "host"
    )
}

fn joined_cookie_pairs(pairs: &[(&str, &str)]) -> Option<String> {
    let mut cookies = pairs.iter().filter(|(n, _)| *n == "cookie").map(|(_, v)| *v);
    let (first, second) = (cookies.next()?, cookies.next()?);
    let mut joined = String::with_capacity(first.len() + second.len() + 2);
    joined.push_str(first);
    for c in std::iter::once(second).chain(cookies) { joined.push_str("; "); joined.push_str(c); }
    Some(joined)
}

/// Request extension marker preventing duplicate `allow` KV emission after `WafMode::Detect`.
#[derive(Clone, Copy)]
pub(crate) struct WafBehaviorLogged;

/// What a request has been counted for. `/_haldir/check` inspects it once for each URI that its headers
/// name: every limit must see the request, whichever header names it, but only once. The other headers
/// are the same each time, so they are read once as well.
#[derive(Default)]
pub(crate) struct Counted {
    headers: Cell<bool>,
    rate: Cell<bool>,
    login: Cell<Option<LoginPathClass>>,
    behavior_logged: Cell<bool>,
}

impl Counted {
    pub(crate) fn behavior_logged(&self) -> bool { self.behavior_logged.get() }
}

/// Runs opt-in zero-rule WAF inspection for the `/_haldir/check` forward-auth sidecar using an
/// already-loaded policy snapshot and pre-decoded UTF-8 `(name, value)` header pairs.
#[allow(clippy::too_many_arguments)]
pub(crate) fn maybe_handle_check_waf_pairs(
    state: &HttpState, policy: &HaldirConfig, ctx: &mut RequestContext, use_session: bool,
    headers: &HeaderMap, method: &str, raw_path: &str, query: Option<&str>, pairs: &[(&str, &str)],
    tarpit_status: StatusCode, counted: &Counted, now_ms: u64, allowlisted: bool,
) -> Option<Response> {
    if allowlisted { return None; }
    let finding = detect_waf_finding_pairs(
        state, policy, ctx, method, raw_path, query, pairs, None, false, counted, now_ms,
    )?;
    materialize_session_actor(ctx, use_session, headers);
    let mode = apply_waf_finding(state, policy, ctx, raw_path, finding);
    count_waf_decision(state, mode);
    let status = match mode { WafMode::Detect => 200, WafMode::Tarpit => tarpit_status.as_u16(), WafMode::Block => 403 };
    crate::behavior_hook::maybe_emit_waf(state, ctx, haldir_core::BehaviorSurface::Check, method, raw_path, query, headers, now_ms, finding.kind, mode, Some(status));
    counted.behavior_logged.set(true);
    match mode {
        WafMode::Detect => None,
        WafMode::Tarpit => Some(tarpit_response(tarpit_status)),
        WafMode::Block => Some(block_response()),
    }
}

/// Runs opt-in zero-rule WAF inspection for standalone decoy routes.
pub(crate) fn maybe_handle_standalone_waf(
    state: &HttpState, ctx: &RequestContext, method: &str, uri: &Uri, headers: &HeaderMap, is_http10: bool,
) -> Option<Response> {
    enforce_surface_waf(state, ctx, method, uri, headers, None, is_http10).err().map(|(_, resp)| resp)
}

/// Inspects an inline reverse-proxy request with the opt-in zero-rule WAF, peeking up to
/// `waf.inspect_post_body_bytes` of non-binary write bodies while forwarding the complete
/// body byte-for-byte intact on clean or `detect`/`shadow_mode` requests.
pub(crate) async fn maybe_inspect_inline_request(
    state: &HttpState, ctx: &RequestContext, mut req: Request<Body>,
) -> Result<Request<Body>, Response> {
    let (inspect_limit, inspect_multipart, observe_only, skip) = {
        let policy = state.policy();
        let skip = !policy.waf.enabled || policy.is_allowlisted(ctx.client_ip) || is_path_excluded(req.uri().path(), &policy.waf.exclude_paths);
        let base_limit = policy.waf.inspect_post_body_bytes.min(MAX_WAF_INSPECT_POST_BODY_BYTES);
        let effective_limit = if policy.waf.ai_guard.enabled
            && matches_ai_guard_path(req.uri().path(), &policy.waf.ai_guard.paths)
        {
            base_limit.max(policy.waf.ai_guard.max_scan_bytes).min(MAX_AI_GUARD_SCAN_BYTES)
        } else {
            base_limit
        };
        (effective_limit, policy.waf.inspect_multipart, policy.shadow_mode || policy.waf.mode == WafMode::Detect, skip)
    };
    if skip { return Ok(req); }

    let reads = Reads::of(req.headers(), inspect_multipart);
    let needs_body_peek = matches!(req.method(), &Method::POST | &Method::PUT | &Method::PATCH) && inspect_limit > 0 && reads != Reads::Nothing;
    if !needs_body_peek {
        let is_http10 = req.version() == Version::HTTP_10;
        match enforce_surface_waf(state, ctx, req.method().as_str(), req.uri(), req.headers(), None, is_http10) {
            Ok(logged) => { if logged { req.extensions_mut().insert(WafBehaviorLogged); } return Ok(req); }
            Err((mode, resp)) => { count_waf_decision(state, mode); return Err(resp); }
        }
    }

    let slot = match state.inspect_permits.acquire(&state.policy(), ctx.client_ip, &req).await {
        Ok(slot) => slot,
        Err(_) if observe_only => return Ok(req),
        Err(busy) => return Err(busy),
    };
    let (mut parts, body) = req.into_parts();
    slot.place().wait_for_client();
    let peek = peek_body_prefix(body, slot.place(), reads, inspect_limit, state.body_read_timeout, observe_only);
    let (mut prefix, stream, eof) = slot.unless_reclaimed(peek).await??;
    drop(slot);
    let inspected = prefix.get(..prefix.len().min(inspect_limit)).unwrap_or(&prefix);
    let is_http10 = parts.version == Version::HTTP_10;
    match enforce_surface_waf(state, ctx, parts.method.as_str(), &parts.uri, &parts.headers, Some(inspected), is_http10) {
        Ok(logged) => { if logged { parts.extensions.insert(WafBehaviorLogged); } }
        Err((mode, resp)) => { count_waf_decision(state, mode); return Err(resp); }
    }

    prefix.shrink_to_fit();
    parts.extensions.insert(ReadAhead(prefix.len()));
    let body = if eof {
        Body::from(prefix)
    } else {
        let head = Bytes::from(prefix);
        Body::from_stream(futures_util::stream::once(async move { Ok::<Bytes, axum::Error>(head) }).chain(stream))
    };
    Ok(Request::from_parts(parts, body))
}

fn enforce_surface_waf(
    state: &HttpState, ctx: &RequestContext, method: &str, uri: &Uri, headers: &HeaderMap,
    body: Option<&[u8]>, is_http10: bool,
) -> Result<bool, (WafMode, Response)> {
    let policy = state.policy();
    let raw_path = uri.path();
    let Some(finding) = detect_waf_finding(state, &policy, ctx, method, raw_path, uri.query(), headers, body, is_http10, &Counted::default()) else {
        return Ok(false);
    };
    let mode = apply_waf_finding(state, &policy, ctx, raw_path, finding);
    let status = match mode { WafMode::Detect | WafMode::Tarpit => 200, WafMode::Block => 403 };
    crate::behavior_hook::maybe_emit_waf(state, ctx, haldir_core::BehaviorSurface::Inline, method, raw_path, uri.query(), headers, now_unix_ms(), finding.kind, mode, Some(status));
    match mode {
        WafMode::Detect => Ok(true),
        WafMode::Tarpit => Err((mode, serve_waf_tarpit(state, ctx, method, raw_path, headers))),
        WafMode::Block => Err((mode, drop_close_response())),
    }
}

/// Reads up to `limit` bytes to inspect. A body that takes longer than `timeout` is refused, or, when
/// the WAF only observes, inspected as far as it arrived and passed on. The `place` hears of each part: whoever goes on
/// does not make way.
async fn peek_body_prefix(
    body: Body, place: &Place, mut reads: Reads, limit: usize, timeout: Duration, observe_only: bool,
) -> Result<(Vec<u8>, BodyDataStream, bool), Response> {
    let mut stream = body.into_data_stream();
    let mut prefix = Vec::new();
    let mut eof = false;
    let deadline = tokio::time::Instant::now() + timeout;
    while prefix.len() < limit {
        match tokio::time::timeout_at(deadline, stream.next()).await {
            Ok(Some(Ok(chunk))) => {
                prefix.extend_from_slice(&chunk);
                place.client_moved(chunk.len());
                place.wait_for_client();
                if !reads.goes_on(&chunk) { break; }
            }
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
    if !policy.waf.enabled || policy.is_allowlisted(ctx.client_ip) {
        return None;
    }
    let now_ms = now_unix_ms();
    with_readable_pairs(headers, |pairs| {
        detect_waf_finding_pairs(state, policy, ctx, method, path, query, pairs, body, is_http10, counted, now_ms)
    })
}

#[allow(clippy::too_many_arguments)]
fn detect_waf_finding_pairs(
    state: &HttpState, policy: &HaldirConfig, ctx: &RequestContext, method: &str, path: &str,
    query: Option<&str>, pairs: &[(&str, &str)], body: Option<&[u8]>, is_http10: bool, counted: &Counted,
    now_ms: u64,
) -> Option<WafFinding> {
    if !policy.waf.enabled || is_path_excluded(path, &policy.waf.exclude_paths) {
        return None;
    }
    // Behind a trusted proxy this is the version of the proxy's own request, not the visitor's.
    let is_http10 = is_http10 && !ctx.effective_peer_trusted;
    let joined_cookie = joined_cookie_pairs(pairs);
    let (mut stack_hdrs, mut stack_len, mut overflow) = ([("", ""); 16], 0usize, Vec::new());
    if !counted.headers.replace(true) {
        let iter = pairs.iter().copied().filter(|(name, _)| is_waf_header_str(name))
            .chain(joined_cookie.as_deref().map(|val| ("cookie", val)));
        for pair in iter {
            if !overflow.is_empty() { overflow.push(pair); }
            else if let Some(slot) = stack_hdrs.get_mut(stack_len) { *slot = pair; stack_len += 1; }
            else { overflow.extend_from_slice(&stack_hdrs); overflow.push(pair); }
        }
    }
    let hdr_slice: &mut [(&str, &str)] = if !overflow.is_empty() { &mut overflow } else { stack_hdrs.get_mut(..stack_len).unwrap_or(&mut []) };
    let inspect = |hdrs: &[(&str, &str)]| {
        inspect_request_checked(&policy.waf, &WafRequestView { method, path, query, headers: hdrs, body, is_http10 })
    };
    if let Some(finding) = inspect(hdr_slice) { return Some(finding); }
    // The body is read by its first type. Some backends go by the last one (WSGI), so it is read by that as well.
    if body.is_some() && pairs.iter().filter(|(n, _)| *n == "content-type").nth(1).is_some() {
        hdr_slice.reverse();
        if let Some(finding) = inspect(hdr_slice) { return Some(finding); }
    }
    if let Some(finding) = check_login_submission(state, policy, ctx, method, path, &counted.login) { return Some(finding); }
    if policy.waf.script_probe_threshold > 0 {
        // Searched only for a script: 60 KB of cookies take 1.7 ms.
        let wp_cookie = || {
            pairs.iter().filter(|(n, _)| *n == "cookie").map(|(_, v)| *v).find(|v| {
                v.as_bytes().windows(20).any(|w| w.eq_ignore_ascii_case(b"wordpress_logged_in_"))
            })
        };
        let is_secret_file = is_suspicious_secret_path(path);
        let slot = if is_secret_file {
            Some(script_probe_path_hash(path))
        } else {
            script_probe_slot(path, None).and_then(|_| script_probe_slot(path, wp_cookie()))
        };
        if let Some(slot) = slot {
            let exceeded = state.waf_script_probe_guard.check_and_record(
                client_net(policy, ctx.client_ip),
                slot,
                now_ms,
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
        let exceeded = state.waf_rate_guard.check_and_record(
            client_net(policy, ctx.client_ip), now_ms, policy.waf.rate_limit_rpm,
        );
        if exceeded {
            return Some(WafFinding {
                kind: WafFindingKind::AdaptiveRateLimit, fingerprint: RATE_FINGERPRINT, location: "rate_guard",
            });
        }
    }
    None
}
