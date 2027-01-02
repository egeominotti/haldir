//! Zero-alloc non-blocking hot-path hooks extracting proxy-invariant Sentinel event frames.

use std::net::IpAddr;

use axum::http::header::COOKIE;
use axum::http::{HeaderMap, Method, Uri};
use haldir_core::{
    RawRequestView, SentinelEventFrame, apply_response_status_flags, canonical_ip,
    extract_static_features,
};

use crate::header_text::header_text;
use crate::persist::now_unix_ms;
use crate::sentinel_client::SentinelHandle;
use crate::state::{HttpConfigSnapshot, HttpState, RequestContext};

const STACK_HEADER_CAP: usize = 64;

/// Emits a non-blocking Sentinel event on a clean `/_haldir/check` allow when enabled.
#[allow(clippy::too_many_arguments)]
pub(crate) fn maybe_emit_check(
    snap: &HttpConfigSnapshot,
    sentinel: Option<&SentinelHandle>,
    ctx: &RequestContext,
    method: &str,
    raw_path: &str,
    query: Option<&str>,
    headers: &HeaderMap,
    now_ms: u64,
    allowlisted: bool,
) {
    let Some(handle) = sentinel else {
        return;
    };
    if !snap.policy.sentinel.enabled || allowlisted {
        return;
    }
    let host = if ctx.trusted_peer {
        headers
            .get_all("x-forwarded-host")
            .iter()
            .next_back()
            .and_then(|v| v.to_str().ok())
            .or_else(|| headers.get("host").and_then(|v| v.to_str().ok()))
    } else {
        headers.get("host").and_then(|v| v.to_str().ok())
    };
    let allowed_origin = (!snap.policy.http.allowed_origin.is_empty())
        .then_some(snap.policy.http.allowed_origin.as_str());
    emit_with_headers(handle, ctx, method, raw_path, query, host, allowed_origin, headers, now_ms);
}

/// Emits a non-blocking Sentinel event on a clean inline reverse-proxy allow when enabled.
pub(crate) fn maybe_emit_inline(
    state: &HttpState,
    ctx: &RequestContext,
    method: &Method,
    uri: &Uri,
    headers: &HeaderMap,
) {
    let frame = build_inline_frame(state, ctx, method, uri, headers);
    emit_inline_frame(state, frame, None);
}

/// Captures a proxy-invariant Sentinel frame before upstream headers are mutated.
pub(crate) fn build_inline_frame(
    state: &HttpState,
    ctx: &RequestContext,
    method: &Method,
    uri: &Uri,
    headers: &HeaderMap,
) -> Option<SentinelEventFrame> {
    state.sentinel.as_ref()?;
    let snap = state.snapshot();
    if !snap.policy.sentinel.enabled || snap.policy.is_allowlisted(ctx.client_ip) {
        return None;
    }
    let host = headers
        .get("host")
        .and_then(|v| v.to_str().ok())
        .or_else(|| {
            ctx.effective_peer_trusted
                .then(|| {
                    headers
                        .get_all("x-forwarded-host")
                        .iter()
                        .next_back()
                        .and_then(|v| v.to_str().ok())
                })
                .flatten()
        })
        // HTTP/2 has no `Host` field. Last, because behind a proxy this can be Haldir's own address.
        .or_else(|| uri.authority().map(|authority| authority.as_str()));
    let allowed_origin = (!snap.policy.http.allowed_origin.is_empty())
        .then_some(snap.policy.http.allowed_origin.as_str());
    Some(build_frame_with_headers(
        ctx,
        method.as_str(),
        uri.path(),
        uri.query(),
        host,
        allowed_origin,
        headers,
        now_unix_ms(),
    ))
}

/// Emits a previously built inline frame, optionally attaching post-response status flags.
pub(crate) fn emit_inline_frame(
    state: &HttpState,
    frame: Option<SentinelEventFrame>,
    status: Option<u16>,
) {
    let (Some(handle), Some(mut frame)) = (state.sentinel.as_ref(), frame) else {
        return;
    };
    if let Some(code) = status {
        apply_response_status_flags(&mut frame, code);
    }
    let _ = handle.try_emit(frame);
}

/// Emits a verified `@haldir/beacon` frame with browser telemetry bits (`8..=15`) into Sentinel.
pub(crate) fn maybe_emit_beacon(
    state: &HttpState,
    ctx: &RequestContext,
    path: &str,
    headers: &HeaderMap,
    now_ms: u64,
    beacon_flags: u32,
) {
    let Some(handle) = state.sentinel.as_ref() else { return; };
    let snap = state.snapshot();
    if !snap.policy.sentinel.enabled || snap.policy.is_allowlisted(ctx.client_ip) {
        return;
    }
    let host = headers.get("host").and_then(|v| v.to_str().ok());
    let allowed_origin = (!snap.policy.http.allowed_origin.is_empty())
        .then_some(snap.policy.http.allowed_origin.as_str());
    let mut frame = build_frame_with_headers(ctx, "POST", path, None, host, allowed_origin, headers, now_ms);
    frame.flags |= beacon_flags;
    let _ = handle.try_emit(frame);
}

#[allow(clippy::too_many_arguments)]
fn emit_with_headers(
    handle: &SentinelHandle,
    ctx: &RequestContext,
    method: &str,
    path: &str,
    query: Option<&str>,
    host: Option<&str>,
    allowed_origin: Option<&str>,
    headers: &HeaderMap,
    now_ms: u64,
) {
    let frame = build_frame_with_headers(ctx, method, path, query, host, allowed_origin, headers, now_ms);
    let _ = handle.try_emit(frame);
}

#[allow(clippy::too_many_arguments)]
fn build_frame_with_headers(
    ctx: &RequestContext,
    method: &str,
    path: &str,
    query: Option<&str>,
    host: Option<&str>,
    allowed_origin: Option<&str>,
    headers: &HeaderMap,
    now_ms: u64,
) -> SentinelEventFrame {
    let mut stack = [("", ""); STACK_HEADER_CAP];
    let mut stack_len = 0usize;
    let mut overflow: Option<Vec<(&str, &str)>> = None;
    let mut cookie_seen = false;
    for (name, val) in headers.iter() {
        // HTTP/2 clients split cookies into several fields; the training logs hold them as one header.
        if *name == COOKIE && std::mem::replace(&mut cookie_seen, true) {
            continue;
        }
        let pair = (name.as_str(), header_text(val).unwrap_or("?"));
        if let Some(vec) = overflow.as_mut() {
            vec.push(pair);
        } else if let Some(slot) = stack.get_mut(stack_len) {
            *slot = pair;
            stack_len += 1;
        } else {
            let mut vec = Vec::with_capacity(headers.len());
            vec.extend_from_slice(&stack);
            vec.push(pair);
            overflow = Some(vec);
        }
    }
    let slice = overflow
        .as_deref()
        .unwrap_or_else(|| stack.get(..stack_len).unwrap_or(&[]));
    let view = RawRequestView {
        method,
        path,
        query,
        host,
        allowed_origin,
        headers: slice,
    };
    let extracted = extract_static_features(&view);
    let actor_ip = match canonical_ip(ctx.client_ip) {
        IpAddr::V4(v4) => v4.to_ipv6_mapped().octets(),
        IpAddr::V6(v6) => v6.octets(),
    };
    SentinelEventFrame {
        ts_ms: now_ms,
        actor_ip,
        session_fp: ctx.fingerprint.unwrap_or([0u8; 16]),
        path_hash: extracted.path_hash,
        ua_hash: extracted.ua_hash,
        static_features: extracted.static_features,
        flags: extracted.canonical_flags,
    }
}
