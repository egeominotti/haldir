//! Zero-alloc non-blocking hot-path hooks extracting proxy-invariant Sentinel event frames.

use std::net::IpAddr;

use axum::http::{HeaderMap, Method, Uri};
use haldir_core::{
    RawRequestView, SentinelEventFrame, canonical_ip, extract_static_features,
};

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
    let Some(handle) = state.sentinel.as_ref() else {
        return;
    };
    let snap = state.snapshot();
    if !snap.policy.sentinel.enabled || snap.policy.is_allowlisted(ctx.client_ip) {
        return;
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
        });
    let allowed_origin = (!snap.policy.http.allowed_origin.is_empty())
        .then_some(snap.policy.http.allowed_origin.as_str());
    emit_with_headers(
        handle,
        ctx,
        method.as_str(),
        uri.path(),
        uri.query(),
        host,
        allowed_origin,
        headers,
        now_unix_ms(),
    );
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
    let mut stack = [("", ""); STACK_HEADER_CAP];
    let mut stack_len = 0usize;
    let mut overflow: Option<Vec<(&str, &str)>> = None;
    for (name, val) in headers.iter() {
        let Ok(val_str) = val.to_str() else {
            continue;
        };
        let pair = (name.as_str(), val_str);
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
    let frame = SentinelEventFrame {
        ts_ms: now_ms,
        actor_ip,
        session_fp: ctx.fingerprint.unwrap_or([0u8; 16]),
        path_hash: extracted.path_hash,
        ua_hash: extracted.ua_hash,
        static_features: extracted.static_features,
        flags: extracted.canonical_flags,
    };
    let _ = handle.try_emit(frame);
}
