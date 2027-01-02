//! Zero-overhead hot-path hooks building [`BehaviorRawEvent`]s across HTTP surfaces.

use std::borrow::Cow;
use std::net::IpAddr;

use axum::http::header::COOKIE;
use axum::http::{HeaderMap, Method, Uri};
use haldir_core::{
    BehaviorReaction, BehaviorSurface, RawRequestView, SentinelVerdictFrame, SinkSubmissionKind,
    WafFindingKind, WafMode, canonical_ip, extract_static_features, status_flags_for_http_code,
};

use crate::audit_log::audit_method;
use crate::behavior_log::BehaviorRawEvent;
use crate::context::{compute_http_fingerprint_lazy, effective_ja4};
use crate::header_text::header_text;
use crate::persist::now_unix_ms;
use crate::state::{HttpConfigSnapshot, HttpState, RequestContext};

const STACK_HEADER_CAP: usize = 64;

/// Builds a [`BehaviorRawEvent`] from raw request headers (before upstream header mutation).
#[allow(clippy::too_many_arguments)]
pub(crate) fn build_event_from_headers(
    snap: &HttpConfigSnapshot, ctx: &RequestContext, surface: BehaviorSurface, method: &str,
    path: &str, query: Option<&str>, headers: &HeaderMap, now_ms: u64,
    submission: SinkSubmissionKind, reaction: BehaviorReaction, reason: Cow<'static, str>,
    bait_injected: bool, sink_stage: Option<&'static str>, status_code: Option<u16>,
) -> BehaviorRawEvent {
    let mut stack = [("", ""); STACK_HEADER_CAP];
    let mut stack_len = 0usize;
    let mut overflow: Option<Vec<(&str, &str)>> = None;
    let mut cookie_seen = false;
    for (name, val) in headers.iter() {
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
    let host = resolve_host(ctx, headers);
    let allowed_origin = (!snap.policy.http.allowed_origin.is_empty())
        .then_some(snap.policy.http.allowed_origin.as_str());
    let mut extracted = extract_static_features(&RawRequestView {
        method,
        path,
        query,
        host,
        allowed_origin,
        headers: slice,
    });
    if let Some(code) = status_code {
        let bits = status_flags_for_http_code(code);
        if bits != 0 {
            extracted.canonical_flags |= bits;
            extracted.static_features[23] = (extracted.canonical_flags as i32).clamp(-4096, 4096) as i16;
        }
    }
    BehaviorRawEvent {
        ts_ms: now_ms,
        actor_ip: canonical_ip_16(ctx.client_ip),
        session_fp: resolve_session_fp(snap, ctx, headers),
        surface,
        method: audit_method(method),
        path_hash: extracted.path_hash,
        ua_hash: extracted.ua_hash,
        static_features: extracted.static_features,
        flags: extracted.canonical_flags,
        ja4: resolve_ja4_bytes(ctx, headers),
        submission,
        reaction,
        reason,
        bait_injected,
        sink_stage,
        status_code,
        shadow_mode: snap.policy.shadow_mode,
        sentinel_conf_q16: None,
        sentinel_anom_q16: None,
    }
}

/// Emits one behavioral KV event when `observability.behavior_kv_path` is enabled.
#[allow(clippy::too_many_arguments)]
pub(crate) fn maybe_emit(
    state: &HttpState, ctx: &RequestContext, surface: BehaviorSurface, method: &str,
    path: &str, query: Option<&str>, headers: &HeaderMap, now_ms: u64,
    submission: SinkSubmissionKind, reaction: BehaviorReaction, reason: impl Into<Cow<'static, str>>,
    bait_injected: bool, sink_stage: Option<&'static str>, status_code: Option<u16>,
) {
    let Some(handle) = state.behavior_log.as_ref() else { return; };
    let snap = state.snapshot();
    let ev = build_event_from_headers(
        &snap, ctx, surface, method, path, query, headers, now_ms,
        submission, reaction, reason.into(), bait_injected, sink_stage, status_code,
    );
    let _ = handle.try_emit(ev, snap.policy.observability.behavior_kv_allow_sample_bps);
}

/// Captures a pre-mutation inline request event before upstream headers are rewritten.
pub(crate) fn build_inline_allow_event(
    state: &HttpState, ctx: &RequestContext, method: &Method, uri: &Uri, headers: &HeaderMap,
    bait_injected: bool,
) -> Option<BehaviorRawEvent> {
    state.behavior_log.as_ref()?;
    let snap = state.snapshot();
    let rx = if bait_injected { BehaviorReaction::AllowBait } else { BehaviorReaction::Allow };
    Some(build_event_from_headers(
        &snap, ctx, BehaviorSurface::Inline, method.as_str(), uri.path(), uri.query(), headers,
        now_unix_ms(), SinkSubmissionKind::None, rx, Cow::Borrowed("clean"), bait_injected, None, None,
    ))
}

/// Finalizes and emits a pre-built inline allow event once the upstream HTTP status is known.
pub(crate) fn emit_inline_allow_event(state: &HttpState, event: Option<BehaviorRawEvent>, status: u16) {
    let (Some(handle), Some(mut ev)) = (state.behavior_log.as_ref(), event) else { return; };
    ev.status_code = Some(status);
    let bits = status_flags_for_http_code(status);
    if bits != 0 {
        ev.flags |= bits;
        ev.static_features[23] = (ev.flags as i32).clamp(-4096, 4096) as i16;
    }
    let _ = handle.try_emit(ev, state.snapshot().policy.observability.behavior_kv_allow_sample_bps);
}

/// Emits a zero-rule WAF behavioral KV turn (`waf_detect`, `waf_tarpit`, `waf_block`).
#[allow(clippy::too_many_arguments)]
pub(crate) fn maybe_emit_waf(
    state: &HttpState, ctx: &RequestContext, surface: BehaviorSurface, method: &str,
    path: &str, query: Option<&str>, headers: &HeaderMap, now_ms: u64,
    kind: WafFindingKind, mode: WafMode, status_code: Option<u16>,
) {
    let reaction = match mode {
        WafMode::Detect => BehaviorReaction::WafDetect,
        WafMode::Tarpit => BehaviorReaction::WafTarpit,
        WafMode::Block => BehaviorReaction::WafBlock,
    };
    maybe_emit(
        state, ctx, surface, method, path, query, headers, now_ms, SinkSubmissionKind::None,
        reaction, format!("waf:{}", kind.as_str()), false, None, status_code,
    );
}

/// Emits an accepted Edge Sentinel verdict into the behavioral KV stream (closed loop).
pub(crate) fn maybe_emit_sentinel_verdict(
    state: &HttpState,
    verdict: &SentinelVerdictFrame,
    enforced: bool,
    shadow_mode: bool,
    now_ms: u64,
) {
    let Some(handle) = state.behavior_log.as_ref() else {
        return;
    };
    let reaction = if enforced {
        BehaviorReaction::SentinelTarpit
    } else {
        BehaviorReaction::SentinelShadow
    };
    let ev = BehaviorRawEvent {
        ts_ms: now_ms,
        actor_ip: verdict.actor_ip,
        session_fp: verdict.session_fp,
        surface: BehaviorSurface::Sentinel,
        method: "OTHER",
        path_hash: 0,
        ua_hash: 0,
        static_features: [0; 24],
        flags: 0,
        ja4: None,
        submission: SinkSubmissionKind::None,
        reaction,
        reason: Cow::Owned(format!("sentinel:{}", verdict.predicted_class.as_str())),
        bait_injected: false,
        sink_stage: None,
        status_code: None,
        shadow_mode,
        sentinel_conf_q16: Some(verdict.confidence_q16),
        sentinel_anom_q16: Some(verdict.anomaly_mse_q16),
    };
    let _ = handle.try_emit(ev, 10_000);
}

/// Emits a verified `@haldir/beacon` telemetry turn into `behavior.kv.gz` with bits `8..=15` set.
#[allow(clippy::too_many_arguments)]
pub(crate) fn maybe_emit_beacon(
    state: &HttpState, ctx: &RequestContext, surface: BehaviorSurface, path: &str,
    headers: &HeaderMap, now_ms: u64, beacon_flags: u32, reaction: BehaviorReaction,
    reason: &'static str,
) {
    let Some(handle) = state.behavior_log.as_ref() else { return; };
    let snap = state.snapshot();
    let mut ev = build_event_from_headers(
        &snap, ctx, surface, "POST", path, None, headers, now_ms,
        SinkSubmissionKind::None, reaction, Cow::Borrowed(reason), false, None, Some(204),
    );
    ev.flags |= beacon_flags;
    let _ = handle.try_emit(ev, 10_000);
}

/// Emits a banned `/_haldir/check` decision without duplicating proxy URI resolution at the call site.
#[allow(clippy::too_many_arguments)]
pub(crate) fn maybe_emit_check_banned(
    state: &HttpState, ctx: &RequestContext, suffix_uri: Option<&str>, method: &Method, uri: &Uri,
    headers: &HeaderMap, other_uri: Option<&axum::http::HeaderValue>, now_ms: u64,
    reaction: BehaviorReaction, reason: &'static str, status_code: u16,
) {
    if state.behavior_log.is_none() || other_uri.is_some() { return; }
    let raw_uri = crate::proxy_headers::select_check_raw_uri(suffix_uri, ctx.trusted_peer, uri, headers, other_uri);
    let (path, query) = crate::context::split_uri_path_query(&raw_uri);
    let check_method = crate::proxy_headers::select_check_method(ctx.trusted_peer, method, headers);
    maybe_emit(
        state, ctx, BehaviorSurface::Check, check_method, path, query, headers, now_ms,
        SinkSubmissionKind::None, reaction, reason, false, None, Some(status_code),
    );
}

fn resolve_host<'a>(ctx: &RequestContext, headers: &'a HeaderMap) -> Option<&'a str> {
    if ctx.trusted_peer {
        headers
            .get_all("x-forwarded-host")
            .iter()
            .next_back()
            .and_then(|v| v.to_str().ok())
            .or_else(|| headers.get("host").and_then(|v| v.to_str().ok()))
    } else {
        headers.get("host").and_then(|v| v.to_str().ok())
    }
}

fn canonical_ip_16(ip: IpAddr) -> [u8; 16] {
    match canonical_ip(ip) {
        IpAddr::V4(v4) => v4.to_ipv6_mapped().octets(),
        IpAddr::V6(v6) => v6.octets(),
    }
}

fn resolve_session_fp(snap: &HttpConfigSnapshot, ctx: &RequestContext, headers: &HeaderMap) -> [u8; 16] {
    if let Some(fp) = ctx.fingerprint {
        return fp;
    }
    if snap.policy.nat_safe_inline_blocking {
        compute_http_fingerprint_lazy(ctx.effective_peer_trusted, ctx.tls_ja4.as_ref(), "", headers)
    } else {
        [0u8; 16]
    }
}

fn resolve_ja4_bytes(ctx: &RequestContext, headers: &HeaderMap) -> Option<[u8; 36]> {
    effective_ja4(ctx.effective_peer_trusted, ctx.tls_ja4.as_ref(), headers)
        .and_then(|s| s.as_bytes().try_into().ok())
}
