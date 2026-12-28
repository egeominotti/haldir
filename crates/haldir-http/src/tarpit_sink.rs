use std::convert::Infallible;
use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;

use axum::body::{Body, Bytes};
use axum::extract::State;
use axum::http::header::{ACCEPT, RANGE, USER_AGENT};
use axum::http::{HeaderMap, HeaderName, Method, Request, StatusCode, Uri};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use haldir_core::{
    TarpitSinkMode, derive_sink_actor_id, evaluate_tarpit_sink, normalize_path,
    validate_ja4_trusted,
};
use haldir_enforce::BanVerdict;
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;

use crate::context::{
    extract_all_credential_hashes, resolve_fingerprint_hex, resolve_request_context,
};
use crate::http_guards::{bad_request_close_response, drop_close_response, has_malicious_hop_by_hop_connection};
use crate::internal_api_bait::maybe_handle_wp_users_decoy;
use crate::persist::now_unix_ms;
use crate::standalone::maybe_render_tarpitted_exploit_decoy;
use crate::state::{HttpState, PeerInfo, RequestContext};
use crate::stream_end::{StreamEnd, end_soon};
use crate::tarpit_sink_parse::ParsedSubmission;
use crate::tarpit_stream::{
    apply_tarpit_headers, jittered_chunk_delay, read_body_for_trap, serve_tarpit_immediate, serve_tarpit_node,
    tarpit_shed_response,
};

pub(crate) const MAX_SINK_BODY_BYTES: usize = 4_096;
const STREAM_CHUNK_BYTES: usize = 64;

/// Pre-routing standalone interceptor routing `BanVerdict::Tarpit` requests into the
/// Cognitive Goal-Sink BEFORE Axum route/method matching (preventing `405` on `POST /`).
pub(crate) async fn tarpit_sink_standalone_middleware(
    State(state): State<HttpState>,
    req: Request<Body>,
    next: Next,
) -> Response {
    let path = req.uri().path();
    if matches!(path, "/mcp" | "/sse" | "/messages" | "/_internal/verify")
        || state.policy().http.tarpit_sink == TarpitSinkMode::Off
    {
        return next.run(req).await;
    }
    if has_malicious_hop_by_hop_connection(req.headers()) {
        return bad_request_close_response("invalid connection header");
    }
    let peer = req.extensions().get::<PeerInfo>().copied().unwrap_or(PeerInfo {
        tcp_peer: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        proxy_v2_ip: None,
    });
    let ctx = resolve_request_context(peer, req.method().as_str(), req.headers(), &state);
    match state.ban_table.check_with_credentials_fn(
        &ctx.actor_key,
        || extract_all_credential_hashes(req.headers()),
        now_unix_ms(),
    ) {
        BanVerdict::Allow => next.run(req).await,
        BanVerdict::Drop => drop_close_response(),
        BanVerdict::Tarpit => {
            if matches!(*req.method(), Method::GET | Method::HEAD) {
                if let Some(resp) = maybe_handle_wp_users_decoy(
                    &state, &ctx, req.method().as_str(), req.uri(), req.headers(),
                ) {
                    return resp;
                }
                if let Some(resp) =
                    maybe_render_tarpitted_exploit_decoy(&state, &ctx, req.uri(), req.headers())
                {
                    return resp;
                }
            }
            if *req.method() == Method::POST {
                let (parts, body) = req.into_parts();
                let bytes = match read_sink_post_body(&state, &parts.method, body).await {
                    Ok(b) => b,
                    Err(resp) => return resp,
                };
                serve_tarpit_sink_for_method(&state, &ctx, "POST", &parts.uri, &parts.headers, &bytes, false)
            } else {
                serve_tarpit_sink_for_method(
                    &state, &ctx, req.method().as_str(), req.uri(), req.headers(), &[], false,
                )
            }
        }
    }
}

/// Reads up to `MAX_SINK_BODY_BYTES` for `POST` requests when `http.tarpit_sink != Off`,
/// returning empty bytes for non-`POST` methods or when `http.tarpit_sink == Off`.
pub(crate) async fn read_sink_post_body(
    state: &HttpState, method: &Method, body: Body,
) -> Result<Bytes, Response> {
    if *method != Method::POST || state.policy().http.tarpit_sink == TarpitSinkMode::Off {
        return Ok(Bytes::new());
    }
    read_body_for_trap(state, body, MAX_SINK_BODY_BYTES).await
}

/// Captures inbound `Accept`, `User-Agent`, and trusted `X-JA4` before header rewriting when
/// DLP or inline 404-probe tarpits may emit a `SinkToken` on the response path, and `Range` for DLP.
pub(crate) fn capture_inbound_sink_headers(
    state: &HttpState, ctx: &RequestContext, headers: &HeaderMap,
) -> HeaderMap {
    let policy = state.policy();
    let mut out = HeaderMap::new();
    // Response DLP has to know whether the client asked for a part of the response.
    if policy.waf.response_dlp_enabled && let Some(v) = headers.get(RANGE) { out.insert(RANGE, v.clone()); }
    let needed = policy.http.tarpit_sink != TarpitSinkMode::Off
        && (policy.waf.response_dlp_enabled || (policy.waf.enabled && policy.waf.script_probe_threshold > 0));
    if !needed { return out; }
    if let Some(v) = headers.get(ACCEPT) { out.insert(ACCEPT, v.clone()); }
    if let Some(v) = headers.get(USER_AGENT) { out.insert(USER_AGENT, v.clone()); }
    if ctx.effective_peer_trusted && let Some(v) = headers.get_all("x-ja4").iter().next_back() {
        out.insert(HeaderName::from_static("x-ja4"), v.clone());
    }
    out
}

/// Reads up to `MAX_SINK_BODY_BYTES` for inline `POST` requests already in `BanVerdict::Tarpit`
/// when `http.tarpit_sink != Off`, then delegates to [`serve_tarpit_sink_for_method`].
pub(crate) async fn serve_tarpit_sink_from_inline(
    state: &HttpState,
    ctx: &RequestContext,
    req: Request<Body>,
    read_body: bool,
) -> Response {
    if read_body && *req.method() == Method::POST && state.policy().http.tarpit_sink != TarpitSinkMode::Off {
        let (parts, body) = req.into_parts();
        let bytes = match read_sink_post_body(state, &parts.method, body).await {
            Ok(b) => b,
            Err(resp) => return resp,
        };
        return serve_tarpit_sink_for_method(state, ctx, "POST", &parts.uri, &parts.headers, &bytes, false);
    }
    serve_tarpit_sink_for_method(
        state, ctx, req.method().as_str(), req.uri(), req.headers(), &[], false,
    )
}

/// Serves the stateless Cognitive Goal-Sink when `http.tarpit_sink != Off`, or falls back
/// to the legacy deterministic cognitive maze when `http.tarpit_sink == Off`.
pub(crate) fn serve_tarpit_sink_or_maze(
    state: &HttpState,
    ctx: &RequestContext,
    uri: &Uri,
    headers: &HeaderMap,
    body_bytes: &[u8],
    immediate: bool,
) -> Response {
    let method = if body_bytes.is_empty() { "GET" } else { "POST" };
    serve_tarpit_sink_for_method(state, ctx, method, uri, headers, body_bytes, immediate)
}

fn serve_tarpit_sink_for_method(
    state: &HttpState,
    ctx: &RequestContext,
    method: &str,
    uri: &Uri,
    headers: &HeaderMap,
    body_bytes: &[u8],
    immediate: bool,
) -> Response {
    let policy = state.policy();
    let mode = policy.http.tarpit_sink;
    let accept_json = accepts_json(headers);
    let Ok(canonical) = normalize_path(uri.path()).or_else(|_| normalize_path("/")) else {
        return drop_close_response();
    };
    if mode == TarpitSinkMode::Off {
        let sid = resolve_fingerprint_hex(ctx, method, headers);
        return if immediate {
            serve_tarpit_immediate(state, &sid, &canonical, accept_json)
        } else {
            serve_tarpit_node(state, &sid, &canonical, accept_json)
        };
    }

    let Ok(permit) = state.tarpit_permits.clone().try_acquire_owned() else {
        metrics::counter!("haldir_tarpit_shed_total").increment(1);
        return tarpit_shed_response();
    };

    let ua = headers.get(USER_AGENT).and_then(|v| v.to_str().ok());
    let trusted_ja4 = if ctx.effective_peer_trusted {
        headers
            .get_all("x-ja4")
            .iter()
            .next_back()
            .and_then(|v| v.to_str().ok())
            .and_then(validate_ja4_trusted)
    } else {
        None
    };
    let actor = derive_sink_actor_id(ctx.client_ip, ua, trusted_ja4);
    let parsed = ParsedSubmission::from_request(uri.query(), headers, body_bytes);
    let tarpit = state.tarpit();
    let camouflage = tarpit.camouflage();
    let is_camouflaged = camouflage.is_some();
    let server_header = camouflage.and_then(|c| c.server_header.as_deref());
    let Some(render) = evaluate_tarpit_sink(
        mode, &state.node_secret, actor, &canonical, &policy.http.allowed_origin,
        policy.http.maze_template, camouflage, accept_json, &parsed.as_submission(),
    ) else {
        drop(permit);
        let sid = resolve_fingerprint_hex(ctx, method, headers);
        return serve_tarpit_node(state, &sid, &canonical, accept_json);
    };

    metrics::counter!(
        "haldir_tarpit_sink_steps_total",
        "mode" => mode.as_str(),
        "stage" => render.stage_label
    )
    .increment(1);
    if render.overthink_solved {
        metrics::counter!("haldir_tarpit_sink_overthink_solved_total").increment(1);
    }
    if render.invalid_token {
        metrics::counter!("haldir_tarpit_sink_invalid_tokens_total").increment(1);
    }

    let text = render.body.as_str();
    let max_bytes = policy.http.tarpit_max_body_bytes;
    let capped_len = text.floor_char_boundary(text.len().min(max_bytes));
    let payload_bytes = Bytes::copy_from_slice(text.as_bytes().get(..capped_len).unwrap_or_default());

    let mut resp = if immediate || state.tarpit_chunk_delay.is_zero() {
        drop(permit);
        (StatusCode::OK, payload_bytes).into_response()
    } else {
        let actor_hex = format!("{:016x}", u64::from_le_bytes(actor.0));
        let path_owned = canonical.as_str().to_owned();
        let idle = Duration::from_secs(policy.http.tarpit_idle_timeout_secs);
        let body = stream_sink_bytes(
            payload_bytes, permit, state.tarpit_chunk_delay, state.tarpit_max_chunks, idle,
            actor_hex, path_owned,
        );
        let mut r = Response::new(body);
        *r.status_mut() = StatusCode::OK;
        r
    };
    apply_tarpit_headers(resp.headers_mut(), render.content_type, &policy, is_camouflaged, server_header);
    resp
}

fn stream_sink_bytes(
    body_bytes: Bytes,
    permit: tokio::sync::OwnedSemaphorePermit,
    chunk_delay: Duration,
    max_chunks: usize,
    idle_deadline: Duration,
    actor_hex: String,
    path_owned: String,
) -> Body {
    let ((tx, rx), end) = (mpsc::channel::<Result<Bytes, Infallible>>(4), StreamEnd::of_this_request());
    tokio::spawn(async move {
        let _permit = permit;
        let _ = tokio::time::timeout(idle_deadline, async move {
            let total = body_bytes.len();
            let chunk_size = STREAM_CHUNK_BYTES.max(total.div_ceil(max_chunks.max(1)));
            let (mut offset, mut idx) = (0usize, 0usize);
            while offset < total {
                if idx > 0 && !chunk_delay.is_zero() {
                    let delay = jittered_chunk_delay(chunk_delay, &actor_hex, &path_owned, idx);
                    tokio::select! {
                        () = tokio::time::sleep(delay) => {}
                        () = tx.closed() => break,
                    }
                }
                let end = offset.saturating_add(chunk_size).min(total);
                if tx.send(Ok(body_bytes.slice(offset..end))).await.is_err() { break; }
                offset = end;
                idx += 1;
            }
        }).await;
        end_soon(end).await;
    });
    Body::from_stream(ReceiverStream::new(rx))
}

fn accepts_json(headers: &HeaderMap) -> bool {
    headers.get(ACCEPT).and_then(|v| v.to_str().ok()).is_some_and(|s| s.contains("application/json"))
}
