use std::collections::HashMap;
use std::convert::Infallible;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::{Body, Bytes};
use axum::http::header::{CACHE_CONTROL, CONTENT_TYPE, RETRY_AFTER, SERVER};
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode};
use axum::response::sse::Event;
use axum::response::{IntoResponse, Response};
use haldir_core::{CanonicalPath, HaldirConfig, MazeTemplate, TarpitSinkMode};
use tokio::sync::{OwnedSemaphorePermit, mpsc};
use tokio_stream::wrappers::ReceiverStream;

use crate::http_guards::{body_read_error_response, read_bounded_body};
use crate::state::HttpState;
use crate::stream_end::{StreamEnd, end_soon};

const CHUNK_SIZE_BYTES: usize = 64;
const HEADER_X_ROBOTS_TAG: HeaderName = HeaderName::from_static("x-robots-tag");
const HEADER_LINK: HeaderName = HeaderName::from_static("link");
const HEADER_X_WP_TOTAL: HeaderName = HeaderName::from_static("x-wp-total");

/// Streams a deterministic passive-only cognitive tarpit response bounded by `tarpit_permits`.
///
/// Immediately sheds with `429 Too Many Requests` when `tarpit_permits` is saturated without
/// touching `inline_proxy_permits`. The permit stays held until the stream finishes or drops.
pub(crate) fn serve_tarpit_node(
    state: &HttpState,
    session_id: &str,
    path: &CanonicalPath,
    accept_json: bool,
) -> Response {
    let Ok(permit) = state.tarpit_permits.clone().try_acquire_owned() else {
        metrics::counter!("haldir_tarpit_shed_total").increment(1);
        return tarpit_shed_response();
    };

    let tarpit = state.tarpit();
    let node = tarpit.generate_http_node(session_id, path, accept_json);
    let camouflage = tarpit.camouflage();
    let is_camouflaged = camouflage.is_some();
    let server_header = camouflage.and_then(|c| c.server_header.as_deref());
    let policy = state.policy();
    let max_bytes = policy.http.tarpit_max_body_bytes;
    let text = node.body.as_str();
    let capped_len = text.floor_char_boundary(text.len().min(max_bytes));
    let fallback_bytes = Bytes::copy_from_slice(text.as_bytes().get(..capped_len).unwrap_or_default());

    let (chunk_delay, max_chunks) = (state.tarpit_chunk_delay, state.tarpit_max_chunks);
    let idle_deadline = Duration::from_secs(policy.http.tarpit_idle_timeout_secs);
    let (session_owned, path_owned) = (session_id.to_owned(), path.as_str().to_owned());
    let (llm_enabled, llm, llm_router, store, allowed_origin) = (
        policy.llm.enabled && policy.http.tarpit_sink == TarpitSinkMode::Off,
        state.llm.clone(),
        Arc::clone(&state.llm_router),
        state.store.clone(),
        policy.http.allowed_origin.clone(),
    );

    let ((tx, rx), end) = (mpsc::channel::<Result<Bytes, Infallible>>(4), StreamEnd::of_this_request());
    tokio::spawn(async move {
        let _permit = permit;
        let _ = tokio::time::timeout(idle_deadline, async move {
            let body_bytes = if let Some((llm_text, _)) = crate::llm_tarpit::maybe_generate_llm_http_body(
                llm, llm_enabled, llm_router, store, &session_owned, &path_owned, accept_json, &allowed_origin,
            ).await {
                let len = llm_text.floor_char_boundary(llm_text.len().min(max_bytes));
                Bytes::copy_from_slice(llm_text.as_bytes().get(..len).unwrap_or_default())
            } else {
                fallback_bytes
            };
            let total_len = body_bytes.len();
            let chunk_size = CHUNK_SIZE_BYTES.max(total_len.div_ceil(max_chunks.max(1)));
            let (mut offset, mut idx) = (0usize, 0usize);
            while offset < total_len {
                if idx > 0 && !chunk_delay.is_zero() {
                    let delay = jittered_chunk_delay(chunk_delay, &session_owned, &path_owned, idx);
                    tokio::select! {
                        () = tokio::time::sleep(delay) => {}
                        () = tx.closed() => break,
                    }
                }
                let end = offset.saturating_add(chunk_size).min(total_len);
                if tx.send(Ok(body_bytes.slice(offset..end))).await.is_err() { break; }
                offset = end;
                idx += 1;
            }
        })
        .await;
        end_soon(end).await;
    });

    let mut resp = Response::new(Body::from_stream(ReceiverStream::new(rx)));
    *resp.status_mut() = StatusCode::OK;
    apply_tarpit_headers(resp.headers_mut(), node.content_type, &policy, is_camouflaged, server_header);
    resp
}

/// Immediately emits a validated passive-only cognitive tarpit HTML/JSON body (without slow-drip)
/// for endpoints that must return a complete response immediately, still bounded by `tarpit_permits`.
pub(crate) fn serve_tarpit_immediate(
    state: &HttpState,
    session_id: &str,
    path: &CanonicalPath,
    accept_json: bool,
) -> Response {
    let Ok(_permit) = state.tarpit_permits.clone().try_acquire_owned() else {
        metrics::counter!("haldir_tarpit_shed_total").increment(1);
        return tarpit_shed_response();
    };

    let tarpit = state.tarpit();
    let node = tarpit.generate_http_node(session_id, path, accept_json);
    let camouflage = tarpit.camouflage();
    let is_camouflaged = camouflage.is_some();
    let server_header = camouflage.and_then(|c| c.server_header.as_deref());
    let policy = state.policy();
    let max_bytes = policy.http.tarpit_max_body_bytes;
    let text = node.body.as_str();
    let capped_len = text.floor_char_boundary(text.len().min(max_bytes));
    let body = text.get(..capped_len).unwrap_or_default().to_owned();
    let mut resp = (StatusCode::OK, body).into_response();
    apply_tarpit_headers(
        resp.headers_mut(),
        node.content_type,
        &policy,
        is_camouflaged,
        server_header,
    );
    resp
}

/// Reads the body of a request that Haldir answers itself. While one waits for its body, all of it is in memory, so only a
/// few may wait: 60 connections of one address took 600 MB. They need no place in the tarpit, as an agent with an open
/// MCP session has one already.
pub(crate) async fn read_body_for_trap(state: &HttpState, body: Body, max_bytes: usize) -> Result<Bytes, Response> {
    let Ok(_permit) = state.trap_bodies.try_acquire() else {
        metrics::counter!("haldir_tarpit_shed_total").increment(1);
        return Err(tarpit_shed_response());
    };
    read_bounded_body(body, max_bytes, state.body_read_timeout).await.map_err(body_read_error_response)
}

/// Returns a `429 Too Many Requests` response when the shared tarpit/SSE bulkhead is full.
pub(crate) fn tarpit_shed_response() -> Response {
    (
        StatusCode::TOO_MANY_REQUESTS,
        [(RETRY_AFTER, HeaderValue::from_static("5"))],
        "rate limit exceeded",
    )
        .into_response()
}

/// RAII drop guard that removes an MCP SSE session sender from `mcp_sessions` immediately
/// when its stream task finishes or drops, without deleting a newer session sharing the same ID.
pub(crate) struct McpSessionCleanup {
    sessions: Arc<Mutex<HashMap<String, mpsc::Sender<String>>>>,
    session_id: String,
    sender: mpsc::WeakSender<String>,
}

impl McpSessionCleanup {
    pub(crate) fn new(
        sessions: Arc<Mutex<HashMap<String, mpsc::Sender<String>>>>,
        session_id: String,
        sender: mpsc::WeakSender<String>,
    ) -> Self {
        Self { sessions, session_id, sender }
    }
}

impl Drop for McpSessionCleanup {
    fn drop(&mut self) {
        let Some(my_tx) = self.sender.upgrade() else {
            return;
        };
        let mut guard = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        if guard
            .get(&self.session_id)
            .is_some_and(|stored| stored.same_channel(&my_tx))
        {
            guard.remove(&self.session_id);
        }
    }
}

/// Bridges an MCP SSE receiver with an owned tarpit permit and idle timeout so stalled or
/// abandoned SSE streams release permits and session slots promptly without hanging.
pub(crate) fn bounded_sse_stream(
    rx: mpsc::Receiver<String>,
    permit: OwnedSemaphorePermit,
    idle_timeout: Duration,
    first_event_kind: Option<&'static str>,
    cleanup: McpSessionCleanup,
) -> ReceiverStream<Result<Event, Infallible>> {
    let ((out_tx, out_rx), end) = (mpsc::channel::<Result<Event, Infallible>>(16), StreamEnd::of_this_request());
    tokio::spawn(async move {
        // Strict LIFO drop order on exit or cancel: `rx` (marks closed) -> `_cleanup` -> `_permit`.
        let _permit = permit;
        let _cleanup = cleanup;
        let mut rx = rx;
        let mut first_kind = first_event_kind;
        loop {
            let recv = tokio::select! {
                () = out_tx.closed() => break,
                res = tokio::time::timeout(idle_timeout, rx.recv()) => res,
            };
            match recv {
                Ok(Some(data)) => {
                    let ev_name = first_kind.take().unwrap_or("message");
                    let send = out_tx.send(Ok(Event::default().event(ev_name).data(data)));
                    // A client that stops reading must not keep the permit for longer than a silent one.
                    if !matches!(tokio::time::timeout(idle_timeout, send).await, Ok(Ok(()))) {
                        break;
                    }
                }
                Ok(None) | Err(_) => break,
            }
        }
        drop((out_tx, rx, _cleanup));
        end_soon(end).await;
    });
    ReceiverStream::new(out_rx)
}

pub(crate) fn apply_tarpit_headers(
    headers: &mut HeaderMap,
    content_type: &'static str,
    policy: &HaldirConfig,
    is_camouflaged: bool,
    server_header: Option<&str>,
) {
    headers.insert(CONTENT_TYPE, HeaderValue::from_static(content_type));
    headers.insert(
        CACHE_CONTROL,
        HeaderValue::from_static("no-cache, must-revalidate"),
    );
    headers.insert(
        HEADER_X_ROBOTS_TAG,
        HeaderValue::from_static("noindex, nofollow"),
    );
    if let Some(raw_server) = server_header
        && let Ok(hv) = HeaderValue::from_str(raw_server)
    {
        headers.insert(SERVER, hv);
    }
    if !is_camouflaged && policy.http.maze_template == MazeTemplate::Wordpress {
        let origin = policy.http.allowed_origin.trim_end_matches('/');
        let link_val = format!("<{origin}/wp-json/>; rel=\"https://api.w.org/\"");
        if let Ok(hv) = HeaderValue::from_str(&link_val) {
            headers.insert(HEADER_LINK, hv);
        }
        headers.insert(HEADER_X_WP_TOTAL, HeaderValue::from_static("42"));
    }
}

pub(crate) fn jittered_chunk_delay(base: Duration, session_id: &str, path: &str, chunk_idx: usize) -> Duration {
    if base.is_zero() {
        return Duration::ZERO;
    }
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"haldir-tarpit-jitter-v2\0");
    hasher.update(session_id.as_bytes());
    hasher.update(b"\0");
    hasher.update(path.as_bytes());
    hasher.update(&(chunk_idx as u64).to_le_bytes());
    let digest = hasher.finalize();
    let bytes = digest.as_bytes();
    let sample = u16::from_le_bytes([bytes[0], bytes[1]]);
    let factor_milli = 350u128 + (u128::from(sample) * 1300) / u128::from(u16::MAX);
    let scaled_nanos = base.as_nanos().saturating_mul(factor_milli) / 1000;
    Duration::from_nanos(u64::try_from(scaled_nanos).unwrap_or(u64::MAX))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jittered_delay_is_deterministic_bounded_and_preserves_zero() {
        assert_eq!(jittered_chunk_delay(Duration::ZERO, "sess-1", "/a", 1), Duration::ZERO);
        let base = Duration::from_millis(200);
        let min = Duration::from_millis(70);
        let max = Duration::from_millis(330);
        let first = jittered_chunk_delay(base, "sess-abc", "/p1", 1);
        assert_eq!(first, jittered_chunk_delay(base, "sess-abc", "/p1", 1));
        assert_ne!(first, jittered_chunk_delay(base, "sess-abc", "/p2", 1));
        for idx in 1..32 {
            let d = jittered_chunk_delay(base, "sess-abc", "/p1", idx);
            assert!((min..=max).contains(&d), "delay {d:?} outside [{min:?}, {max:?}]");
        }
    }
}
