use std::convert::Infallible;
use std::time::Duration;

use axum::body::Body;
use axum::http::header::{CONTENT_TYPE, RETRY_AFTER};
use axum::http::{HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use haldir_core::CanonicalPath;
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;

use crate::state::HttpState;

const CHUNK_SIZE_BYTES: usize = 64;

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
        return (
            StatusCode::TOO_MANY_REQUESTS,
            [(RETRY_AFTER, HeaderValue::from_static("5"))],
            "rate limit exceeded",
        )
            .into_response();
    };

    let node = state
        .tarpit()
        .generate_http_node(session_id, path, accept_json);
    let policy = state.policy();
    let max_bytes = policy.http.tarpit_max_body_bytes;
    let text = node.body.as_str();
    let capped_len = text.floor_char_boundary(text.len().min(max_bytes));
    let bytes = text.as_bytes()[..capped_len].to_vec();

    let chunk_delay = state.tarpit_chunk_delay;
    let max_chunks = state.tarpit_max_chunks;
    let idle_deadline = Duration::from_secs(policy.http.tarpit_idle_timeout_secs);

    let (tx, rx) = mpsc::channel::<Result<Vec<u8>, Infallible>>(4);
    tokio::spawn(async move {
        let _permit = permit;
        let _ = tokio::time::timeout(idle_deadline, async move {
            let chunk_size = CHUNK_SIZE_BYTES.max(bytes.len().div_ceil(max_chunks.max(1)));
            for (idx, chunk) in bytes.chunks(chunk_size).enumerate() {
                if idx > 0 && !chunk_delay.is_zero() {
                    tokio::select! {
                        () = tokio::time::sleep(chunk_delay) => {}
                        () = tx.closed() => break,
                    }
                }
                if tx.send(Ok(chunk.to_vec())).await.is_err() {
                    break;
                }
            }
        })
        .await;
    });

    let body = Body::from_stream(ReceiverStream::new(rx));
    let mut resp = Response::new(body);
    *resp.status_mut() = StatusCode::OK;
    resp.headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static(node.content_type));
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
        return (
            StatusCode::TOO_MANY_REQUESTS,
            [(RETRY_AFTER, HeaderValue::from_static("5"))],
            "rate limit exceeded",
        )
            .into_response();
    };

    let node = state
        .tarpit()
        .generate_http_node(session_id, path, accept_json);
    (
        StatusCode::OK,
        [(CONTENT_TYPE, HeaderValue::from_static(node.content_type))],
        node.body.as_str().to_owned(),
    )
        .into_response()
}
