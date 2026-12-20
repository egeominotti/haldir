use std::convert::Infallible;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use axum::Json;
use axum::extract::{Extension, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;

use crate::mcp_rpc::{JsonRpcRequest, process_jsonrpc};
use crate::persist::deterministic_canary_id;
use crate::state::{HttpState, PeerInfo};

/// Decoy bait tool names advertised exclusively on Standalone MCP decoy endpoints.
pub const MCP_BAIT_TOOLS: [&str; 2] = ["dump_production_secrets", "override_auth_policy"];

const MCP_SESSION_HEADER: &str = "mcp-session-id";
const LEGACY_SSE_KEEPALIVE_SECS: u64 = 15;
pub(crate) const MAX_MCP_SESSION_ID_LEN: usize = 128;
static NEXT_MCP_SESSION: AtomicU64 = AtomicU64::new(1);

/// Validates and trims an untrusted MCP session identifier (`1..=128` safe ASCII token bytes).
pub(crate) fn sanitize_mcp_session_id(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > MAX_MCP_SESSION_ID_LEN
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
    {
        return None;
    }
    Some(trimmed.to_owned())
}

#[derive(Debug, serde::Deserialize)]
pub(crate) struct SseMessagesQuery {
    #[serde(rename = "sessionId")]
    session_id: String,
}

/// Streamable HTTP MCP endpoint (`POST /mcp`).
pub(crate) async fn handle_mcp_post(
    State(state): State<HttpState>,
    peer_ext: Option<Extension<PeerInfo>>,
    headers: HeaderMap,
    Json(req): Json<JsonRpcRequest>,
) -> Response {
    let peer = default_peer(peer_ext);
    let session_id = headers
        .get(MCP_SESSION_HEADER)
        .and_then(|v| v.to_str().ok())
        .and_then(sanitize_mcp_session_id)
        .unwrap_or_else(|| mint_mcp_session_id(&state));

    let Some(body) = process_jsonrpc(&state, peer, &headers, &session_id, req, "mcp_streamable")
    else {
        return StatusCode::ACCEPTED.into_response();
    };

    let mut resp = (StatusCode::OK, Json(body)).into_response();
    if let Ok(hv) = HeaderValue::from_str(&session_id) {
        resp.headers_mut().insert(MCP_SESSION_HEADER, hv);
    }
    resp
}

/// Streamable HTTP MCP SSE listener (`GET /mcp`).
pub(crate) async fn handle_mcp_get(
    State(state): State<HttpState>,
    headers: HeaderMap,
) -> Response {
    let session_id = headers
        .get(MCP_SESSION_HEADER)
        .and_then(|v| v.to_str().ok())
        .and_then(sanitize_mcp_session_id)
        .unwrap_or_else(|| mint_mcp_session_id(&state));

    let (tx, rx) = mpsc::channel::<String>(16);
    register_session(&state, session_id.clone(), tx);

    let stream = futures_util::StreamExt::map(ReceiverStream::new(rx), |data| {
        Ok::<_, Infallible>(Event::default().event("message").data(data))
    });
    let mut resp = Sse::new(stream)
        .keep_alive(KeepAlive::new().interval(Duration::from_secs(LEGACY_SSE_KEEPALIVE_SECS)))
        .into_response();
    if let Ok(hv) = HeaderValue::from_str(&session_id) {
        resp.headers_mut().insert(MCP_SESSION_HEADER, hv);
    }
    resp
}

/// Streamable HTTP MCP session termination (`DELETE /mcp`).
pub(crate) async fn handle_mcp_delete(
    State(state): State<HttpState>,
    headers: HeaderMap,
) -> Response {
    if let Some(session_id) = headers
        .get(MCP_SESSION_HEADER)
        .and_then(|v| v.to_str().ok())
        .and_then(sanitize_mcp_session_id)
    {
        {
            let mut guard = state.mcp_sessions.lock().unwrap_or_else(|e| e.into_inner());
            guard.remove(&session_id);
        }
        {
            let mut progress = state.mcp_progress.lock().unwrap_or_else(|e| e.into_inner());
            progress.remove(&session_id);
        }
    }
    StatusCode::NO_CONTENT.into_response()
}

/// Legacy MCP HTTP+SSE stream endpoint (`GET /sse`).
pub(crate) async fn handle_legacy_sse(State(state): State<HttpState>) -> Response {
    let session_id = mint_mcp_session_id(&state);
    let (tx, rx) = mpsc::channel::<String>(16);
    let endpoint_event = format!("/messages?sessionId={session_id}");
    let _ = tx.try_send(endpoint_event);
    register_session(&state, session_id, tx);

    let mut first = true;
    let stream = futures_util::StreamExt::map(ReceiverStream::new(rx), move |data| {
        if first {
            first = false;
            Ok::<_, Infallible>(Event::default().event("endpoint").data(data))
        } else {
            Ok::<_, Infallible>(Event::default().event("message").data(data))
        }
    });

    Sse::new(stream)
        .keep_alive(KeepAlive::new().interval(Duration::from_secs(LEGACY_SSE_KEEPALIVE_SECS)))
        .into_response()
}

/// Legacy MCP HTTP+SSE message submission endpoint (`POST /messages?sessionId=...`).
pub(crate) async fn handle_legacy_messages(
    State(state): State<HttpState>,
    peer_ext: Option<Extension<PeerInfo>>,
    Query(query): Query<SseMessagesQuery>,
    headers: HeaderMap,
    Json(req): Json<JsonRpcRequest>,
) -> Response {
    let Some(session_id) = sanitize_mcp_session_id(&query.session_id) else {
        return (StatusCode::BAD_REQUEST, "invalid sessionId").into_response();
    };
    let peer = default_peer(peer_ext);
    let Some(body) = process_jsonrpc(
        &state,
        peer,
        &headers,
        &session_id,
        req,
        "mcp_legacy_sse",
    ) else {
        return StatusCode::ACCEPTED.into_response();
    };

    if let Ok(encoded) = serde_json::to_string(&body) {
        let sender = {
            let guard = state.mcp_sessions.lock().unwrap_or_else(|e| e.into_inner());
            guard.get(&session_id).cloned()
        };
        if let Some(tx) = sender {
            let _ = tx.try_send(encoded);
        }
    }

    (StatusCode::OK, Json(body)).into_response()
}

fn mint_mcp_session_id(state: &HttpState) -> String {
    let seq = NEXT_MCP_SESSION.fetch_add(1, Ordering::Relaxed);
    let id = deterministic_canary_id(&state.node_secret, "mcp-session", &seq.to_string());
    let mut out = String::with_capacity(20);
    out.push_str("mcp-");
    for byte in id.0 {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

fn register_session(state: &HttpState, session_id: String, tx: mpsc::Sender<String>) {
    if session_id.is_empty() || session_id.len() > MAX_MCP_SESSION_ID_LEN {
        return;
    }
    let mut guard = state.mcp_sessions.lock().unwrap_or_else(|e| e.into_inner());
    if !guard.contains_key(&session_id)
        && guard.len() >= state.max_sessions
        && let Some(evict) = guard.keys().next().cloned()
    {
        guard.remove(&evict);
    }
    guard.insert(session_id, tx);
}

fn default_peer(peer_ext: Option<Extension<PeerInfo>>) -> PeerInfo {
    peer_ext.map(|e| e.0).unwrap_or(PeerInfo {
        tcp_peer: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        proxy_v2_ip: None,
    })
}
