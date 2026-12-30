use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use axum::body::Body;
use axum::extract::{Extension, Query, State};
use axum::http::header::CONTENT_TYPE;
use axum::http::{HeaderMap, HeaderValue, StatusCode, Uri};
use axum::response::sse::{KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use haldir_core::{McpSdk, McpServer};
use haldir_enforce::BanVerdict;
use tokio::sync::mpsc;

use crate::context::{extract_all_credential_hashes, resolve_request_context};
use crate::http_guards::{bad_request_close_response, drop_close_response, has_malicious_hop_by_hop_connection, refuse};
use crate::mcp_rpc::{Caller, JsonRpcRequest, process_jsonrpc};
use crate::persist::now_unix_ms;
use crate::state::{HttpState, PeerInfo, RequestContext};
use crate::story::Reader;
use crate::tarpit_stream::{McpSessionCleanup, bounded_sse_stream, read_body_for_trap, tarpit_shed_response};

const MCP_SESSION_HEADER: &str = "mcp-session-id";
const LEGACY_SSE_KEEPALIVE_SECS: u64 = 15;
const MAX_MCP_BODY_BYTES: usize = 64 * 1024;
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
    uri: Uri,
    headers: HeaderMap,
    body: Body,
) -> Response {
    let ctx = match check_mcp_guard(&state, peer_ext, "POST", &headers) {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };
    let bytes = match read_body_for_trap(&state, body, MAX_MCP_BODY_BYTES).await {
        Ok(b) => b,
        Err(resp) => return resp,
    };
    let req: JsonRpcRequest = match serde_json::from_slice(&bytes) {
        Ok(parsed) => parsed,
        Err(_) => return refuse(StatusCode::BAD_REQUEST, "invalid JSON-RPC payload"),
    };
    let session_id = headers
        .get(MCP_SESSION_HEADER)
        .and_then(|v| v.to_str().ok())
        .and_then(sanitize_mcp_session_id)
        .unwrap_or_else(|| mint_mcp_session_id(&state));

    let caller = Caller { state: &state, reader: Reader::of(&state, &ctx, &uri, &headers), ctx: &ctx, session_id: &session_id, transport: "mcp_streamable" };
    let Some(body) = process_jsonrpc(&caller, req) else { return StatusCode::ACCEPTED.into_response() };

    let mut resp = json_response(body);
    if let Ok(hv) = HeaderValue::from_str(&session_id) {
        resp.headers_mut().insert(MCP_SESSION_HEADER, hv);
    }
    resp
}

/// Streamable HTTP MCP SSE listener (`GET /mcp`).
pub(crate) async fn handle_mcp_get(
    State(state): State<HttpState>,
    peer_ext: Option<Extension<PeerInfo>>,
    headers: HeaderMap,
) -> Response {
    if let Err(resp) = check_mcp_guard(&state, peer_ext, "GET", &headers) {
        return resp;
    }
    let Ok(permit) = state.tarpit_permits.clone().try_acquire_owned() else {
        metrics::counter!("haldir_tarpit_shed_total").increment(1);
        return tarpit_shed_response();
    };
    let session_id = headers
        .get(MCP_SESSION_HEADER)
        .and_then(|v| v.to_str().ok())
        .and_then(sanitize_mcp_session_id)
        .unwrap_or_else(|| mint_mcp_session_id(&state));

    let idle_timeout = Duration::from_secs(state.policy().http.tarpit_idle_timeout_secs.max(1));
    let (tx, rx) = mpsc::channel::<String>(16);
    let cleanup = McpSessionCleanup::new(
        Arc::clone(&state.mcp_sessions),
        session_id.clone(),
        tx.downgrade(),
    );
    register_session(&state, session_id.clone(), tx);

    let stream = bounded_sse_stream(rx, permit, idle_timeout, None, cleanup);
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
    peer_ext: Option<Extension<PeerInfo>>,
    headers: HeaderMap,
) -> Response {
    if let Err(resp) = check_mcp_guard(&state, peer_ext, "DELETE", &headers) {
        return resp;
    }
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
pub(crate) async fn handle_legacy_sse(
    State(state): State<HttpState>,
    peer_ext: Option<Extension<PeerInfo>>,
    headers: HeaderMap,
) -> Response {
    if let Err(resp) = check_mcp_guard(&state, peer_ext, "GET", &headers) {
        return resp;
    }
    let Ok(permit) = state.tarpit_permits.clone().try_acquire_owned() else {
        metrics::counter!("haldir_tarpit_shed_total").increment(1);
        return tarpit_shed_response();
    };
    let idle_timeout = Duration::from_secs(state.policy().http.tarpit_idle_timeout_secs.max(1));
    let session_id = mint_mcp_session_id(&state);
    let (tx, rx) = mpsc::channel::<String>(16);
    let endpoint_event = format!("/messages?sessionId={session_id}");
    let _ = tx.try_send(endpoint_event);
    let cleanup = McpSessionCleanup::new(
        Arc::clone(&state.mcp_sessions),
        session_id.clone(),
        tx.downgrade(),
    );
    register_session(&state, session_id, tx);

    let stream = bounded_sse_stream(rx, permit, idle_timeout, Some("endpoint"), cleanup);
    Sse::new(stream)
        .keep_alive(KeepAlive::new().interval(Duration::from_secs(LEGACY_SSE_KEEPALIVE_SECS)))
        .into_response()
}

/// Legacy MCP HTTP+SSE message submission endpoint (`POST /messages?sessionId=...`).
pub(crate) async fn handle_legacy_messages(
    State(state): State<HttpState>,
    peer_ext: Option<Extension<PeerInfo>>,
    Query(query): Query<SseMessagesQuery>,
    uri: Uri,
    headers: HeaderMap,
    body: Body,
) -> Response {
    let ctx = match check_mcp_guard(&state, peer_ext, "POST", &headers) {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };
    let Some(session_id) = sanitize_mcp_session_id(&query.session_id) else {
        return refuse(StatusCode::BAD_REQUEST, "invalid sessionId");
    };
    let bytes = match read_body_for_trap(&state, body, MAX_MCP_BODY_BYTES).await {
        Ok(b) => b,
        Err(resp) => return resp,
    };
    let req: JsonRpcRequest = match serde_json::from_slice(&bytes) {
        Ok(parsed) => parsed,
        Err(_) => return refuse(StatusCode::BAD_REQUEST, "invalid JSON-RPC payload"),
    };
    let caller = Caller { state: &state, reader: Reader::of(&state, &ctx, &uri, &headers), ctx: &ctx, session_id: &session_id, transport: "mcp_legacy_sse" };
    let Some(body) = process_jsonrpc(&caller, req) else { return StatusCode::ACCEPTED.into_response() };

    let sender = {
        let guard = state.mcp_sessions.lock().unwrap_or_else(|e| e.into_inner());
        guard.get(&session_id).cloned()
    };
    if let Some(tx) = sender {
        let _ = tx.try_send(body.clone());
    }

    json_response(body)
}

fn json_response(body: String) -> Response {
    (StatusCode::OK, [(CONTENT_TYPE, HeaderValue::from_static("application/json"))], body).into_response()
}

fn check_mcp_guard(
    state: &HttpState,
    peer_ext: Option<Extension<PeerInfo>>,
    method: &str,
    headers: &HeaderMap,
) -> Result<RequestContext, Response> {
    if has_malicious_hop_by_hop_connection(headers) {
        return Err(bad_request_close_response("invalid connection header"));
    }
    let peer = default_peer(peer_ext);
    let ctx = resolve_request_context(peer, method, headers, state);
    if matches!(
        state.ban_table.check_with_credentials_fn(
            &ctx.actor_key,
            || extract_all_credential_hashes(headers),
            now_unix_ms(),
        ),
        BanVerdict::Drop
    ) {
        return Err(drop_close_response());
    }
    Ok(ctx)
}

/// As the usual libraries make them: a random UUID with dashes or without.
fn mint_mcp_session_id(state: &HttpState) -> String {
    let seq = NEXT_MCP_SESSION.fetch_add(1, Ordering::Relaxed);
    let digest = blake3::keyed_hash(&state.node_secret, format!("mcp-session:{seq}:{}", now_unix_ms()).as_bytes()).to_hex();
    // The version of the UUID, and its variant.
    let id: String = digest.chars().take(32).enumerate().map(|(at, digit)| match at { 12 => '4', 16 => 'a', _ => digit }).collect();
    match McpServer::of(&state.stage.company).sdk {
        McpSdk::Python => id,
        McpSdk::TypeScript => [0..8, 8..12, 12..16, 16..20, 20..32].map(|part| id.get(part).unwrap_or_default()).join("-"),
    }
}

fn register_session(state: &HttpState, session_id: String, tx: mpsc::Sender<String>) {
    if session_id.is_empty() || session_id.len() > MAX_MCP_SESSION_ID_LEN {
        return;
    }
    let mut guard = state.mcp_sessions.lock().unwrap_or_else(|e| e.into_inner());
    if !guard.contains_key(&session_id) && guard.len() >= state.max_sessions {
        guard.retain(|_, existing| !existing.is_closed());
        if guard.len() >= state.max_sessions
            && let Some(evict) = guard.keys().next().cloned()
        {
            guard.remove(&evict);
        }
    }
    guard.insert(session_id, tx);
}

fn default_peer(peer_ext: Option<Extension<PeerInfo>>) -> PeerInfo {
    peer_ext.map(|e| e.0).unwrap_or(PeerInfo {
        tcp_peer: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        proxy_v2_ip: None,
    })
}
