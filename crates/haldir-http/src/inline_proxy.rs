use std::net::{IpAddr, Ipv4Addr};
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::extract::{Extension, State};
use axum::http::{HeaderMap, HeaderName, Method, Request, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use futures_util::Stream;
use haldir_core::{CanonicalError, CanonicalPath, CoreEffect, Observation, normalize_path};
use haldir_enforce::BanVerdict;
use tokio::sync::OwnedSemaphorePermit;
use tracing::warn;

use crate::context::{
    extract_credential_hash, extract_scan_headers, resolve_fingerprint_hex, resolve_request_context,
};
use crate::discovery_bait::finalize_inline_response;
use crate::persist::{evaluate_and_apply, now_unix_ms};
use crate::state::{HttpState, PeerInfo, RequestContext};
use crate::tarpit_stream::serve_tarpit_node;
use crate::vlm_traps::{handle_verify_get, handle_verify_post};

const UPSTREAM_HEADER_TIMEOUT: Duration = Duration::from_secs(15);
const HOP_BY_HOP_HEADERS: [HeaderName; 8] = [
    HeaderName::from_static("connection"),
    HeaderName::from_static("keep-alive"),
    HeaderName::from_static("proxy-authenticate"),
    HeaderName::from_static("proxy-authorization"),
    HeaderName::from_static("te"),
    HeaderName::from_static("trailer"),
    HeaderName::from_static("transfer-encoding"),
    HeaderName::from_static("upgrade"),
];

enum InlineDecision {
    Forward,
    BadRequest,
    Block,
    Tarpit {
        session_id: String,
        path: CanonicalPath,
        accept_json: bool,
    },
}

pub(crate) struct PermitBoundStream<S> {
    inner: S,
    _permit: OwnedSemaphorePermit,
}

impl<S> PermitBoundStream<S> {
    pub(crate) fn new(inner: S, permit: OwnedSemaphorePermit) -> Self {
        Self {
            inner,
            _permit: permit,
        }
    }
}

impl<S: Stream + Unpin> Stream for PermitBoundStream<S> {
    type Item = S::Item;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        Pin::new(&mut self.inner).poll_next(cx)
    }
}

/// Builds the fail-open streaming inline reverse-proxy router with bulkhead isolation.
pub(crate) fn build_inline_router(state: HttpState) -> Router {
    Router::new()
        .route(
            "/_internal/verify",
            get(handle_verify_get).post(handle_verify_post),
        )
        .fallback(handle_inline_proxy)
        .with_state(state)
}

async fn handle_inline_proxy(
    State(state): State<HttpState>,
    peer_ext: Option<Extension<PeerInfo>>,
    req: Request<Body>,
) -> Response {
    let peer = peer_ext.map(|e| e.0).unwrap_or(PeerInfo {
        tcp_peer: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        proxy_v2_ip: None,
    });
    let ctx = resolve_request_context(peer, req.method().as_str(), req.headers(), &state);
    let client_ip = ctx.client_ip;
    let decision = match decide_inline(&state, &ctx, req.method(), req.uri(), req.headers()) {
        Ok(d) => d,
        Err(reason) => {
            metrics::counter!("haldir_inline_fail_open_total").increment(1);
            warn!(reason, path = %req.uri().path(), "inline decision failed open");
            InlineDecision::Forward
        }
    };

    match decision {
        InlineDecision::BadRequest => (StatusCode::BAD_REQUEST, "invalid path").into_response(),
        InlineDecision::Block => (StatusCode::FORBIDDEN, "forbidden").into_response(),
        InlineDecision::Tarpit {
            session_id,
            path,
            accept_json,
        } => serve_tarpit_node(&state, &session_id, &path, accept_json),
        InlineDecision::Forward => {
            if let Some(trap_resp) =
                crate::waf_bridge::maybe_handle_exploit_trap(&state, &ctx, req.uri(), req.headers())
            {
                return trap_resp;
            }
            forward_upstream(&state, client_ip, req).await
        }
    }
}

fn decide_inline(
    state: &HttpState,
    ctx: &RequestContext,
    method: &Method,
    uri: &Uri,
    headers: &HeaderMap,
) -> Result<InlineDecision, &'static str> {
    let cred_hash = extract_credential_hash(headers);
    let now_ms = now_unix_ms();

    match state.ban_table.check(&ctx.actor_key, cred_hash, now_ms) {
        BanVerdict::Drop => return Ok(InlineDecision::Block),
        BanVerdict::Tarpit => {
            let Ok(path) = normalize_path(uri.path()).or_else(|_| normalize_path("/")) else {
                return Ok(InlineDecision::Block);
            };
            return Ok(InlineDecision::Tarpit {
                session_id: resolve_fingerprint_hex(ctx, method.as_str(), headers, state),
                path,
                accept_json: accepts_json(headers),
            });
        }
        BanVerdict::Allow => {}
    }

    let (canonical, path_invalid) = match normalize_path(uri.path()) {
        Ok(p) => (p, false),
        Err(CanonicalError::NullByte) => return Ok(InlineDecision::BadRequest),
        Err(_) => (normalize_path("/").map_err(|_| "invalid_path")?, true),
    };
    let scan_headers = extract_scan_headers(headers);
    let Some(canary_match) = state
        .canary_engine()
        .scan_http_headers_and_uri(&canonical, uri.query(), &scan_headers)
    else {
        if path_invalid {
            return Err("invalid_path");
        }
        return Ok(InlineDecision::Forward);
    };

    let effects = evaluate_and_apply(
        state,
        ctx.actor_key.clone(),
        Observation::CanaryTripped(canary_match.clone()),
        Some(canary_match),
    );
    for effect in effects {
        match effect {
            CoreEffect::ServeTarpit => {
                return Ok(InlineDecision::Tarpit {
                    session_id: resolve_fingerprint_hex(ctx, method.as_str(), headers, state),
                    path: canonical,
                    accept_json: accepts_json(headers),
                });
            }
            CoreEffect::DenyBlocked => return Ok(InlineDecision::Block),
            _ => {}
        }
    }
    Ok(InlineDecision::Forward)
}

fn accepts_json(headers: &HeaderMap) -> bool {
    headers
        .get("accept")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|s| s.contains("application/json"))
}

async fn forward_upstream(state: &HttpState, client_ip: IpAddr, req: Request<Body>) -> Response {
    let Ok(permit) = state.inline_permits.clone().try_acquire_owned() else {
        metrics::counter!("haldir_inline_shed_total").increment(1);
        return (StatusCode::SERVICE_UNAVAILABLE, "inline proxy busy").into_response();
    };
    let Some(base) = state.upstream_url.as_deref() else {
        return (StatusCode::BAD_GATEWAY, "upstream_url not configured").into_response();
    };

    let (parts, req_body) = req.into_parts();
    let path_and_query = parts.uri.path_and_query().map_or("/", |pq| pq.as_str());
    let target = format!("{base}{path_and_query}");
    let Ok(req_method) = reqwest::Method::from_bytes(parts.method.as_str().as_bytes()) else {
        return (StatusCode::BAD_REQUEST, "invalid HTTP method").into_response();
    };

    let request_identity_html = {
        let policy = state.policy();
        policy.http.inject_web_canaries
            && !policy.is_allowlisted(client_ip)
            && req_method == reqwest::Method::GET
            && !is_static_asset_path(parts.uri.path())
    };
    let mut builder = state.http_client.request(req_method.clone(), &target);
    for (name, value) in &parts.headers {
        let lower = name.as_str();
        if is_hop_by_hop(lower)
            || lower.eq_ignore_ascii_case("host")
            || lower.eq_ignore_ascii_case("x-forwarded-for")
            || (request_identity_html && lower.eq_ignore_ascii_case("accept-encoding"))
        {
            continue;
        }
        builder = builder.header(name, value);
    }
    if request_identity_html {
        builder = builder.header("accept-encoding", "identity");
    }
    builder = builder.header("x-forwarded-for", client_ip.to_string());

    if !matches!(req_method, reqwest::Method::GET | reqwest::Method::HEAD) {
        builder = builder.body(reqwest::Body::wrap_stream(req_body.into_data_stream()));
    }

    let mut upstream_resp =
        match tokio::time::timeout(UPSTREAM_HEADER_TIMEOUT, builder.send()).await {
            Ok(Ok(resp)) => resp,
            Ok(Err(err)) => {
                warn!(error = %err, target, "upstream request failed");
                return (StatusCode::BAD_GATEWAY, "upstream unavailable").into_response();
            }
            Err(_) => {
                warn!(target, "upstream response headers timed out");
                return (StatusCode::GATEWAY_TIMEOUT, "upstream timeout").into_response();
            }
        };

    let mut out_headers = std::mem::take(upstream_resp.headers_mut());
    for name in &HOP_BY_HOP_HEADERS {
        out_headers.remove(name);
    }

    finalize_inline_response(
        state,
        client_ip,
        &parts.method,
        parts.uri.path(),
        upstream_resp,
        out_headers,
        permit,
    )
    .await
}

fn is_hop_by_hop(name: &str) -> bool {
    HOP_BY_HOP_HEADERS
        .iter()
        .any(|h| name.eq_ignore_ascii_case(h.as_str()))
}

fn is_static_asset_path(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    [
        ".css", ".js", ".mjs", ".map", ".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg", ".ico",
        ".woff", ".woff2", ".ttf", ".eot", ".avif", ".mp4", ".webm", ".pdf", ".zip", ".gz",
    ]
    .iter()
    .any(|ext| lower.ends_with(ext))
}
