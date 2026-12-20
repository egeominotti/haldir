use std::net::{IpAddr, Ipv4Addr};
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use axum::Router;
use axum::body::{Body, Bytes};
use axum::extract::{Extension, State};
use axum::http::header::{CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_TYPE};
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, Request, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use futures_util::{Stream, StreamExt};
use haldir_core::{
    CanaryKind, CanonicalPath, CoreEffect, DEFAULT_HTTP_SEMANTIC_SCOPE, Observation,
    normalize_path,
};
use haldir_enforce::BanVerdict;
use tokio::sync::OwnedSemaphorePermit;
use tracing::warn;

use crate::context::{extract_credential_hash, extract_scan_headers, resolve_request_context};
use crate::persist::{deterministic_canary_id, evaluate_and_apply, now_unix_ms};
use crate::state::{HttpState, PeerInfo, RequestContext};
use crate::tarpit_stream::serve_tarpit_node;

const UPSTREAM_HEADER_TIMEOUT: Duration = Duration::from_secs(15);

enum InlineDecision {
    Forward,
    Block,
    Tarpit {
        session_id: String,
        path: CanonicalPath,
        accept_json: bool,
    },
}

struct PermitBoundStream<S> {
    inner: S,
    _permit: OwnedSemaphorePermit,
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
    let method = req.method().clone();
    let uri = req.uri().clone();
    let headers = req.headers().clone();
    let timeout = Duration::from_millis(state.policy.inline_decision_timeout_ms);

    let ctx = resolve_request_context(peer, method.as_str(), &headers, &state);
    let client_ip = ctx.client_ip;
    let decision = match tokio::time::timeout(
        timeout,
        decide_inline(&state, ctx, uri.clone(), &headers),
    )
    .await
    {
        Ok(Ok(d)) => d,
        Ok(Err(reason)) => {
            metrics::counter!("haldir_inline_fail_open_total").increment(1);
            warn!(reason, path = %uri.path(), "inline decision failed open");
            InlineDecision::Forward
        }
        Err(_) => {
            metrics::counter!("haldir_inline_fail_open_total").increment(1);
            warn!(path = %uri.path(), "inline decision timed out and failed open");
            InlineDecision::Forward
        }
    };

    match decision {
        InlineDecision::Block => (StatusCode::FORBIDDEN, "forbidden").into_response(),
        InlineDecision::Tarpit {
            session_id,
            path,
            accept_json,
        } => serve_tarpit_node(&state, &session_id, &path, accept_json),
        InlineDecision::Forward => forward_upstream(&state, client_ip, method, uri, headers, req).await,
    }
}

async fn decide_inline(
    state: &HttpState,
    ctx: RequestContext,
    uri: Uri,
    headers: &HeaderMap,
) -> Result<InlineDecision, &'static str> {
    let cred_hash = extract_credential_hash(headers);
    let now_ms = now_unix_ms();
    let accept_json = headers
        .get("accept")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|s| s.contains("application/json"));
    let session_id = format!("{:02x?}", ctx.fingerprint);

    match state.ban_table.check(&ctx.actor_key, cred_hash, now_ms) {
        BanVerdict::Drop => return Ok(InlineDecision::Block),
        BanVerdict::Tarpit => {
            let Ok(path) = normalize_path(uri.path()).or_else(|_| normalize_path("/")) else {
                return Ok(InlineDecision::Block);
            };
            return Ok(InlineDecision::Tarpit {
                session_id,
                path,
                accept_json,
            });
        }
        BanVerdict::Allow => {}
    }

    let canonical = normalize_path(uri.path()).map_err(|_| "invalid_path")?;
    let scan_headers = extract_scan_headers(headers);
    let Some(canary_match) = state
        .canary_engine
        .scan_http_headers_and_uri(&canonical, uri.query(), &scan_headers)
    else {
        return Ok(InlineDecision::Forward);
    };

    let effects = evaluate_and_apply(
        state,
        ctx.actor_key,
        Observation::CanaryTripped(canary_match.clone()),
        Some(canary_match),
    );
    for effect in effects {
        match effect {
            CoreEffect::ServeTarpit => {
                return Ok(InlineDecision::Tarpit {
                    session_id,
                    path: canonical,
                    accept_json,
                });
            }
            CoreEffect::DenyBlocked => return Ok(InlineDecision::Block),
            _ => {}
        }
    }
    Ok(InlineDecision::Forward)
}

async fn forward_upstream(
    state: &HttpState,
    client_ip: IpAddr,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    req: Request<Body>,
) -> Response {
    let Ok(permit) = state.inline_permits.clone().try_acquire_owned() else {
        metrics::counter!("haldir_inline_shed_total").increment(1);
        return (StatusCode::SERVICE_UNAVAILABLE, "inline proxy busy").into_response();
    };
    let Some(base) = state.upstream_url.as_deref() else {
        return (StatusCode::BAD_GATEWAY, "upstream_url not configured").into_response();
    };

    let path_and_query = uri.path_and_query().map_or("/", |pq| pq.as_str());
    let target = format!("{base}{path_and_query}");
    let Ok(req_method) = reqwest::Method::from_bytes(method.as_str().as_bytes()) else {
        return (StatusCode::BAD_REQUEST, "invalid HTTP method").into_response();
    };

    let mut builder = state.http_client.request(req_method.clone(), &target);
    for (name, value) in &headers {
        if is_hop_by_hop(name.as_str())
            || name.as_str().eq_ignore_ascii_case("host")
            || name.as_str().eq_ignore_ascii_case("x-forwarded-for")
        {
            continue;
        }
        builder = builder.header(name.as_str(), value.as_bytes());
    }
    builder = builder.header("x-forwarded-for", client_ip.to_string());

    if !matches!(req_method, reqwest::Method::GET | reqwest::Method::HEAD) {
        builder = builder.body(reqwest::Body::wrap_stream(req.into_body().into_data_stream()));
    }

    let upstream_resp = match tokio::time::timeout(UPSTREAM_HEADER_TIMEOUT, builder.send()).await {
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

    let status = StatusCode::from_u16(upstream_resp.status().as_u16())
        .unwrap_or(StatusCode::BAD_GATEWAY);
    let content_type = upstream_resp
        .headers()
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_owned();
    let has_encoding = upstream_resp.headers().contains_key(CONTENT_ENCODING);

    // Option A: NEVER inspect, buffer, or rewrite MCP/SSE streams or bodyless HTTP responses.
    let is_mcp_or_sse = is_mcp_route(uri.path()) || content_type.contains("text/event-stream");
    let is_bodyless = method == Method::HEAD
        || status.is_informational()
        || matches!(status, StatusCode::NO_CONTENT | StatusCode::NOT_MODIFIED);
    let inject_html_canary = state.policy.http.inject_web_canaries
        && !is_mcp_or_sse
        && !is_bodyless
        && !has_encoding
        && content_type.contains("text/html");

    let mut out_headers = HeaderMap::new();
    for (name, value) in upstream_resp.headers() {
        let lower = name.as_str();
        if is_hop_by_hop(lower) || (inject_html_canary && name == CONTENT_LENGTH) {
            continue;
        }
        if let (Ok(hn), Ok(hv)) = (
            HeaderName::from_bytes(name.as_str().as_bytes()),
            HeaderValue::from_bytes(value.as_bytes()),
        ) {
            out_headers.append(hn, hv);
        }
    }

    let stream = upstream_resp.bytes_stream().map(|res| res.map_err(std::io::Error::other));
    let body = if inject_html_canary {
        let canary_id =
            deterministic_canary_id(&state.node_secret, "inline-web-canary", uri.path());
        let token = state.canary_engine.mint_stateless(
            CanaryKind::SemanticNonce,
            canary_id,
            DEFAULT_HTTP_SEMANTIC_SCOPE,
        );
        if let Ok(hv) = HeaderValue::from_str(&token) {
            out_headers.insert(HeaderName::from_static("x-request-trace"), hv);
        }
        let comment = Bytes::from(format!("\n<!-- haldir-ref:{token} -->"));
        let combined = stream.chain(futures_util::stream::once(async move { Ok(comment) }));
        Body::from_stream(PermitBoundStream {
            inner: Box::pin(combined),
            _permit: permit,
        })
    } else {
        Body::from_stream(PermitBoundStream {
            inner: Box::pin(stream),
            _permit: permit,
        })
    };

    let mut resp = Response::new(body);
    *resp.status_mut() = status;
    *resp.headers_mut() = out_headers;
    resp
}

fn is_mcp_route(path: &str) -> bool {
    path == "/mcp"
        || path.starts_with("/mcp/")
        || path == "/sse"
        || path.starts_with("/sse/")
        || path == "/messages"
}

fn is_hop_by_hop(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "connection"
            | "keep-alive"
            | "proxy-authenticate"
            | "proxy-authorization"
            | "te"
            | "trailer"
            | "transfer-encoding"
            | "upgrade"
    )
}
