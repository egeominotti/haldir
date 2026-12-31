use std::convert::Infallible;
use std::fmt::Display;
use std::sync::Arc;
use std::time::Duration;

use axum::body::{Body, HttpBody as _};
use axum::http::header::{CONNECTION, HOST, SET_COOKIE, UPGRADE};
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, Request, StatusCode, Version};
use axum::response::Response;
use haldir_core::ActorKey;
use haldir_enforce::{BanTable, BanVerdict};
use hyper::client::conn::http1 as client_http1;
use hyper_util::rt::TokioIo;
use tokio::sync::watch;
use tracing::{debug, warn};

use crate::context::extract_all_credential_hashes;
use crate::decisions::permit_for;
use crate::discovery_bait::finalize_inline_response;
use crate::effort::{in_turn, who_pays};
use crate::http_conn::OpenRequest;
use crate::http_guards::{
    bad_request_close_response, refuse, sanitize_bodyless_content_length, strip_hop_by_hop_headers,
    validate_upstream_base_path,
};
use crate::invented::OfTheApp;
use crate::page_bait::may_want_page;
use crate::persist::now_unix_ms;
use crate::proxy_headers::{ReceivedOverTls, VisitedSite, prepare_upstream_headers, visited_host};
use crate::state::{HttpState, RequestContext};
use crate::upstream::Upstream;

const WS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const WS_MAX_SESSION_DURATION: Duration = Duration::from_secs(3600);

/// Before its open tunnels end.
const BANNED_FOR_AT_MOST: Duration = Duration::from_secs(3);

const SEC_WS_KEY: HeaderName = HeaderName::from_static("sec-websocket-key");
const SEC_WS_VERSION: HeaderName = HeaderName::from_static("sec-websocket-version");
const SEC_WS_PROTOCOL: HeaderName = HeaderName::from_static("sec-websocket-protocol");
const SEC_WS_EXTENSIONS: HeaderName = HeaderName::from_static("sec-websocket-extensions");
const SEC_WS_ACCEPT: HeaderName = HeaderName::from_static("sec-websocket-accept");

/// Returns `true` when `req` is a valid RFC 6455 HTTP/1.1 WebSocket upgrade request.
pub(crate) fn is_websocket_upgrade(version: Version, method: &Method, headers: &HeaderMap) -> bool {
    if version != Version::HTTP_11 || *method != Method::GET {
        return false;
    }
    let has_ws_upgrade = headers
        .get_all(UPGRADE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .any(|v| v.split(',').any(|t| t.trim().eq_ignore_ascii_case("websocket")));
    let has_conn_upgrade = headers
        .get_all(CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .any(|v| v.split(',').any(|t| t.trim().eq_ignore_ascii_case("upgrade")));
    has_ws_upgrade && has_conn_upgrade && headers.contains_key(&SEC_WS_KEY)
}

/// Proxies an authenticated, WAF/canary-cleared inline WebSocket upgrade (`101 Switching
/// Protocols`) through a bounded bidirectional tunnel holding an `inline_permits` slot.
pub(crate) async fn handle_websocket_upgrade(
    state: &HttpState,
    ctx: &RequestContext,
    req: Request<Body>,
) -> Response {
    let (mut req, mut permit) = match permit_for(state, ctx, req).await {
        Ok(permitted) => permitted,
        Err(answer) => return answer,
    };
    let Some(base) = state.upstream_url.as_deref() else {
        return refuse(StatusCode::BAD_GATEWAY, "upstream_url not configured");
    };
    let empty = req.body().is_end_stream();
    let mut out_headers = req.headers().clone();
    if let Err(resp) = sanitize_bodyless_content_length(&Method::GET, empty, &mut out_headers) {
        return resp;
    }
    if !empty {
        return bad_request_close_response("body not allowed on bodyless request");
    }

    let path_and_query = req.uri().path_and_query().map_or("/", |pq| pq.as_str()).to_owned();
    let raw_path = req.uri().path().to_owned();
    let target = format!("{base}{path_and_query}");
    let Ok(url) = reqwest::Url::parse(&target) else {
        return refuse(StatusCode::BAD_GATEWAY, "upstream unavailable");
    };
    if let Err(resp) =
        validate_upstream_base_path(&state.upstream_base_path, &path_and_query, &raw_path, url.path())
    {
        return resp;
    }
    let Some(host) = url.host_str().map(str::to_owned) else {
        return refuse(StatusCode::BAD_GATEWAY, "upstream host missing");
    };
    let is_tls = url.scheme() == "https";
    let port = url.port_or_known_default().unwrap_or(if is_tls { 443 } else { 80 });
    let upstream_pq = match url.query() {
        Some(q) => format!("{}?{q}", url.path()),
        None => url.path().to_owned(),
    };

    let ws_key = out_headers.get(&SEC_WS_KEY).cloned();
    let ws_ver = out_headers.get(&SEC_WS_VERSION).cloned();
    let ws_proto = out_headers.get(&SEC_WS_PROTOCOL).cloned();
    let ws_ext = out_headers.get(&SEC_WS_EXTENSIONS).cloned();

    let (inspect_response_dlp, allowlisted, preserve_host) = {
        let policy = state.policy();
        (policy.waf.response_dlp_enabled, policy.is_allowlisted(ctx.client_ip), policy.http.preserve_host)
    };
    let site = VisitedSite {
        host: visited_host(req.uri(), req.headers()),
        https: req.extensions().get::<ReceivedOverTls>().is_some(),
        preserve_host,
    };
    prepare_upstream_headers(
        &mut out_headers,
        &Method::GET,
        &raw_path,
        ctx.client_ip,
        ctx.effective_peer_trusted,
        false,
        inspect_response_dlp,
        allowlisted,
        site,
    );
    let host_hdr = if (is_tls && port == 443) || (!is_tls && port == 80) {
        host.clone()
    } else {
        format!("{host}:{port}")
    };
    if !out_headers.contains_key(HOST) && let Ok(hv) = HeaderValue::from_str(&host_hdr) {
        out_headers.insert(HOST, hv);
    }
    out_headers.insert(CONNECTION, HeaderValue::from_static("Upgrade"));
    out_headers.insert(UPGRADE, HeaderValue::from_static("websocket"));
    if let Some(v) = ws_key { out_headers.insert(SEC_WS_KEY, v); }
    if let Some(v) = ws_ver { out_headers.insert(SEC_WS_VERSION, v); }
    if let Some(v) = ws_proto { out_headers.insert(SEC_WS_PROTOCOL, v); }
    if let Some(v) = ws_ext { out_headers.insert(SEC_WS_EXTENSIONS, v); }

    let mut up_req = match Request::builder().method(Method::GET).uri(&upstream_pq).body(Body::empty()) {
        Ok(r) => r,
        Err(_) => return refuse(StatusCode::BAD_GATEWAY, "upstream request build error"),
    };
    *up_req.headers_mut() = out_headers;

    let app = state.upstream.clone();
    let handshake = async move { Ok::<_, Infallible>(send_upstream_ws_handshake(&app, &url, up_req).await) };
    let mut up_resp = match permit.at_the_app(handshake).await {
        Ok(Ok(Ok(resp))) => resp,
        Ok(Ok(Err(status))) => return refuse(status, "upstream websocket handshake failed"),
        Err(busy) => return busy,
    };

    if up_resp.status() != StatusCode::SWITCHING_PROTOCOLS {
        // An ordinary answer, so it is judged and finished like the one to any other GET.
        let reader = crate::story::Reader::of(state, ctx, req.uri(), req.headers());
        let sink_headers = crate::tarpit_sink::capture_inbound_sink_headers(state, ctx, req.uri(), req.headers());
        let mut headers = std::mem::take(up_resp.headers_mut());
        strip_hop_by_hop_headers(&mut headers);
        let upstream = reqwest::Response::from(up_resp.map(reqwest::Body::wrap));
        return finalize_inline_response(
            state, ctx, &reader, &Method::GET, &raw_path, &sink_headers, may_want_page(&Method::GET, req.headers()), upstream, headers, permit,
        )
        .await;
    }

    let mut client_resp = Response::new(Body::empty());
    *client_resp.status_mut() = StatusCode::SWITCHING_PROTOCOLS;
    client_resp.extensions_mut().insert(OfTheApp);
    client_resp.headers_mut().insert(CONNECTION, HeaderValue::from_static("Upgrade"));
    client_resp.headers_mut().insert(UPGRADE, HeaderValue::from_static("websocket"));
    for cookie in up_resp.headers().get_all(SET_COOKIE) {
        client_resp.headers_mut().append(SET_COOKIE, cookie.clone());
    }
    for name in [SEC_WS_ACCEPT, SEC_WS_PROTOCOL, SEC_WS_EXTENSIONS] {
        if let Some(val) = up_resp.headers().get(&name) {
            client_resp.headers_mut().insert(name, val.clone());
        }
    }

    let client_upgrade = hyper::upgrade::on(&mut req);
    let upstream_upgrade = hyper::upgrade::on(&mut up_resp);
    metrics::counter!("haldir_websocket_upgrades_total").increment(1);

    permit.place().answer_begins(true);
    permit.stays_open();
    let shutdown_rx = permit.open.as_ref().map(OpenRequest::shutdown_rx);
    let banned = until_banned(Arc::clone(&state.ban_table), ctx.actor_key.clone(), extract_all_credential_hashes(req.headers()));
    tokio::spawn(in_turn(who_pays(), async move {
        let tunnel = tokio::time::timeout(WS_MAX_SESSION_DURATION, async move {
            let (client_io, upstream_io) = match tokio::try_join!(client_upgrade, upstream_upgrade) {
                Ok(pair) => pair,
                Err(err) => {
                    debug!(error = %err, "websocket upgrade tunnel aborted");
                    return;
                }
            };
            let mut c = TokioIo::new(client_io);
            let mut u = TokioIo::new(upstream_io);
            if let Err(err) = tokio::io::copy_bidirectional(&mut c, &mut u).await {
                debug!(error = %err, "websocket tunnel closed");
            }
        });
        tokio::select! {
            _ = permit.unless_reclaimed(tunnel) => {}
            () = banned => debug!("websocket tunnel of a banned client ended"),
            () = wait_shutdown(shutdown_rx) => debug!("websocket tunnel closed on shutdown"),
        }
    }));

    client_resp
}

async fn wait_shutdown(shutdown_rx: Option<watch::Receiver<bool>>) {
    match shutdown_rx {
        Some(mut rx) => { let _ = rx.wait_for(|stop| *stop).await; }
        None => std::future::pending().await,
    }
}

/// Completes soon after the client was banned. Nobody else asks that again while its tunnel is open.
async fn until_banned(bans: Arc<BanTable>, client: ActorKey, credentials: Vec<[u8; 32]>) {
    while bans.check_with_credentials_fn(&client, || credentials.iter().copied(), now_unix_ms()) == BanVerdict::Allow {
        tokio::time::sleep(BANNED_FOR_AT_MOST).await;
    }
}

async fn send_upstream_ws_handshake(
    upstream: &Upstream, url: &reqwest::Url, req: Request<Body>,
) -> Result<hyper::Response<hyper::body::Incoming>, StatusCode> {
    let app = url.as_str().parse().map_err(|_| StatusCode::BAD_GATEWAY)?;
    let io = upstream.connect(app).await.map_err(|err| {
        let timed_out = err.is::<tokio::time::error::Elapsed>();
        let status = failed("connect")(err);
        if timed_out { StatusCode::GATEWAY_TIMEOUT } else { status }
    })?;
    run_h1_upgrade_handshake(io, req).await
}

async fn run_h1_upgrade_handshake<I>(
    io: I,
    req: Request<Body>,
) -> Result<hyper::Response<hyper::body::Incoming>, StatusCode>
where
    I: hyper::rt::Read + hyper::rt::Write + Unpin + Send + 'static,
{
    let (mut sender, conn) = client_http1::Builder::new()
        .handshake(io)
        .await
        .map_err(failed("http"))?;
    tokio::spawn(async move {
        if let Err(err) = conn.with_upgrades().await {
            warn!(error = %err, "upstream websocket connection ended");
        }
    });
    tokio::time::timeout(WS_HANDSHAKE_TIMEOUT, sender.send_request(req))
        .await
        .map_err(|_| StatusCode::GATEWAY_TIMEOUT)?
        .map_err(failed("http"))
}

/// Logs why `step` of the handshake failed: the visitor is only told that it did.
fn failed<E: Display>(step: &'static str) -> impl FnOnce(E) -> StatusCode {
    move |err| {
        warn!(error = %err, step, "upstream websocket handshake failed");
        StatusCode::BAD_GATEWAY
    }
}
