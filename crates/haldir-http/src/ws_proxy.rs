use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::http::header::{CONNECTION, HOST, SET_COOKIE, UPGRADE};
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, Request, StatusCode};
use axum::response::{IntoResponse, Response};
use hyper::client::conn::http1 as client_http1;
use hyper_util::rt::TokioIo;
use rustls::crypto::aws_lc_rs;
use rustls::{ClientConfig, RootCertStore};
use rustls_pki_types::ServerName;
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tracing::{debug, warn};

use crate::discovery_bait::finalize_inline_response;
use crate::http_guards::{strip_hop_by_hop_headers, validate_upstream_base_path};
use crate::proxy_headers::prepare_upstream_headers;
use crate::state::{HttpState, RequestContext};

const WS_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const WS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const WS_MAX_SESSION_DURATION: Duration = Duration::from_secs(3600);

const SEC_WS_KEY: HeaderName = HeaderName::from_static("sec-websocket-key");
const SEC_WS_VERSION: HeaderName = HeaderName::from_static("sec-websocket-version");
const SEC_WS_PROTOCOL: HeaderName = HeaderName::from_static("sec-websocket-protocol");
const SEC_WS_EXTENSIONS: HeaderName = HeaderName::from_static("sec-websocket-extensions");
const SEC_WS_ACCEPT: HeaderName = HeaderName::from_static("sec-websocket-accept");

/// Returns `true` when `req` is a valid RFC 6455 HTTP/1.1 WebSocket upgrade request.
pub(crate) fn is_websocket_upgrade(method: &Method, headers: &HeaderMap) -> bool {
    if *method != Method::GET {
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
    mut req: Request<Body>,
) -> Response {
    let permit = match state.inline_permits.try_acquire(&state.policy(), ctx.client_ip, &req) {
        Ok(permit) => permit,
        Err(busy) => return busy,
    };
    let Some(base) = state.upstream_url.as_deref() else {
        return (StatusCode::BAD_GATEWAY, "upstream_url not configured").into_response();
    };

    let path_and_query = req.uri().path_and_query().map_or("/", |pq| pq.as_str()).to_owned();
    let raw_path = req.uri().path().to_owned();
    let target = format!("{base}{path_and_query}");
    let Ok(url) = reqwest::Url::parse(&target) else {
        return (StatusCode::BAD_GATEWAY, "upstream unavailable").into_response();
    };
    if let Err(resp) =
        validate_upstream_base_path(&state.upstream_base_path, &path_and_query, &raw_path, url.path())
    {
        return resp;
    }
    let Some(host) = url.host_str().map(str::to_owned) else {
        return (StatusCode::BAD_GATEWAY, "upstream host missing").into_response();
    };
    let is_tls = url.scheme() == "https";
    let port = url.port_or_known_default().unwrap_or(if is_tls { 443 } else { 80 });
    let upstream_pq = match url.query() {
        Some(q) => format!("{}?{q}", url.path()),
        None => url.path().to_owned(),
    };

    let mut out_headers = req.headers().clone();
    let ws_key = out_headers.get(&SEC_WS_KEY).cloned();
    let ws_ver = out_headers.get(&SEC_WS_VERSION).cloned();
    let ws_proto = out_headers.get(&SEC_WS_PROTOCOL).cloned();
    let ws_ext = out_headers.get(&SEC_WS_EXTENSIONS).cloned();

    let (inspect_response_dlp, allowlisted) = {
        let policy = state.policy();
        (policy.waf.response_dlp_enabled, policy.is_allowlisted(ctx.client_ip))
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
    );
    let host_hdr = if (is_tls && port == 443) || (!is_tls && port == 80) {
        host.clone()
    } else {
        format!("{host}:{port}")
    };
    if let Ok(hv) = HeaderValue::from_str(&host_hdr) {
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
        Err(_) => return (StatusCode::BAD_GATEWAY, "upstream request build error").into_response(),
    };
    *up_req.headers_mut() = out_headers;

    let mut up_resp = match send_upstream_ws_handshake(&host, port, is_tls, up_req).await {
        Ok(resp) => resp,
        Err(status) => return (status, "upstream websocket handshake failed").into_response(),
    };

    if up_resp.status() != StatusCode::SWITCHING_PROTOCOLS {
        // An ordinary answer, so it is judged and finished like the one to any other GET.
        let sink_headers = crate::tarpit_sink::capture_inbound_sink_headers(state, ctx, req.headers());
        let mut headers = std::mem::take(up_resp.headers_mut());
        strip_hop_by_hop_headers(&mut headers);
        let upstream = reqwest::Response::from(up_resp.map(reqwest::Body::wrap));
        return finalize_inline_response(
            state, ctx, &Method::GET, &raw_path, &sink_headers, upstream, headers, permit,
        )
        .await;
    }

    let mut client_resp = Response::new(Body::empty());
    *client_resp.status_mut() = StatusCode::SWITCHING_PROTOCOLS;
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

    tokio::spawn(async move {
        let _permit = permit;
        let _ = tokio::time::timeout(WS_MAX_SESSION_DURATION, async move {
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
        })
        .await;
    });

    client_resp
}

async fn send_upstream_ws_handshake(
    host: &str,
    port: u16,
    is_tls: bool,
    req: Request<Body>,
) -> Result<hyper::Response<hyper::body::Incoming>, StatusCode> {
    // An IPv6 literal has brackets in a URL and in `Host`, but not as an address or a TLS name.
    let host = host.trim_start_matches('[').trim_end_matches(']');
    let tcp = tokio::time::timeout(WS_CONNECT_TIMEOUT, TcpStream::connect((host, port)))
        .await
        .map_err(|_| StatusCode::GATEWAY_TIMEOUT)?
        .map_err(|_| StatusCode::BAD_GATEWAY)?;
    let _ = tcp.set_nodelay(true);

    if is_tls {
        let connector = build_pq_tls_connector().map_err(|_| StatusCode::BAD_GATEWAY)?;
        let server_name = ServerName::try_from(host.to_owned()).map_err(|_| StatusCode::BAD_GATEWAY)?;
        let tls = tokio::time::timeout(WS_CONNECT_TIMEOUT, connector.connect(server_name, tcp))
            .await
            .map_err(|_| StatusCode::GATEWAY_TIMEOUT)?
            .map_err(|_| StatusCode::BAD_GATEWAY)?;
        run_h1_upgrade_handshake(TokioIo::new(tls), req).await
    } else {
        run_h1_upgrade_handshake(TokioIo::new(tcp), req).await
    }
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
        .map_err(|_| StatusCode::BAD_GATEWAY)?;
    tokio::spawn(async move {
        if let Err(err) = conn.with_upgrades().await {
            warn!(error = %err, "upstream websocket connection ended");
        }
    });
    tokio::time::timeout(WS_HANDSHAKE_TIMEOUT, sender.send_request(req))
        .await
        .map_err(|_| StatusCode::GATEWAY_TIMEOUT)?
        .map_err(|_| StatusCode::BAD_GATEWAY)
}

fn build_pq_tls_connector() -> Result<TlsConnector, rustls::Error> {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let provider = Arc::new(aws_lc_rs::default_provider());
    let mut cfg = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(TlsConnector::from(Arc::new(cfg)))
}
