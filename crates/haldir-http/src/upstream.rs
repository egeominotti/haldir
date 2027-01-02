//! Where an inline Haldir finds the app, and the clients with which it gets there.

use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use axum::BoxError;
use axum::body::Body;
use axum::http::uri::{Authority, Scheme};
use axum::http::{Request, Response, StatusCode, Uri};
use haldir_core::{DeploymentMode, HaldirConfig, audit_safe_path};
use hyper_rustls::{HttpsConnector, HttpsConnectorBuilder, MaybeHttpsStream};
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::client::legacy::{self as client, Client};
use hyper_util::rt::{TokioExecutor, TokioTimer};
use reqwest::redirect::Policy;
use rustls::crypto::aws_lc_rs;
use rustls::{ClientConfig, RootCertStore};
use tower::Service;
use tracing::warn;

use crate::app_socket::AppSocket;
use crate::buffers::{HTTP1_APP_BUFFER, bound_unsent, receive_from_app};
use crate::http_guards::{refuse, validate_upstream_base_path};
use crate::inline_permit::InlineBulkhead;
use crate::state::HttpError;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// Below the 5 s after which Node and Apache close an idle connection. A request that meets the close
/// may have reached the app, so it is not sent again and ends in a `502`.
const POOL_IDLE_TIMEOUT: Duration = Duration::from_secs(4);

pub(crate) fn parse_inline_upstream_url(
    policy: &HaldirConfig,
) -> Result<Option<(String, String)>, HttpError> {
    match policy.mode {
        DeploymentMode::Inline => {
            let Some(raw) = policy.http.upstream_url.as_deref().map(str::trim).filter(|s| !s.is_empty()) else {
                if !policy.http.proxy.routes.is_empty() {
                    return Ok(None);
                }
                return Err(HttpError::InvalidConfig(
                    "http.upstream_url or http.proxy.routes is required when mode = 'inline'".to_owned(),
                ));
            };
            let parsed = reqwest::Url::parse(raw)
                .map_err(|err| HttpError::InvalidConfig(format!("invalid http.upstream_url: {err}")))?;
            if !matches!(parsed.scheme(), "http" | "https") {
                return Err(HttpError::InvalidConfig(format!("unsupported upstream scheme '{}'", parsed.scheme())));
            }
            if parsed.query().is_some()
                || parsed.fragment().is_some()
                || !parsed.username().is_empty()
                || parsed.password().is_some()
            {
                return Err(HttpError::InvalidConfig(
                    "http.upstream_url must not contain query, fragment, or userinfo".to_owned(),
                ));
            }
            let base_url = parsed.to_string().trim_end_matches('/').to_owned();
            let base_path = parsed.path().trim_end_matches('/').to_owned();
            Ok(Some((base_url, base_path)))
        }
        DeploymentMode::Standalone | DeploymentMode::ForwardAuth => Ok(None),
    }
}

/// For the requests that Haldir makes itself. `reqwest` uses `rustls` (`aws-lc-rs` with hybrid PQ
/// X25519MLKEM768).
pub(crate) fn build_probe_client() -> Result<reqwest::Client, HttpError> {
    reqwest::Client::builder()
        .redirect(Policy::none())
        .http1_only()
        .tcp_nodelay(true)
        .connect_timeout(CONNECT_TIMEOUT)
        .pool_idle_timeout(POOL_IDLE_TIMEOUT)
        .build()
        .map_err(|err| HttpError::ClientBuild(err.to_string()))
}

type Connecting<T> = Pin<Box<dyn Future<Output = Result<T, BoxError>> + Send>>;
type AppStream = MaybeHttpsStream<AppSocket>;

/// The way to the app for the requests of visitors.
///
/// HTTP/1.1 only: over HTTP/2 all visitors would share one connection, whose window (5 MiB) three
/// slow downloads can hold, and whose stream limit is far below `http.inline_proxy_permits`.
#[derive(Clone)]
pub(crate) struct Upstream {
    connector: AppConnector,
    client: Client<AppConnector, Body>,
    base_origin: Option<(Scheme, Authority)>,
}

impl Upstream {
    pub(crate) fn new(upstream_url: Option<&str>, allow_https: bool, slots: InlineBulkhead) -> Result<Self, HttpError> {
        let https = allow_https || upstream_url.is_some_and(|url| url.starts_with("https:"));
        let base_origin = upstream_url.and_then(|url| {
            let uri = url.parse::<Uri>().ok()?;
            Some((uri.scheme()?.clone(), uri.authority()?.clone()))
        });
        let mut tcp = HttpConnector::new();
        tcp.enforce_http(false);
        tcp.set_nodelay(true);
        // Shared out among the addresses of the app, so that one that is gone leaves time for the next.
        tcp.set_connect_timeout(Some(CONNECT_TIMEOUT));
        tcp.set_keepalive(Some(Duration::from_secs(15)));
        tcp.set_keepalive_interval(Some(Duration::from_secs(15)));
        tcp.set_keepalive_retries(Some(3));
        #[cfg(target_os = "linux")]
        tcp.set_tcp_user_timeout(Some(Duration::from_secs(30)));
        let tls = tls_config(https)?;
        let wrap = |tcp, slots, discard_on_close| AppConnector(
            HttpsConnectorBuilder::new().with_tls_config(tls.clone()).https_or_http().enable_http1()
                .wrap_connector(BoundedTcp { tcp, slots, discard_on_close }),
        );
        let client = Client::builder(TokioExecutor::new())
            .pool_timer(TokioTimer::new())
            .pool_idle_timeout(POOL_IDLE_TIMEOUT)
            .pool_max_idle_per_host(64)
            .http1_max_buf_size(HTTP1_APP_BUFFER)
            .build(wrap(tcp.clone(), slots.clone(), true));
        let connector = wrap(tcp, slots, false);
        Ok(Self { connector, client, base_origin })
    }

    /// Builds and validates the upstream request `Uri` without re-parsing the constant base URL
    /// on ordinary clean paths, falling back to WHATWG `reqwest::Url::parse` on any dot-segment,
    /// backslash, percent-escape, or non-standard character.
    pub(crate) fn build_request_uri(
        &self, base: &str, base_path: &str, req_uri: &Uri,
    ) -> Result<Uri, axum::response::Response> {
        let pq = req_uri.path_and_query().map_or("/", |pq| pq.as_str());
        if let Some((scheme, authority)) = &self.base_origin
            && base.starts_with(scheme.as_str())
            && base.contains(authority.as_str())
            && is_fast_upstream_pq(pq)
        {
            let full_pq = if base_path.is_empty() {
                std::borrow::Cow::Borrowed(pq)
            } else {
                std::borrow::Cow::Owned(format!("{base_path}{pq}"))
            };
            if let Ok(uri) = Uri::builder()
                .scheme(scheme.clone())
                .authority(authority.clone())
                .path_and_query(full_pq.as_ref())
                .build()
            {
                return Ok(uri);
            }
        }
        let target = format!("{base}{pq}");
        let Ok(url) = reqwest::Url::parse(&target) else {
            warn!(path = %audit_safe_path(&target), "upstream request failed");
            return Err(refuse(StatusCode::BAD_GATEWAY, "upstream unavailable"));
        };
        validate_upstream_base_path(base_path, pq, req_uri.path(), url.path())?;
        url.as_str().parse::<Uri>().map_err(|_| {
            warn!(path = %audit_safe_path(&target), "upstream request failed");
            refuse(StatusCode::BAD_GATEWAY, "upstream unavailable")
        })
    }

    /// Sends one request over a new or a kept connection. There is no limit on how long the body of
    /// the answer takes: it can be an event stream.
    pub(crate) async fn send(&self, req: Request<Body>) -> Result<Response<Body>, client::Error> {
        self.client.request(req).await.map(|resp| resp.map(Body::new))
    }

    /// A connection of its own, for a WebSocket.
    pub(crate) async fn connect(&self, app: Uri) -> Result<AppStream, BoxError> {
        self.connector.clone().call(app).await
    }
}

/// Returns `true` iff `pq` is a clean relative `/...` path-and-query that WHATWG `Url::parse`
/// leaves byte-for-byte unchanged with zero dot-segments, backslashes, or percent-rewrites.
fn is_fast_upstream_pq(pq: &str) -> bool {
    let bytes = pq.as_bytes();
    if bytes.first() != Some(&b'/') || bytes.len() > 8192 { return false; }
    if !bytes.iter().all(|&b| {
        b.is_ascii_alphanumeric()
            || matches!(b, b'/' | b'-' | b'_' | b'.' | b'~' | b'?' | b'&' | b'=' | b':' | b'@' | b'!' | b'$' | b',' | b';' | b'+' | b'*')
    }) {
        return false;
    }
    let path = bytes.split(|&b| b == b'?').next().unwrap_or(bytes);
    !path.windows(2).any(|w| w == b"/." || w == b"//")
}

/// Trusts the certificates of the system, a private CA of the operator included. They are read only
/// if the app is reached over TLS.
fn tls_config(https: bool) -> Result<ClientConfig, HttpError> {
    let provider = Arc::new(aws_lc_rs::default_provider());
    let build = || {
        let config = ClientConfig::builder_with_provider(Arc::clone(&provider)).with_safe_default_protocol_versions()?;
        if !https { return Ok(config.with_root_certificates(RootCertStore::empty()).with_no_client_auth()); }
        let verifier = rustls_platform_verifier::Verifier::new(Arc::clone(&provider))?;
        Ok(config.dangerous().with_custom_certificate_verifier(Arc::new(verifier)).with_no_client_auth())
    };
    build().map_err(|err: rustls::Error| HttpError::ClientBuild(err.to_string()))
}

/// TCP and, for an `https://` app, TLS within [`CONNECT_TIMEOUT`].
#[derive(Clone)]
struct AppConnector(HttpsConnector<BoundedTcp>);

impl Service<Uri> for AppConnector {
    type Response = AppStream;
    type Error = BoxError;
    type Future = Connecting<AppStream>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), BoxError>> { Poll::Ready(Ok(())) }

    fn call(&mut self, app: Uri) -> Self::Future {
        let connecting = self.0.call(app);
        Box::pin(async move { tokio::time::timeout(CONNECT_TIMEOUT, connecting).await? })
    }
}

/// Connects with buffers of a fixed size: see [`crate::buffers`].
#[derive(Clone)]
struct BoundedTcp { tcp: HttpConnector, slots: InlineBulkhead, discard_on_close: bool }

impl Service<Uri> for BoundedTcp {
    type Response = AppSocket;
    type Error = BoxError;
    type Future = Connecting<AppSocket>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), BoxError>> { Poll::Ready(Ok(())) }

    fn call(&mut self, app: Uri) -> Self::Future {
        let mut tcp = self.tcp.clone();
        let discard_on_close = self.discard_on_close;
        tcp.set_recv_buffer_size(Some(receive_from_app(self.slots.in_use())));
        Box::pin(async move {
            let stream = tcp.call(app).await?;
            bound_unsent(stream.inner());
            Ok(AppSocket::new(stream, discard_on_close))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fast_upstream_uri_matches_whatwg_url_parse() {
        let cases = [
            "/", "/products/leather-bag?page=2&sort=price_asc", "/assets/app.min.js?ver=6.7.1",
            "/.well-known/agent.json", "/a/../b", "/a/./b", "/a//b", "/foo%20bar", "/a\\b",
            "/search?q=a+b&x=1:2@3",
        ];
        for (base, base_path) in [("http://127.0.0.1:28099", ""), ("http://127.0.0.1:28099/api", "/api")] {
            let uri: Uri = base.parse().expect("base uri");
            let origin = (uri.scheme().expect("s").clone(), uri.authority().expect("a").clone());
            for pq in cases {
                if !is_fast_upstream_pq(pq) { continue; }
                let full_pq = if base_path.is_empty() { pq.to_owned() } else { format!("{base_path}{pq}") };
                let fast = Uri::builder().scheme(origin.0.clone()).authority(origin.1.clone())
                    .path_and_query(full_pq.as_str()).build().expect("fast uri");
                let slow_url = reqwest::Url::parse(&format!("{base}{pq}")).expect("slow url");
                assert!(validate_upstream_base_path(base_path, pq, pq.split('?').next().unwrap_or(pq), slow_url.path()).is_ok());
                let slow: Uri = slow_url.as_str().parse().expect("slow uri");
                assert_eq!(fast.to_string(), slow.to_string(), "mismatch for {base} + {pq}");
            }
        }
        assert!(!is_fast_upstream_pq("/.well-known/agent.json"));
        assert!(!is_fast_upstream_pq("/a/../b"));
        assert!(!is_fast_upstream_pq("/a//b"));
        assert!(!is_fast_upstream_pq("/a\\b"));
        assert!(!is_fast_upstream_pq("/a%2fb"));
    }
}
