//! Where an inline Haldir finds the app, and the clients with which it gets there.

use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use axum::BoxError;
use axum::body::Body;
use axum::http::{Request, Uri};
use haldir_core::{DeploymentMode, HaldirConfig};
use hyper_rustls::{HttpsConnector, HttpsConnectorBuilder, MaybeHttpsStream};
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::client::legacy::{self as client, Client};
use hyper_util::rt::{TokioExecutor, TokioTimer};
use reqwest::redirect::Policy;
use rustls::crypto::aws_lc_rs;
use rustls::{ClientConfig, RootCertStore};
use tower::Service;

use crate::app_socket::AppSocket;
use crate::buffers::{HTTP1_APP_BUFFER, bound_unsent, receive_from_app};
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
            let raw = policy.http.upstream_url.as_deref().map(str::trim).filter(|s| !s.is_empty())
                .ok_or_else(|| HttpError::InvalidConfig(
                    "http.upstream_url is required when mode = 'inline'".to_owned(),
                ))?;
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
}

impl Upstream {
    pub(crate) fn new(https: bool, slots: InlineBulkhead) -> Result<Self, HttpError> {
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
        Ok(Self { connector, client })
    }

    /// Sends one request over a new or a kept connection. There is no limit on how long the body of
    /// the answer takes: it can be an event stream.
    pub(crate) async fn send(&self, req: Request<Body>) -> Result<reqwest::Response, client::Error> {
        self.client.request(req).await.map(|resp| resp.map(reqwest::Body::wrap).into())
    }

    /// A connection of its own, for a WebSocket.
    pub(crate) async fn connect(&self, app: Uri) -> Result<AppStream, BoxError> {
        self.connector.clone().call(app).await
    }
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
