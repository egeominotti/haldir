#[cfg(unix)]
use std::path::PathBuf;
use std::time::Duration;

use tokio::sync::watch;
use tonic::transport::{Channel, ClientTlsConfig, Endpoint};
use tracing::{debug, warn};

use crate::pb::GetEventsRequest;
use crate::pb::fine_guidance_sensors_client::FineGuidanceSensorsClient;
use crate::{
    IngestStats, ObservationSink, TetragonError, TetragonFilterConfig,
    map_proto_event_with_forensics,
};

/// Exponential backoff settings for reconnecting to Tetragon's gRPC event stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GrpcBackoffConfig {
    pub initial_backoff: Duration,
    pub max_backoff: Duration,
}

impl Default for GrpcBackoffConfig {
    fn default() -> Self {
        Self {
            initial_backoff: Duration::from_millis(100),
            max_backoff: Duration::from_secs(30),
        }
    }
}

enum GrpcTarget {
    Network(Box<Endpoint>),
    #[cfg(unix)]
    Unix(PathBuf),
}

/// Reconnecting `tonic` gRPC client streaming `tetragon.FineGuidanceSensors/GetEvents`.
///
/// Supports TCP (`http://`), post-quantum TLS (`https://` via `rustls` + `aws-lc-rs`
/// `X25519MLKEM768`), and Unix Domain Sockets (`unix:///var/run/tetragon/tetragon.sock`).
pub struct GrpcStreamIngestor;

impl GrpcStreamIngestor {
    /// Connects to `endpoint` with default exponential reconnect backoff and streams events
    /// into `sink` until `shutdown` receives `true` (or its sender is dropped).
    pub async fn connect_and_stream<S>(
        endpoint: String,
        cfg: TetragonFilterConfig,
        sink: S,
        shutdown: watch::Receiver<bool>,
    ) -> Result<IngestStats, TetragonError>
    where
        S: ObservationSink,
    {
        Self::connect_and_stream_with_backoff(
            endpoint,
            cfg,
            sink,
            GrpcBackoffConfig::default(),
            shutdown,
        )
        .await
    }

    /// Connects to `endpoint` with explicit reconnect backoff settings and streams events
    /// into `sink` until `shutdown` receives `true` (or its sender is dropped).
    pub async fn connect_and_stream_with_backoff<S>(
        endpoint: String,
        cfg: TetragonFilterConfig,
        sink: S,
        backoff: GrpcBackoffConfig,
        mut shutdown: watch::Receiver<bool>,
    ) -> Result<IngestStats, TetragonError>
    where
        S: ObservationSink,
    {
        let target = parse_endpoint(&endpoint)?;
        let mut stats = IngestStats::default();
        let mut current_backoff = backoff.initial_backoff;

        loop {
            if *shutdown.borrow() {
                break;
            }

            let connect_res = tokio::select! {
                res = connect_target(&target) => res,
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        break;
                    }
                    continue;
                }
            };

            let channel = match connect_res {
                Ok(ch) => ch,
                Err(err) => {
                    warn!(endpoint = %endpoint, error = %err, "failed to connect to Tetragon gRPC");
                    record_reconnect(&mut stats);
                    if sleep_or_shutdown(current_backoff, &mut shutdown).await {
                        break;
                    }
                    current_backoff = current_backoff.saturating_mul(2).min(backoff.max_backoff);
                    continue;
                }
            };

            let mut client = FineGuidanceSensorsClient::new(channel);
            let open_res = tokio::select! {
                res = client.get_events(GetEventsRequest::default()) => res,
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        break;
                    }
                    continue;
                }
            };

            let mut stream = match open_res {
                Ok(resp) => {
                    debug!(endpoint = %endpoint, "connected to Tetragon GetEvents stream");
                    resp.into_inner()
                }
                Err(status) => {
                    warn!(endpoint = %endpoint, error = %status, "Tetragon GetEvents RPC failed");
                    record_reconnect(&mut stats);
                    if sleep_or_shutdown(current_backoff, &mut shutdown).await {
                        break;
                    }
                    current_backoff = current_backoff.saturating_mul(2).min(backoff.max_backoff);
                    continue;
                }
            };

            let mut should_exit = false;
            loop {
                let next_msg = tokio::select! {
                    msg = stream.message() => msg,
                    changed = shutdown.changed() => {
                        if changed.is_err() || *shutdown.borrow() {
                            should_exit = true;
                            break;
                        }
                        continue;
                    }
                };

                match next_msg {
                    Ok(Some(event)) => {
                        // Only reset exponential backoff after receiving an actual event so
                        // immediate-EOF or fast-failing streams back off cleanly.
                        current_backoff = backoff.initial_backoff;
                        stats.events_seen = stats.events_seen.saturating_add(1);
                        metrics::counter!("haldir_tetragon_events_total", "transport" => "grpc")
                            .increment(1);
                        match map_proto_event_with_forensics(&event, &cfg) {
                            Ok(Some(mapped)) => match sink.handle_mapped(mapped).await {
                                Ok(()) => {
                                    stats.observations_emitted =
                                        stats.observations_emitted.saturating_add(1);
                                }
                                Err(err) => {
                                    stats.sink_errors = stats.sink_errors.saturating_add(1);
                                    warn!(error = %err, "Tetragon gRPC observation sink failed");
                                }
                            },
                            Ok(None) => {}
                            Err(err) => {
                                stats.parse_errors = stats.parse_errors.saturating_add(1);
                                warn!(error = %err, "failed to map Tetragon protobuf event");
                            }
                        }
                    }
                    Ok(None) => {
                        debug!(endpoint = %endpoint, "Tetragon GetEvents stream closed by server");
                        break;
                    }
                    Err(status) => {
                        warn!(endpoint = %endpoint, error = %status, "Tetragon GetEvents stream error");
                        break;
                    }
                }
            }

            if should_exit || *shutdown.borrow() {
                break;
            }

            record_reconnect(&mut stats);
            if sleep_or_shutdown(current_backoff, &mut shutdown).await {
                break;
            }
            current_backoff = current_backoff.saturating_mul(2).min(backoff.max_backoff);
        }

        Ok(stats)
    }
}

fn parse_endpoint(endpoint: &str) -> Result<GrpcTarget, TetragonError> {
    if endpoint
        .get(..7)
        .is_some_and(|scheme| scheme.eq_ignore_ascii_case("unix://"))
    {
        #[cfg(unix)]
        {
            let raw_path = &endpoint[7..];
            if raw_path.trim().is_empty() {
                return Err(TetragonError::InvalidEndpoint {
                    endpoint: endpoint.to_owned(),
                    reason: "unix socket path must not be empty".to_owned(),
                });
            }
            return Ok(GrpcTarget::Unix(PathBuf::from(raw_path)));
        }
        #[cfg(not(unix))]
        {
            return Err(TetragonError::InvalidEndpoint {
                endpoint: endpoint.to_owned(),
                reason: "unix:// endpoints are only supported on Unix platforms".to_owned(),
            });
        }
    }

    let mut ep = Endpoint::from_shared(endpoint.to_owned()).map_err(|err| {
        TetragonError::InvalidEndpoint {
            endpoint: endpoint.to_owned(),
            reason: err.to_string(),
        }
    })?
    .connect_timeout(Duration::from_secs(10))
    // The client only listens: without these a peer lost without a word is never noticed.
    .tcp_keepalive(Some(Duration::from_secs(60)))
    .tcp_keepalive_interval(Some(Duration::from_secs(15)))
    .tcp_keepalive_retries(Some(4));
    if endpoint
        .get(..8)
        .is_some_and(|scheme| scheme.eq_ignore_ascii_case("https://"))
    {
        let tls = ClientTlsConfig::new().with_webpki_roots();
        ep = ep.tls_config(tls)?;
    }
    Ok(GrpcTarget::Network(Box::new(ep)))
}

async fn connect_target(target: &GrpcTarget) -> Result<Channel, tonic::transport::Error> {
    match target {
        GrpcTarget::Network(ep) => ep.connect().await,
        #[cfg(unix)]
        GrpcTarget::Unix(sock_path) => connect_unix(sock_path.clone()).await,
    }
}

#[cfg(unix)]
async fn connect_unix(sock_path: PathBuf) -> Result<Channel, tonic::transport::Error> {
    use hyper_util::rt::TokioIo;
    use tokio::net::UnixStream;
    use tonic::transport::Uri;
    use tower::service_fn;

    Endpoint::from_static("http://[::]:50051")
        .connect_with_connector(service_fn(move |_: Uri| {
            let path = sock_path.clone();
            async move {
                let stream = UnixStream::connect(path).await?;
                Ok::<_, std::io::Error>(TokioIo::new(stream))
            }
        }))
        .await
}

fn record_reconnect(stats: &mut IngestStats) {
    stats.reconnects = stats.reconnects.saturating_add(1);
    metrics::counter!("haldir_tetragon_reconnects_total").increment(1);
}

async fn sleep_or_shutdown(delay: Duration, shutdown: &mut watch::Receiver<bool>) -> bool {
    tokio::select! {
        () = tokio::time::sleep(delay) => *shutdown.borrow(),
        changed = shutdown.changed() => changed.is_err() || *shutdown.borrow(),
    }
}

#[cfg(test)]
mod tests;
