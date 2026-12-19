use std::time::Duration;

use tokio::sync::watch;
use tonic::transport::{ClientTlsConfig, Endpoint};
use tracing::{debug, warn};

use crate::pb::GetEventsRequest;
use crate::pb::fine_guidance_sensors_client::FineGuidanceSensorsClient;
use crate::{IngestStats, ObservationSink, TetragonError, TetragonFilterConfig, map_proto_event};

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

/// Reconnecting `tonic` gRPC client streaming `tetragon.FineGuidanceSensors/GetEvents`.
///
/// Remote `https://` endpoints use `rustls` backed by `aws-lc-rs` (`tls-aws-lc` feature),
/// enabling post-quantum `X25519MLKEM768` hybrid key exchange by default.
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
        let mut ep = Endpoint::from_shared(endpoint.clone()).map_err(|err| {
            TetragonError::InvalidEndpoint {
                endpoint: endpoint.clone(),
                reason: err.to_string(),
            }
        })?;
        if endpoint
            .get(..8)
            .is_some_and(|scheme| scheme.eq_ignore_ascii_case("https://"))
        {
            let tls = ClientTlsConfig::new().with_webpki_roots();
            ep = ep.tls_config(tls)?;
        }

        let mut stats = IngestStats::default();
        let mut current_backoff = backoff.initial_backoff;

        loop {
            if *shutdown.borrow() {
                break;
            }

            let connect_res = tokio::select! {
                res = ep.connect() => res,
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
                    stats.reconnects = stats.reconnects.saturating_add(1);
                    if sleep_or_shutdown(current_backoff, &mut shutdown).await {
                        break;
                    }
                    current_backoff = current_backoff
                        .saturating_mul(2)
                        .min(backoff.max_backoff);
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
                    stats.reconnects = stats.reconnects.saturating_add(1);
                    if sleep_or_shutdown(current_backoff, &mut shutdown).await {
                        break;
                    }
                    current_backoff = current_backoff
                        .saturating_mul(2)
                        .min(backoff.max_backoff);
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
                        match map_proto_event(&event, &cfg) {
                            Ok(Some(obs)) => match sink.handle(obs).await {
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

            stats.reconnects = stats.reconnects.saturating_add(1);
            if sleep_or_shutdown(current_backoff, &mut shutdown).await {
                break;
            }
            current_backoff = current_backoff
                .saturating_mul(2)
                .min(backoff.max_backoff);
        }

        Ok(stats)
    }
}

async fn sleep_or_shutdown(delay: Duration, shutdown: &mut watch::Receiver<bool>) -> bool {
    tokio::select! {
        () = tokio::time::sleep(delay) => *shutdown.borrow(),
        changed = shutdown.changed() => changed.is_err() || *shutdown.borrow(),
    }
}
