use std::path::Path;
use std::sync::{Arc, OnceLock};

use haldir_core::{LogFormat, ObservabilityConfig};
use haldir_http::MetricsRenderer;
use metrics_exporter_prometheus::{PrometheusBuilder, PrometheusHandle};
use tracing_subscriber::filter::{LevelFilter, Targets};
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::registry::LookupSpan;
use tracing_subscriber::util::SubscriberInitExt;
use tracing_subscriber::{Layer, fmt};

use crate::audit_writer::RotatingAuditWriter;
use crate::error::CliError;

static PROM_HANDLE: OnceLock<Option<PrometheusHandle>> = OnceLock::new();

/// Builds the flat SIEM NDJSON layer used for `observability.audit_jsonl_path`.
pub fn build_audit_json_layer<S>(
    writer: RotatingAuditWriter,
) -> impl Layer<S> + Send + Sync + 'static
where
    S: tracing::Subscriber + for<'a> LookupSpan<'a>,
{
    fmt::layer()
        .json()
        .flatten_event(true)
        .with_current_span(false)
        .with_span_list(false)
        .with_ansi(false)
        .with_writer(move || writer.clone())
}

/// Initializes structured flat SIEM JSONL (or pretty) logging and optional rotating
/// `0600` audit JSONL file output.
pub fn init_tracing(cfg: &ObservabilityConfig) -> Result<(), CliError> {
    let filter: Targets = std::env::var("RUST_LOG")
        .ok()
        .and_then(|raw| raw.parse().ok())
        .unwrap_or_else(|| {
            cfg.log_level
                .as_str()
                .parse()
                .unwrap_or_else(|_| Targets::new().with_default(LevelFilter::INFO))
        });

    let file_writer = if let Some(path_str) = cfg.audit_jsonl_path.as_deref() {
        let path = Path::new(path_str);
        let writer = RotatingAuditWriter::open(path, cfg.audit_max_bytes, cfg.audit_max_backups)
            .map_err(|err| CliError::io(path, err))?;
        Some(writer)
    } else {
        None
    };

    match (cfg.log_format, file_writer) {
        (LogFormat::Json, Some(writer)) => {
            let stderr_layer = fmt::layer()
                .json()
                .flatten_event(true)
                .with_current_span(false)
                .with_span_list(false)
                .with_writer(std::io::stderr);
            let file_layer = build_audit_json_layer(writer);
            let _ = tracing_subscriber::registry()
                .with(filter)
                .with(stderr_layer)
                .with(file_layer)
                .try_init();
        }
        (LogFormat::Json, None) => {
            let stderr_layer = fmt::layer()
                .json()
                .flatten_event(true)
                .with_current_span(false)
                .with_span_list(false)
                .with_writer(std::io::stderr);
            let _ = tracing_subscriber::registry()
                .with(filter)
                .with(stderr_layer)
                .try_init();
        }
        (LogFormat::Pretty, Some(writer)) => {
            let stderr_layer = fmt::layer().with_writer(std::io::stderr);
            let file_layer = build_audit_json_layer(writer);
            let _ = tracing_subscriber::registry()
                .with(filter)
                .with(stderr_layer)
                .with(file_layer)
                .try_init();
        }
        (LogFormat::Pretty, None) => {
            let stderr_layer = fmt::layer().with_writer(std::io::stderr);
            let _ = tracing_subscriber::registry()
                .with(filter)
                .with(stderr_layer)
                .try_init();
        }
    }

    Ok(())
}

/// Installs (once per process) the Prometheus recorder and returns a rendering callback
/// strictly intended for the internal admin listener (`admin_listen_addr`).
pub fn build_metrics_renderer(enabled: bool) -> Option<MetricsRenderer> {
    if !enabled {
        return None;
    }

    PROM_HANDLE
        .get_or_init(|| {
            let recorder = PrometheusBuilder::new().build_recorder();
            let handle = recorder.handle();
            metrics::set_global_recorder(recorder).ok().map(|()| handle)
        })
        .as_ref()
        .map(|existing| {
            let handle = existing.clone();
            Arc::new(move || handle.render()) as MetricsRenderer
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn targets_filter_parses_single_level_and_module_directives() {
        let single: Targets = "info".parse().expect("parse single level");
        assert_eq!(single.default_level(), Some(LevelFilter::INFO));
        let multi: Targets = "warn,haldir_http=debug,hyper=error"
            .parse()
            .expect("parse module directives");
        assert_eq!(multi.default_level(), Some(LevelFilter::WARN));
    }
}
