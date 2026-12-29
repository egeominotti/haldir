use std::io::ErrorKind::{QuotaExceeded, ReadOnlyFilesystem, StorageFull};
use std::path::Path;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use haldir_core::{LogFormat, ObservabilityConfig};
use haldir_http::MetricsRenderer;
use metrics_exporter_prometheus::{PrometheusBuilder, PrometheusHandle};
use tracing::warn;
use tracing_subscriber::filter::{LevelFilter, Targets};
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::registry::LookupSpan;
use tracing_subscriber::util::SubscriberInitExt;
use tracing_subscriber::{Layer, fmt};

use crate::audit_writer::RotatingAuditWriter;
use crate::error::CliError;
use crate::log_queue::LogQueue;

static PROM_HANDLE: OnceLock<Option<PrometheusHandle>> = OnceLock::new();

/// How long the end of the process waits for the last log lines.
const LAST_LINES: Duration = Duration::from_secs(1);

/// The destinations of the log. Lines are written directly until [`LogOutput::start`].
#[derive(Clone)]
pub struct LogOutput(Vec<LogQueue>);

impl LogOutput {
    /// From here on log lines are written by threads of their own, which inherit the sandbox.
    pub fn start(&self) -> std::io::Result<()> {
        self.0.iter().try_for_each(LogQueue::start)?;
        let output = self.clone();
        let report = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |panic| {
            // The report goes to stderr as well. If that is stuck, it must not keep the process
            // from ending.
            if output.finish() { report(panic); }
        }));
        Ok(())
    }

    /// Waits a moment for the lines that are not written yet; `false` if a destination is stuck.
    pub fn finish(&self) -> bool {
        // Every destination gets its chance, also behind one that is stuck.
        let written: Vec<bool> = self.0.iter().map(|queue| queue.flush_within(LAST_LINES)).collect();
        !written.contains(&false)
    }
}

/// Builds the flat SIEM NDJSON layer used for `observability.audit_jsonl_path`.
fn build_audit_json_layer<S>(writer: LogQueue) -> impl Layer<S> + Send + Sync + 'static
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
pub fn init_tracing(cfg: &ObservabilityConfig) -> Result<LogOutput, CliError> {
    let filter: Targets = std::env::var("RUST_LOG")
        .ok()
        .and_then(|raw| raw.parse().ok())
        .unwrap_or_else(|| {
            cfg.log_level
                .as_str()
                .parse()
                .unwrap_or_else(|_| Targets::new().with_default(LevelFilter::INFO))
        });

    let audit_path = cfg.audit_jsonl_path.as_deref().map(Path::new);
    let opened = audit_path.map(|path| {
        RotatingAuditWriter::open(path, cfg.audit_max_bytes, cfg.audit_max_backups).map_err(|err| (path, err))
    });
    let (file_writer, not_opened) = match opened.transpose() {
        Ok(writer) => (writer.map(LogQueue::new), None),
        // Not a mistake of the operator, and no reason to keep the site down that is behind this daemon.
        Err((path, err)) if matches!(err.kind(), ReadOnlyFilesystem | StorageFull | QuotaExceeded) => (None, Some((path, err))),
        Err((path, err)) => return Err(CliError::io(path, err)),
    };
    let console = LogQueue::new(std::io::stderr());
    let output = LogOutput(std::iter::once(console.clone()).chain(file_writer.clone()).collect());

    match (cfg.log_format, file_writer) {
        (LogFormat::Json, Some(writer)) => {
            let stderr_layer = fmt::layer()
                .json()
                .flatten_event(true)
                .with_current_span(false)
                .with_span_list(false)
                .with_writer(move || console.clone());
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
                .with_writer(move || console.clone());
            let _ = tracing_subscriber::registry()
                .with(filter)
                .with(stderr_layer)
                .try_init();
        }
        (LogFormat::Pretty, Some(writer)) => {
            let stderr_layer = fmt::layer().with_writer(move || console.clone());
            let file_layer = build_audit_json_layer(writer);
            let _ = tracing_subscriber::registry()
                .with(filter)
                .with(stderr_layer)
                .with(file_layer)
                .try_init();
        }
        (LogFormat::Pretty, None) => {
            let stderr_layer = fmt::layer().with_writer(move || console.clone());
            let _ = tracing_subscriber::registry()
                .with(filter)
                .with(stderr_layer)
                .try_init();
        }
    }

    if let Some((path, err)) = not_opened {
        warn!(path = %path.display(), error = %err, "the disk does not take the audit log: until a restart its events are only on stderr");
    }
    Ok(output)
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
            metrics::set_global_recorder(recorder).ok().map(|()| {
                // The version of the running process, whatever an update has put on disk since.
                metrics::gauge!("haldir_build_info", "version" => env!("CARGO_PKG_VERSION")).set(1.0);
                handle
            })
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
