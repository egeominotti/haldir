use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::Path;
use std::sync::{Arc, Mutex, OnceLock};

use haldir_core::{LogFormat, ObservabilityConfig};
use haldir_http::MetricsRenderer;
use metrics_exporter_prometheus::{PrometheusBuilder, PrometheusHandle};
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;
use tracing_subscriber::{EnvFilter, fmt};

use crate::error::CliError;

static PROM_HANDLE: OnceLock<PrometheusHandle> = OnceLock::new();

#[derive(Clone)]
struct SharedFileWriter(Arc<Mutex<File>>);

impl Write for SharedFileWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let mut guard = self.0.lock().unwrap_or_else(|e| e.into_inner());
        guard.write(buf)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        let mut guard = self.0.lock().unwrap_or_else(|e| e.into_inner());
        guard.flush()
    }
}

/// Initializes structured JSONL (or pretty) logging and optional append-only audit JSONL file.
pub fn init_tracing(cfg: &ObservabilityConfig) -> Result<(), CliError> {
    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new(cfg.log_level.as_str()));

    let file_writer = if let Some(path_str) = cfg.audit_jsonl_path.as_deref() {
        let path = Path::new(path_str);
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent).map_err(|err| CliError::io(parent, err))?;
        }
        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .map_err(|err| CliError::io(path, err))?;
        Some(SharedFileWriter(Arc::new(Mutex::new(file))))
    } else {
        None
    };

    match (cfg.log_format, file_writer) {
        (LogFormat::Json, Some(writer)) => {
            let stdout_layer = fmt::layer().json().with_writer(std::io::stderr);
            let file_layer = fmt::layer()
                .json()
                .with_ansi(false)
                .with_writer(move || writer.clone());
            let _ = tracing_subscriber::registry()
                .with(filter)
                .with(stdout_layer)
                .with(file_layer)
                .try_init();
        }
        (LogFormat::Json, None) => {
            let stdout_layer = fmt::layer().json().with_writer(std::io::stderr);
            let _ = tracing_subscriber::registry()
                .with(filter)
                .with(stdout_layer)
                .try_init();
        }
        (LogFormat::Pretty, Some(writer)) => {
            let stdout_layer = fmt::layer().with_writer(std::io::stderr);
            let file_layer = fmt::layer()
                .json()
                .with_ansi(false)
                .with_writer(move || writer.clone());
            let _ = tracing_subscriber::registry()
                .with(filter)
                .with(stdout_layer)
                .with(file_layer)
                .try_init();
        }
        (LogFormat::Pretty, None) => {
            let stdout_layer = fmt::layer().with_writer(std::io::stderr);
            let _ = tracing_subscriber::registry()
                .with(filter)
                .with(stdout_layer)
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

    if let Some(existing) = PROM_HANDLE.get() {
        let handle = existing.clone();
        return Some(Arc::new(move || handle.render()));
    }

    let recorder = PrometheusBuilder::new().build_recorder();
    let handle = recorder.handle();
    if metrics::set_global_recorder(recorder).is_ok() {
        let _ = PROM_HANDLE.set(handle.clone());
        return Some(Arc::new(move || handle.render()));
    }

    PROM_HANDLE.get().map(|existing| {
        let handle = existing.clone();
        Arc::new(move || handle.render()) as MetricsRenderer
    })
}
