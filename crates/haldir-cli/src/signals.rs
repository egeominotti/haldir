//! The main loop of the daemon: reloads on `SIGHUP` until it is told to stop.

use std::path::Path;
#[cfg(unix)]
use std::sync::Arc;
#[cfg(unix)]
use std::sync::atomic::{AtomicBool, Ordering};

use tracing::warn;

use crate::error::CliError;
use crate::runtime::HaldirRuntime;
use crate::runtime_wiring::wait_for_shutdown_signal;

/// `SIGHUP`, kept from the moment this exists. Without a handler the signal ends the process, and a
/// service manager may take that for a wanted end, so this is the first thing the daemon makes.
pub struct ReloadSignal {
    #[cfg(unix)]
    came: Arc<AtomicBool>,
    #[cfg(unix)]
    first: Option<signal_hook::SigId>,
    #[cfg(unix)]
    hangup: Option<tokio::signal::unix::Signal>,
}

impl ReloadSignal {
    /// Only remembers the signal until [`ReloadSignal::listen`].
    pub fn install() -> Self {
        #[cfg(unix)]
        {
            let came = Arc::new(AtomicBool::new(false));
            let first = signal_hook::flag::register(signal_hook::consts::SIGHUP, Arc::clone(&came)).ok();
            Self { came, first, hangup: None }
        }
        #[cfg(not(unix))]
        Self {}
    }

    /// Hands the signal over to the Tokio runtime this is called in.
    #[must_use]
    pub fn listen(mut self) -> Self {
        #[cfg(unix)]
        {
            self.hangup = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())
                .map_err(|err| warn!(error = %err, "failed to install SIGHUP handler; hot-reload disabled"))
                .ok();
            if let Some(first) = self.first.take() { signal_hook::low_level::unregister(first); }
        }
        self
    }

    async fn received(&mut self) {
        #[cfg(unix)]
        {
            if self.came.swap(false, Ordering::Relaxed) { return; }
            if let Some(stream) = self.hangup.as_mut() {
                if stream.recv().await.is_some() { return; }
                self.hangup = None;
            }
        }
        std::future::pending().await
    }
}

/// Serves reloads until `SIGINT` or `SIGTERM`. A server that ended by itself is an error: the
/// process then has to end, so that the service manager starts it again.
pub async fn run_until_shutdown_with_reload(
    runtime: &HaldirRuntime,
    config_path: &Path,
    mut reload: ReloadSignal,
) -> Result<(), CliError> {
    let mut shutdown = std::pin::pin!(wait_for_shutdown_signal());
    let mut ended = std::pin::pin!(runtime.a_server_ended());
    loop {
        tokio::select! {
            () = &mut shutdown => return Ok(()),
            name = &mut ended => return Err(CliError::TaskJoin(format!("the {name} ended by itself"))),
            () = reload.received() => {
                if let Err(err) = runtime.reload_from_path(config_path).await {
                    warn!(path = %config_path.display(), error = %err, "SIGHUP reload rejected; continuing with active config");
                }
            }
        }
    }
}
