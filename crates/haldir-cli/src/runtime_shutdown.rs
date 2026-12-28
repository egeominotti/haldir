//! The end of the daemon: when it is told to stop, and when a part of it stops by itself.

use std::time::Duration;

use haldir_enforce::OutboxWorker;
use tokio::sync::watch;
use tracing::{info, warn};

use crate::error::CliError;
use crate::runtime::HaldirRuntime;
use crate::runtime_wiring::now_unix_ms;

const SHUTDOWN_DEADLINE: Duration = Duration::from_secs(5);

/// Lives as long as a task that the daemon cannot work without, and reports if the task ends
/// while nobody asked the daemon to stop.
pub(crate) struct Vital {
    pub(crate) name: &'static str,
    pub(crate) stopping: watch::Receiver<bool>,
    pub(crate) ended: watch::Sender<Option<&'static str>>,
}

impl Drop for Vital {
    fn drop(&mut self) {
        if !*self.stopping.borrow() { self.ended.send_replace(Some(self.name)); }
    }
}

impl HaldirRuntime {
    /// Returns the name of a vital task once it ended without a request to stop.
    pub async fn a_server_ended(&self) -> &'static str {
        let mut ended = self.vital_ended.clone();
        match ended.wait_for(Option::is_some).await.ok().and_then(|name| *name) {
            Some(name) => name,
            None => std::future::pending().await,
        }
    }

    /// Signals shutdown, awaits all listeners/workers, drains pending outbox rows once,
    /// and closes SQLite WAL with a passive checkpoint.
    pub async fn shutdown(self) -> Result<(), CliError> {
        metrics::gauge!("haldir_runtime_up").set(0.0);
        let _ = self.shutdown_tx.send(true);
        let mut tasks = self.tasks;
        let joined = tokio::time::timeout(SHUTDOWN_DEADLINE, async {
            while let Some(task) = tasks.last_mut() {
                if let Err(err) = task.await {
                    warn!(error = %err, "background runtime task failed during shutdown");
                }
                tasks.pop();
            }
        })
        .await;
        if joined.is_err() {
            warn!("shutdown task join deadline exceeded; aborting remaining tasks");
            for task in &tasks { task.abort(); }
            let _ = tokio::time::timeout(Duration::from_millis(250), async {
                for task in tasks { let _ = task.await; }
            }).await;
        }
        let drain_worker = OutboxWorker::new(self.store.clone(), self.final_enforcers, self.backoff_cfg)
            .with_enforcer_timeout(SHUTDOWN_DEADLINE);
        match tokio::time::timeout(SHUTDOWN_DEADLINE, drain_worker.run_once(now_unix_ms())).await {
            Ok(Ok(_)) => {}
            Ok(Err(err)) => warn!(error = %err, "final outbox drain encountered errors"),
            Err(_) => warn!("final outbox drain timed out during shutdown"),
        }
        if let Some(pm) = &self.persistent_metrics { pm.flush(&self.store, now_unix_ms()).await; }
        self.store.close_async().await?;
        info!("haldir runtime stopped cleanly");
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use haldir_core::{HaldirConfig, KeyRing};

    use super::*;
    use crate::runtime::RuntimeOptions;
    use crate::secrets::LoadedSecrets;

    async fn runtime() -> HaldirRuntime {
        let cfg = HaldirConfig::from_toml(
            "[http]\nlisten_addr = \"127.0.0.1:0\"\nadmin_listen_addr = \"127.0.0.1:0\"\n[ssh]\nenabled = false\n\
             [storage]\nsqlite_path = \":memory:\"\n",
        )
        .expect("config");
        let secrets = LoadedSecrets::from_parts(KeyRing::new(1, [1; 32], Vec::new()), [2; 32], None, None, None);
        let opts = RuntimeOptions { quiet: true, install_metrics: false };
        HaldirRuntime::start(cfg, secrets, opts).await.expect("start")
    }

    /// Without its web server the daemon protects nothing, so it must not go on as if it did.
    #[tokio::test]
    async fn a_server_that_ends_by_itself_is_reported() {
        for (task, name) in [(0, "HTTP server"), (1, "delivery of bans")] {
            let runtime = runtime().await;
            let limit = Duration::from_millis(300);
            assert!(tokio::time::timeout(limit, runtime.a_server_ended()).await.is_err(), "all is well");
            runtime.tasks[task].abort();
            let ended = tokio::time::timeout(Duration::from_secs(10), runtime.a_server_ended()).await;
            assert_eq!(ended.expect("reported"), name);
            let _ = runtime.shutdown().await;
        }
    }

    #[tokio::test]
    async fn a_requested_stop_is_not_a_failure() {
        let runtime = runtime().await;
        let ended = runtime.vital_ended.clone();
        runtime.shutdown().await.expect("shutdown");
        assert_eq!(*ended.borrow(), None);
    }
}
