use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use tokio::io::{AsyncWrite, AsyncWriteExt};
use tokio::sync::watch;
use tracing::debug;

use crate::persist::SshState;

static TARPIT_SEQ: AtomicU64 = AtomicU64::new(1);

/// Serves slow RFC 4253 §4.2 pre-banner padding lines (`X-Haldir-Pad: ...\r\n`, never
/// prefixed with `SSH-`) bounded strictly by the isolated `ssh_tarpit_permits` bulkhead.
pub(crate) async fn serve_slow_banner_tarpit<S: AsyncWrite + Unpin>(
    mut stream: S,
    state: Arc<SshState>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let Ok(_permit) = state.tarpit_permits.clone().try_acquire_owned() else {
        metrics::counter!("haldir_ssh_tarpit_shed_total").increment(1);
        debug!("SSH slow-banner tarpit bulkhead full; shedding blocked connection");
        let _ = stream.shutdown().await;
        return;
    };

    metrics::counter!("haldir_ssh_tarpit_sessions_total").increment(1);
    let mut lines_sent: usize = 0;

    loop {
        if *shutdown_rx.borrow() {
            break;
        }
        if state.tarpit_max_lines > 0 && lines_sent >= state.tarpit_max_lines {
            break;
        }

        let token = TARPIT_SEQ.fetch_add(1, Ordering::Relaxed);
        let line = format!("X-Haldir-Pad: {token:016x}\r\n");
        if stream.write_all(line.as_bytes()).await.is_err() || stream.flush().await.is_err() {
            break;
        }
        lines_sent = lines_sent.saturating_add(1);

        if state.tarpit_max_lines > 0 && lines_sent >= state.tarpit_max_lines {
            break;
        }

        tokio::select! {
            _ = tokio::time::sleep(state.tarpit_interval) => {}
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
            }
        }
    }

    let _ = stream.shutdown().await;
}
