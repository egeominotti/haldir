use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use tokio::io::{AsyncWrite, AsyncWriteExt};
use tokio::sync::{OwnedSemaphorePermit, watch};
use tracing::debug;

use crate::persist::SshState;
use crate::shell_parse::sanitize_ssh_text;

static TARPIT_SEQ: AtomicU64 = AtomicU64::new(1);
const SAFE_TARPIT_FALLBACK: &str = "# notice: pre-auth-queue-0000000000000000\r\n";
const MIN_UNBOUNDED_TARPIT_INTERVAL: Duration = Duration::from_millis(10);

/// Serves slow RFC 4253 §4.2 pre-banner lines (never prefixed with `SSH-` and carrying zero
/// product fingerprint) bounded strictly by the isolated `ssh_tarpit_permits` bulkhead. Returns the
/// permit, to be kept until the connection is over.
pub(crate) async fn serve_slow_banner_tarpit<S: AsyncWrite + Unpin>(
    mut stream: S,
    state: Arc<SshState>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Option<OwnedSemaphorePermit> {
    let Ok(permit) = state.tarpit_permits.clone().try_acquire_owned() else {
        metrics::counter!("haldir_ssh_tarpit_shed_total").increment(1);
        debug!("SSH slow-banner tarpit bulkhead full; shedding blocked connection");
        let _ = stream.shutdown().await;
        return None;
    };

    metrics::counter!("haldir_ssh_tarpit_sessions_total").increment(1);
    let allowed_origin = state.policy().http.allowed_origin.clone();
    let effective_interval = if state.tarpit_max_lines == 0 && state.tarpit_interval.is_zero() {
        MIN_UNBOUNDED_TARPIT_INTERVAL
    } else {
        state.tarpit_interval
    };
    let mut lines_sent: usize = 0;

    loop {
        if *shutdown_rx.borrow() {
            break;
        }
        if state.tarpit_max_lines > 0 && lines_sent >= state.tarpit_max_lines {
            break;
        }

        let token = TARPIT_SEQ.fetch_add(1, Ordering::Relaxed);
        let raw = format!("# notice: pre-auth-queue-{token:016x}\r\n");
        let safe_line = sanitize_ssh_text(&raw, &allowed_origin, SAFE_TARPIT_FALLBACK);
        if stream.write_all(safe_line.as_str().as_bytes()).await.is_err()
            || stream.flush().await.is_err()
        {
            break;
        }
        lines_sent = lines_sent.saturating_add(1);

        if state.tarpit_max_lines > 0 && lines_sent >= state.tarpit_max_lines {
            break;
        }

        tokio::select! {
            _ = tokio::time::sleep(effective_interval) => {}
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
            }
        }
    }

    let _ = stream.shutdown().await;
    Some(permit)
}
