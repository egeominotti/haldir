use std::sync::Arc;
use std::time::Duration;

use rand_chacha::ChaCha8Rng;
use rand_chacha::rand_core::{Rng, SeedableRng};
use tokio::io::{AsyncWrite, AsyncWriteExt};
use tokio::sync::{OwnedSemaphorePermit, watch};
use tracing::debug;

use crate::persist::SshState;
use crate::shell_parse::sanitize_ssh_text;

/// No slash, colon or bar: the sanitizer would take some of the lines for an address or a command.
const LETTERS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+-=_.,()[]{}#%*!?^~ ";
const SHORTEST_LINE: usize = 3;
const LONGEST_LINE: usize = 48;
const MIN_UNBOUNDED_TARPIT_INTERVAL: Duration = Duration::from_millis(10);

/// Text without a meaning. A sentence or a counter would be the same on every node, and one search
/// would find them all.
fn random_line(rng: &mut ChaCha8Rng) -> String {
    let below = |rng: &mut ChaCha8Rng, end: usize| rng.next_u32() as usize % end;
    let len = SHORTEST_LINE + below(rng, LONGEST_LINE - SHORTEST_LINE);
    let mut line: String = (0..len).map(|_| char::from(LETTERS[below(rng, LETTERS.len())])).collect();
    if line.starts_with("SSH-") {
        // That would be the banner, and the client would go on.
        line.insert(0, '#');
    }
    line + "\r\n"
}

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
    let mut rng = ChaCha8Rng::from_rng(&mut russh::keys::key::safe_rng());

    loop {
        if *shutdown_rx.borrow() {
            break;
        }
        if state.tarpit_max_lines > 0 && lines_sent >= state.tarpit_max_lines {
            break;
        }

        let safe_line = sanitize_ssh_text(&random_line(&mut rng), &allowed_origin, "\r\n");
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
