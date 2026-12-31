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
const MIN_WRITE_TIMEOUT: Duration = Duration::from_secs(5);
const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(1);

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
        let _ = tokio::time::timeout(SHUTDOWN_TIMEOUT, stream.shutdown()).await;
        return None;
    };

    metrics::counter!("haldir_ssh_tarpit_sessions_total").increment(1);
    let allowed_origin = state.policy().http.allowed_origin.clone();
    let effective_interval = if state.tarpit_max_lines == 0 && state.tarpit_interval.is_zero() {
        MIN_UNBOUNDED_TARPIT_INTERVAL
    } else {
        state.tarpit_interval
    };
    let write_timeout = effective_interval.max(MIN_WRITE_TIMEOUT);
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
        let write_ok = tokio::select! {
            res = tokio::time::timeout(write_timeout, async {
                stream.write_all(safe_line.as_str().as_bytes()).await?;
                stream.flush().await
            }) => matches!(res, Ok(Ok(()))),
            _ = shutdown_rx.wait_for(|&stopped| stopped) => false,
        };
        if !write_ok {
            break;
        }
        lines_sent = lines_sent.saturating_add(1);

        if state.tarpit_max_lines > 0 && lines_sent >= state.tarpit_max_lines {
            break;
        }

        tokio::select! {
            _ = tokio::time::sleep(effective_interval) => {}
            _ = shutdown_rx.wait_for(|&stopped| stopped) => break,
        }
    }

    let _ = tokio::time::timeout(SHUTDOWN_TIMEOUT, stream.shutdown()).await;
    Some(permit)
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::pin::Pin;
    use std::sync::Mutex;
    use std::task::{Context, Poll};

    use arc_swap::ArcSwap;
    use haldir_core::{CanaryEngine, Company, HaldirConfig, KeyRing, RouterLimits, RouterState};
    use haldir_enforce::BanTable;
    use tokio::sync::Semaphore;

    use super::*;
    use crate::auth_policy::SshAuthPolicy;
    use crate::logins::Logins;
    use crate::session_limits::{HeldMemory, SessionsPerIp};

    struct StalledWrite {
        stall_shutdown: bool,
    }

    impl AsyncWrite for StalledWrite {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            Poll::Pending
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Pending
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            if self.stall_shutdown {
                Poll::Pending
            } else {
                Poll::Ready(Ok(()))
            }
        }
    }

    fn test_state(interval: Duration) -> Arc<SshState> {
        let policy = HaldirConfig::default();
        let secret = [0x33u8; 32];
        let auth_policy = SshAuthPolicy::from_config(&policy.ssh, &secret);
        let engine = CanaryEngine::new(KeyRing::new(1, [0x42; 32], Vec::new()), Vec::new());
        Arc::new(SshState {
            policy: Arc::new(ArcSwap::from_pointee(policy)),
            auth_policy: Arc::new(ArcSwap::from_pointee(auth_policy)),
            ban_table: Arc::new(BanTable::new(Vec::new())),
            canary_engine: Arc::new(ArcSwap::from_pointee(engine)),
            node_secret: secret,
            company: Arc::new(Company::of(&secret)),
            store: None,
            llm: None,
            router: Arc::new(Mutex::new(RouterState::new(RouterLimits::default()))),
            actors: Arc::new(Mutex::new(HashMap::new())),
            auth_attempts: Arc::new(Mutex::new(HashMap::new())),
            vfs_locks: Mutex::new(HashMap::new()),
            session_permits: Arc::new(Semaphore::new(4)),
            held_memory: HeldMemory::new(1024 * 1024),
            sessions_per_ip: SessionsPerIp::new(4),
            logins: Arc::new(Logins::default()),
            login_grace: Duration::from_secs(10),
            tarpit_permits: Arc::new(Semaphore::new(4)),
            tarpit_interval: interval,
            tarpit_max_lines: 0,
            estimated_llm_tokens: 100,
        })
    }

    #[tokio::test]
    async fn tarpit_exits_on_shutdown_when_write_stalls() {
        let state = test_state(Duration::from_millis(50));
        let (tx, rx) = watch::channel(false);
        let (client_write, _stalled_reader) = tokio::io::duplex(1);
        let task = tokio::spawn(serve_slow_banner_tarpit(client_write, state, rx));
        tokio::time::sleep(Duration::from_millis(50)).await;
        tx.send(true).expect("send shutdown");
        let permit = tokio::time::timeout(Duration::from_millis(500), task)
            .await
            .expect("tarpit must exit promptly on shutdown even when write is stalled")
            .expect("join ok");
        assert!(permit.is_some());
    }

    #[tokio::test]
    async fn tarpit_bounds_stalled_shutdown() {
        let state = test_state(Duration::from_millis(50));
        let (tx, rx) = watch::channel(false);
        let task = tokio::spawn(serve_slow_banner_tarpit(
            StalledWrite { stall_shutdown: true },
            state,
            rx,
        ));
        tokio::time::sleep(Duration::from_millis(50)).await;
        tx.send(true).expect("send shutdown");
        let permit = tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .expect("tarpit must bound stalled stream.shutdown()")
            .expect("join ok");
        assert!(permit.is_some());
    }

    #[tokio::test]
    async fn tarpit_times_out_stalled_write_without_shutdown() {
        let state = test_state(Duration::from_millis(50));
        let (_tx, rx) = watch::channel(false);
        let permit = tokio::time::timeout(
            Duration::from_secs(7),
            serve_slow_banner_tarpit(StalledWrite { stall_shutdown: false }, state, rx),
        )
        .await
        .expect("tarpit must time out stalled writes without shutdown");
        assert!(permit.is_some());
    }
}
