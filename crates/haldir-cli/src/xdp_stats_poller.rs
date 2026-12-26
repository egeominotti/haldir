use std::sync::Arc;
use std::time::Duration;

use haldir_enforce::{Enforcer, XdpStats};
use tokio::sync::watch;
use tokio::task::JoinHandle;

const XDP_POLL_INTERVAL: Duration = Duration::from_secs(2);
/// Expired prefixes are removed once in this many polls: it reads whole maps under their lock.
const POLLS_PER_PURGE: u64 = 30;

/// Spawns a periodic task that reads kernel XDP `PerCpuArray` packet counters from active
/// eBPF enforcers and exports monotonic deltas as Prometheus `haldir_xdp_packets_total`.
/// Every [`POLLS_PER_PURGE`] polls it also removes expired entries from the maps.
/// The pinned map outlives the daemon, so the first poll exports everything counted since boot.
pub(crate) fn spawn_xdp_stats_poller(
    enforcers: &[Arc<dyn Enforcer>],
    shutdown_rx: &watch::Receiver<bool>,
    tasks: &mut Vec<JoinHandle<()>>,
) {
    let xdp_sources: Vec<Arc<dyn Enforcer>> = enforcers
        .iter()
        .filter(|e| e.xdp_stats().is_some())
        .cloned()
        .collect();
    if xdp_sources.is_empty() {
        return;
    }
    let mut rx = shutdown_rx.clone();
    tasks.push(tokio::spawn(async move {
        let mut prev = XdpStats::default();
        let mut polls = 0u64;
        loop {
            let sources = xdp_sources.clone();
            polls = polls.wrapping_add(1);
            if let Ok(curr) = tokio::task::spawn_blocking(move || poll(&sources, polls)).await {
                emit_xdp_stats_delta(&mut prev, curr);
            }
            if *rx.borrow() {
                break;
            }
            tokio::select! {
                () = tokio::time::sleep(XDP_POLL_INTERVAL) => {}
                changed = rx.changed() => {
                    if changed.is_err() || *rx.borrow() {
                        break;
                    }
                }
            }
        }
    }));
}

/// The `polls`-th poll, counted from 1.
fn poll(enforcers: &[Arc<dyn Enforcer>], polls: u64) -> XdpStats {
    if polls.is_multiple_of(POLLS_PER_PURGE) {
        enforcers.iter().for_each(|enforcer| enforcer.purge_expired());
    }
    sum_xdp_stats(enforcers)
}

fn sum_xdp_stats(enforcers: &[Arc<dyn Enforcer>]) -> XdpStats {
    let mut acc = XdpStats::default();
    for enforcer in enforcers {
        if let Some(sample) = enforcer.xdp_stats() {
            acc = acc.saturating_add(sample);
        }
    }
    acc
}

pub(crate) fn emit_xdp_stats_delta(prev: &mut XdpStats, curr: XdpStats) {
    let items = [
        ("pass", "v4", curr.pass_v4.saturating_sub(prev.pass_v4)),
        ("drop", "v4", curr.drop_v4.saturating_sub(prev.drop_v4)),
        ("tarpit_pass", "v4", curr.tarpit_pass_v4.saturating_sub(prev.tarpit_pass_v4)),
        ("pass", "v6", curr.pass_v6.saturating_sub(prev.pass_v6)),
        ("drop", "v6", curr.drop_v6.saturating_sub(prev.drop_v6)),
        ("tarpit_pass", "v6", curr.tarpit_pass_v6.saturating_sub(prev.tarpit_pass_v6)),
    ];
    for (action, ip_version, delta) in items {
        if delta > 0 {
            metrics::counter!(
                "haldir_xdp_packets_total",
                "action" => action,
                "ip_version" => ip_version
            )
            .increment(delta);
        }
    }
    *prev = curr;
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Counts how often it is asked to purge.
    #[derive(Default)]
    struct Purged(std::sync::atomic::AtomicUsize);

    impl Enforcer for Purged {
        fn name(&self) -> &'static str {
            "purged"
        }
        fn execute<'a>(
            &'a self,
            _cmd: &'a haldir_core::EnforcementCommand,
        ) -> std::pin::Pin<Box<dyn Future<Output = Result<(), haldir_enforce::EnforceError>> + Send + 'a>> {
            Box::pin(async { Ok(()) })
        }
        fn purge_expired(&self) {
            self.0.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
    }

    #[test]
    fn expired_entries_are_purged_about_once_a_minute() {
        let xdp = Arc::new(Purged::default());
        let sources: Vec<Arc<dyn Enforcer>> = vec![Arc::clone(&xdp) as _];
        for polls in 1..=90 {
            poll(&sources, polls);
        }
        assert_eq!(xdp.0.load(std::sync::atomic::Ordering::Relaxed), 3);
        assert_eq!(XDP_POLL_INTERVAL.as_secs() * POLLS_PER_PURGE, 60);
    }

    #[test]
    fn xdp_stats_delta_advances_previous_snapshot_monotonically() {
        let mut prev = XdpStats::default();
        let sample = XdpStats {
            pass_v4: 10,
            drop_v4: 3,
            tarpit_pass_v4: 2,
            pass_v6: 4,
            drop_v6: 7,
            tarpit_pass_v6: 1,
        };
        emit_xdp_stats_delta(&mut prev, sample);
        assert_eq!(prev, sample);
    }
}
