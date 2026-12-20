use std::sync::Arc;
use std::time::Duration;

use haldir_enforce::{Enforcer, XdpStats};
use tokio::sync::watch;
use tokio::task::JoinHandle;

const XDP_POLL_INTERVAL: Duration = Duration::from_secs(2);

/// Spawns a periodic task that reads kernel XDP `PerCpuArray` packet counters from active
/// eBPF enforcers and exports monotonic deltas as Prometheus `haldir_xdp_packets_total`.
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
        loop {
            let sources = xdp_sources.clone();
            if let Ok(curr) = tokio::task::spawn_blocking(move || sum_xdp_stats(&sources)).await {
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
