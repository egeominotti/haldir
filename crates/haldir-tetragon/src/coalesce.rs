//! Bounded bookkeeping that keeps a flood of repeated kernel trips from becoming a flood of rows.
//!
//! The first trip of a process, and of each target it touches, goes through the whole pipeline.
//! Repeats only bump a counter, which a periodic summary row reports.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;

use haldir_core::{ActorKey, AuditRecord, CanaryTripRecord, EnforcementAction, HaldirConfig};

use crate::ProcessForensics;

/// Distinct (rule, hook, workload, binary, uid, peer, report only) groups tracked at once.
pub(crate) const MAX_GROUPS: usize = 1024;
/// New pids, and separately new targets, stored one by one per group and window. Separate, so
/// that workers coming and going cannot use up the room for a target never seen before.
pub(crate) const MAX_NEW_PER_WINDOW: usize = 16;
/// First window of a flood; each later one of the same flood is twice as long as the last.
const FIRST_SUMMARY_MS: u64 = 60_000;
const MAX_SUMMARY_MS: u64 = 3_600_000;
/// After this long without an event the flood is over and the next trip is stored in full.
const QUIET_MS: u64 = 300_000;

pub(crate) type GroupKey = [u8; 32];

/// Rows written for the last trip of a group that went through the whole pipeline.
#[derive(Debug, Clone)]
pub(crate) struct StoredTrip {
    pub(crate) trip: CanaryTripRecord,
    pub(crate) audit: AuditRecord,
}

impl StoredTrip {
    pub(crate) fn is_audit_only(&self) -> bool {
        matches!(self.trip.action, EnforcementAction::AuditOnly { .. })
    }
}

#[derive(Debug)]
struct Group {
    pids: Seen,
    targets: Seen,
    stored: Option<Box<StoredTrip>>,
    in_flight: bool,
    /// The next event must go through the whole pipeline (policy reload or failed write).
    stale: bool,
    repeated: u64,
    /// Repeats whose pid or target has no row of its own.
    unlisted: u64,
    last_detail: String,
    window_had_repeats: bool,
    window_start_ms: u64,
    last_seen_ms: u64,
    interval_ms: u64,
}

/// The most recent distinct values of one kind, and how many new ones this window let through.
#[derive(Debug, Default)]
struct Seen {
    values: Vec<u64>,
    admitted: usize,
}

impl Seen {
    fn knows(&self, value: u64) -> bool {
        self.values.contains(&value)
    }

    fn has_room(&self) -> bool {
        self.admitted < MAX_NEW_PER_WINDOW
    }

    fn learn(&mut self, value: u64) {
        if self.knows(value) {
            return;
        }
        if self.values.len() >= MAX_NEW_PER_WINDOW {
            self.values.remove(0);
        }
        self.values.push(value);
        self.admitted += 1;
    }
}

/// Repeats not yet reported, ready to be written as one trip row and one audit row.
#[derive(Debug)]
pub(crate) struct Summary {
    key: GroupKey,
    repeated: u64,
    pub(crate) rows: Box<StoredTrip>,
}

#[derive(Debug)]
pub(crate) enum Admission {
    /// Run the whole pipeline, then call [`TripCoalescer::settle`]. `evicted` is the summary of a
    /// group dropped to make room.
    Process { evicted: Option<Summary> },
    Repeated,
}

#[derive(Debug, Default)]
pub(crate) struct TripCoalescer {
    groups: HashMap<GroupKey, Group>,
    policy: Option<Arc<HaldirConfig>>,
}

impl TripCoalescer {
    /// Decides whether a trip is new. `still_enforced` tells whether the action taken for the
    /// group is still in force: once it has expired or was lifted, the next trip is new again.
    pub(crate) fn admit(
        &mut self,
        key: GroupKey,
        rule: &str,
        forensics: &ProcessForensics,
        policy: &Arc<HaldirConfig>,
        now_ms: u64,
        still_enforced: impl FnOnce(&StoredTrip) -> bool,
    ) -> Admission {
        if !self.policy.as_ref().is_some_and(|known| Arc::ptr_eq(known, policy)) {
            self.policy = Some(Arc::clone(policy));
            self.groups.values_mut().for_each(|group| group.stale = true);
        }
        let pid = forensics.pid.map_or(u64::MAX, u64::from);
        let target = target_id(forensics);
        if let Some(group) = self.groups.get_mut(&key) {
            let quiet = now_ms.saturating_sub(group.last_seen_ms) >= QUIET_MS;
            group.last_seen_ms = now_ms;
            let (new_pid, new_target) = (!group.pids.knows(pid), !group.targets.knows(target));
            let listed = (new_pid && group.pids.has_room()) || (new_target && group.targets.has_room());
            let in_force = group.in_flight || group.stored.as_deref().is_some_and(still_enforced);
            if !quiet && !group.stale && !listed && in_force {
                group.repeated = group.repeated.saturating_add(1);
                group.window_had_repeats = true;
                group.unlisted = group.unlisted.saturating_add(u64::from(new_pid || new_target));
                group.last_detail = forensics.describe(rule);
                return Admission::Repeated;
            }
            group.pids.learn(pid);
            group.targets.learn(target);
            group.stale = false;
            group.in_flight = true;
            return Admission::Process { evicted: None };
        }
        let evicted = self.make_room();
        let (mut pids, mut targets) = (Seen::default(), Seen::default());
        pids.learn(pid);
        targets.learn(target);
        self.groups.insert(key, Group {
            pids,
            targets,
            stored: None,
            in_flight: true,
            stale: false,
            repeated: 0,
            unlisted: 0,
            last_detail: String::new(),
            window_had_repeats: false,
            window_start_ms: now_ms,
            last_seen_ms: now_ms,
            interval_ms: FIRST_SUMMARY_MS,
        });
        Admission::Process { evicted }
    }

    /// Reports the outcome of a processed trip; `None` means nothing durable was written.
    pub(crate) fn settle(&mut self, key: &GroupKey, stored: Option<StoredTrip>) {
        let Some(group) = self.groups.get_mut(key) else { return };
        group.in_flight = false;
        match stored {
            Some(rows) => group.stored = Some(Box::new(rows)),
            None => group.stale = true,
        }
    }

    /// Takes the summaries that are due (all of them with `force`) and forgets finished floods.
    pub(crate) fn take_due(&mut self, now_ms: u64, force: bool) -> Vec<Summary> {
        let mut due = Vec::new();
        self.groups.retain(|key, group| {
            let quiet = now_ms.saturating_sub(group.last_seen_ms) >= QUIET_MS;
            let elapsed = now_ms.saturating_sub(group.window_start_ms) >= group.interval_ms;
            if group.repeated > 0 && (force || quiet || elapsed) {
                match group.summarize(*key, now_ms) {
                    // Kept until the next round, in case the row cannot be written.
                    Some(summary) => due.push(summary),
                    None if quiet => {
                        tracing::warn!(repeated = group.repeated, detail = %group.last_detail, "kernel trips never stored");
                        return false;
                    }
                    None => return true,
                }
                group.next_window(now_ms);
                return true;
            }
            if elapsed {
                group.next_window(now_ms);
            }
            group.in_flight || !quiet
        });
        due
    }

    /// Gives back the count of a summary that could not be written.
    pub(crate) fn restore(&mut self, summary: &Summary) -> bool {
        self.groups.get_mut(&summary.key).is_some_and(|group| {
            group.repeated = group.repeated.saturating_add(summary.repeated);
            true
        })
    }

    fn make_room(&mut self) -> Option<Summary> {
        if self.groups.len() < MAX_GROUPS {
            return None;
        }
        // Prefer a group with nothing left to report, then the one idle for longest.
        let victim = self
            .groups
            .iter()
            .min_by_key(|(_, g)| (g.repeated > 0, g.last_seen_ms))
            .map(|(key, _)| *key)?;
        let mut group = self.groups.remove(&victim)?;
        let last_seen_ms = group.last_seen_ms;
        group.summarize(victim, last_seen_ms)
    }
}

impl Group {
    fn next_window(&mut self, now_ms: u64) {
        let was_full = !self.pids.has_room() || !self.targets.has_room();
        self.interval_ms = if was_full || self.window_had_repeats {
            self.interval_ms.saturating_mul(2).min(MAX_SUMMARY_MS)
        } else {
            FIRST_SUMMARY_MS
        };
        self.window_had_repeats = false;
        self.window_start_ms = now_ms;
        self.pids.admitted = 0;
        self.targets.admitted = 0;
    }

    fn summarize(&mut self, key: GroupKey, now_ms: u64) -> Option<Summary> {
        if self.repeated == 0 {
            return None;
        }
        let mut rows = self.stored.clone()?;
        let repeated = std::mem::take(&mut self.repeated);
        let unlisted = std::mem::take(&mut self.unlisted);
        let note = if unlisted > 0 { format!("unlisted={unlisted} ") } else { String::new() };
        rows.trip.timestamp_ms = now_ms;
        rows.audit.timestamp_ms = now_ms;
        let base = rows.audit.reason.split(" (").next().unwrap_or_default();
        rows.audit.reason = format!(
            "{base} (repeated={repeated} {note}window_secs={} last: {})",
            now_ms.saturating_sub(self.window_start_ms) / 1_000,
            self.last_detail,
        );
        Some(Summary { key, repeated, rows })
    }
}

/// Everything that makes two trips "the same" apart from pid and target. One policy can both
/// report and trip a canary (`report_only` or not); the first must never stand in for the second.
pub(crate) fn group_key(
    rule: &str,
    workload: &ActorKey,
    remote_ip: Option<IpAddr>,
    report_only: bool,
    forensics: &ProcessForensics,
) -> GroupKey {
    let mut hasher = blake3::Hasher::new();
    let actor = format!("{workload:?}|{remote_ip:?}|{:?}|{report_only}", forensics.uid);
    let (hook, binary) = (forensics.hook.as_deref(), forensics.binary.as_deref());
    for part in [rule, &actor, hook.unwrap_or_default(), binary.unwrap_or_default()] {
        hasher.update(&(part.len() as u64).to_le_bytes());
        hasher.update(part.as_bytes());
    }
    *hasher.finalize().as_bytes()
}

fn target_id(forensics: &ProcessForensics) -> u64 {
    let digest = blake3::hash(forensics.target.as_deref().unwrap_or_default().as_bytes());
    let mut head = [0u8; 8];
    head.copy_from_slice(&digest.as_bytes()[..8]);
    u64::from_le_bytes(head)
}

#[cfg(test)]
mod tests;
