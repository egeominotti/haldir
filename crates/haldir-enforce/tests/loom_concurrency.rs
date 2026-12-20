//! Exhaustive `loom` deterministic concurrency model-checking proofs for Haldir's
//! hot-path concurrency invariants:
//!
//! 1. Strict acyclic lock ordering (`actors -> BanTable::write_mu`) with lock-free
//!    atomic snapshot reads — zero deadlocks and zero split-brain states across
//!    every possible thread interleaving.
//! 2. Monotonic unban tombstones under `BanTable::write_mu` — stale outbox replays
//!    (`ts <= unbanned_at`) NEVER resurrect an unbanned IP while fresh post-unban
//!    commands (`ts > unbanned_at`) ALWAYS take effect.
//! 3. Bounded RAII per-IP connection limiter (`PerIpConnLimiter`) — active holder
//!    count NEVER exceeds `cap`, NEVER underflows, and ALWAYS cleans up the map
//!    entry to `0` after all guards drop.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize as GhostAtomicUsize, Ordering as GhostOrdering};

use haldir_enforce::BanVerdict;
use loom::sync::Mutex;
use loom::sync::atomic::{AtomicU64, Ordering};
use loom::thread;

/// Bit-packed immutable single-IP snapshot mirroring `ArcSwap<BanSnapshot>` publication
/// with zero `unsafe` so `loom` exhaustively explores every Acquire/Release interleaving.
///
/// Layout (u64):
/// - bits  0..2  : verdict (`0 = Allow`, `1 = Drop`, `2 = Tarpit`)
/// - bits  2..18 : `rule_created_at` (u16)
/// - bits 18..34 : `rule_expires_at` (u16)
/// - bits 34..50 : `tombstone_ts` (u16)
/// - bit  50     : `has_tombstone` (0 or 1)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PackedSnapshot {
    verdict: BanVerdict,
    rule_created_at: u16,
    rule_expires_at: u16,
    tombstone_ts: u16,
    has_tombstone: bool,
}

impl PackedSnapshot {
    const fn empty() -> Self {
        Self {
            verdict: BanVerdict::Allow,
            rule_created_at: 0,
            rule_expires_at: 0,
            tombstone_ts: 0,
            has_tombstone: false,
        }
    }

    const fn encode(self) -> u64 {
        let tag: u64 = match self.verdict {
            BanVerdict::Allow => 0,
            BanVerdict::Drop => 1,
            BanVerdict::Tarpit => 2,
        };
        let tomb_flag: u64 = if self.has_tombstone { 1 } else { 0 };
        tag | ((self.rule_created_at as u64) << 2)
            | ((self.rule_expires_at as u64) << 18)
            | ((self.tombstone_ts as u64) << 34)
            | (tomb_flag << 50)
    }

    fn decode(bits: u64) -> Self {
        let verdict = match bits & 0b11 {
            0 => BanVerdict::Allow,
            1 => BanVerdict::Drop,
            2 => BanVerdict::Tarpit,
            other => panic!("corrupt atomic BanSnapshot verdict tag: {other}"),
        };
        Self {
            verdict,
            rule_created_at: ((bits >> 2) & 0xFFFF) as u16,
            rule_expires_at: ((bits >> 18) & 0xFFFF) as u16,
            tombstone_ts: ((bits >> 34) & 0xFFFF) as u16,
            has_tombstone: ((bits >> 50) & 1) == 1,
        }
    }

    fn assert_invariants(self) {
        if self.verdict != BanVerdict::Allow {
            assert!(
                self.rule_expires_at > self.rule_created_at,
                "active ban must have expires_at > created_at: {self:?}"
            );
            if self.has_tombstone {
                assert!(
                    self.rule_created_at > self.tombstone_ts,
                    "stale pre-unban rule coexisted with newer tombstone: {self:?}"
                );
            }
        }
    }

    fn verdict_at(self, now: u16) -> BanVerdict {
        if self.verdict != BanVerdict::Allow && now < self.rule_expires_at {
            self.verdict
        } else {
            BanVerdict::Allow
        }
    }
}

/// Loom-instrumented model of `BanTable`'s single-writer `write_mu` + lock-free atomic
/// snapshot publication (`apply_to_snapshot` + `unban_ip_at` semantics).
struct LoomBanTable {
    write_mu: Mutex<()>,
    snapshot: AtomicU64,
}

impl LoomBanTable {
    fn new() -> Self {
        Self {
            write_mu: Mutex::new(()),
            snapshot: AtomicU64::new(PackedSnapshot::empty().encode()),
        }
    }

    fn load_snapshot(&self) -> PackedSnapshot {
        let snap = PackedSnapshot::decode(self.snapshot.load(Ordering::Acquire));
        snap.assert_invariants();
        snap
    }

    fn check_lock_free(&self, now: u16) -> BanVerdict {
        self.load_snapshot().verdict_at(now)
    }

    /// Mirrors `BanTable::apply` (`apply.rs`): serializes under `write_mu`, rejects rules
    /// superseded by a monotonic unban tombstone (`created_at <= tombstone_ts`) or older
    /// than the currently active rule, and atomically publishes the next snapshot.
    fn apply(&self, verdict: BanVerdict, created_at: u16, ttl: u16, now: u16) -> bool {
        let _guard = self.write_mu.lock().unwrap_or_else(|e| e.into_inner());
        let mut next = PackedSnapshot::decode(self.snapshot.load(Ordering::Relaxed));
        if next.has_tombstone && created_at <= next.tombstone_ts {
            return false;
        }
        let expires_at = created_at.saturating_add(ttl);
        if now >= expires_at {
            return false;
        }
        let has_active = next.verdict != BanVerdict::Allow && now < next.rule_expires_at;
        if has_active && created_at < next.rule_created_at {
            return false;
        }
        if has_active && created_at == next.rule_created_at {
            let merged_verdict =
                if next.verdict == BanVerdict::Tarpit || verdict == BanVerdict::Tarpit {
                    BanVerdict::Tarpit
                } else {
                    verdict
                };
            next.verdict = merged_verdict;
            next.rule_expires_at = next.rule_expires_at.max(expires_at);
        } else {
            next.verdict = verdict;
            next.rule_created_at = created_at;
            next.rule_expires_at = if has_active {
                next.rule_expires_at.max(expires_at)
            } else {
                expires_at
            };
        }
        next.assert_invariants();
        self.snapshot.store(next.encode(), Ordering::Release);
        true
    }

    /// Mirrors `BanTable::unban_ip_at` (`ops.rs`): serializes under `write_mu`, removes
    /// any active rule, records a monotonic unban tombstone, and publishes atomically.
    fn unban_ip_at(&self, unbanned_at: u16) {
        let _guard = self.write_mu.lock().unwrap_or_else(|e| e.into_inner());
        let mut next = PackedSnapshot::decode(self.snapshot.load(Ordering::Relaxed));
        next.verdict = BanVerdict::Allow;
        next.rule_created_at = 0;
        next.rule_expires_at = 0;
        next.tombstone_ts = if next.has_tombstone {
            next.tombstone_ts.max(unbanned_at)
        } else {
            unbanned_at
        };
        next.has_tombstone = true;
        next.assert_invariants();
        self.snapshot.store(next.encode(), Ordering::Release);
    }
}

/// Loom-instrumented mirror of `crates/haldir-http/src/http_guards.rs::PerIpConnLimiter`.
///
/// Uses a single `Arc<LoomPerIpConnLimiter>` at the call site and a lifetime-bound RAII
/// guard so `loom` exhaustively explores every real mutex lock/unlock interleaving without
/// redundant nested `Arc` reference-count branches.
struct LoomPerIpConnLimiter {
    counts: Mutex<HashMap<IpAddr, usize>>,
}

struct LoomPerIpConnGuard<'a> {
    limiter: &'a LoomPerIpConnLimiter,
    ip: IpAddr,
}

impl LoomPerIpConnLimiter {
    fn new() -> Self {
        Self {
            counts: Mutex::new(HashMap::new()),
        }
    }

    fn try_acquire(&self, ip: IpAddr, limit: usize) -> Option<LoomPerIpConnGuard<'_>> {
        let cap = limit.max(1);
        let mut guard = self.counts.lock().unwrap_or_else(|e| e.into_inner());
        let current = guard.get(&ip).copied().unwrap_or(0);
        assert!(current <= cap, "map count {current} exceeded cap {cap}");
        if current >= cap {
            return None;
        }
        let next = current.saturating_add(1);
        assert!(next <= cap, "incremented count {next} exceeded cap {cap}");
        guard.insert(ip, next);
        Some(LoomPerIpConnGuard { limiter: self, ip })
    }

    fn count(&self, ip: &IpAddr) -> usize {
        self.counts
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(ip)
            .copied()
            .unwrap_or(0)
    }

    fn is_empty(&self) -> bool {
        self.counts
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_empty()
    }
}

impl Drop for LoomPerIpConnGuard<'_> {
    fn drop(&mut self) {
        let mut guard = self
            .limiter
            .counts
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let Some(count) = guard.get_mut(&self.ip) else {
            panic!("per-IP limiter underflow: missing entry on RAII guard drop");
        };
        assert!(*count >= 1, "per-IP limiter underflow: zero count on drop");
        if *count == 1 {
            guard.remove(&self.ip);
        } else {
            *count -= 1;
        }
    }
}

#[test]
fn loom_acyclic_lock_order_actors_before_ban_table_no_deadlock() {
    loom::model(|| {
        let ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 42));
        let actors: Arc<Mutex<HashMap<IpAddr, u32>>> = Arc::new(Mutex::new(HashMap::new()));
        let table = Arc::new(LoomBanTable::new());

        // Seed an initial banned actor before concurrent ban/unban/read contention.
        {
            let mut a = actors.lock().unwrap_or_else(|e| e.into_inner());
            a.insert(ip, 1);
            assert!(table.apply(BanVerdict::Drop, 50, 500, 60));
        }

        // Writer 1 (mirrors `persist.rs::evaluate_and_apply`): acquires `actors -> write_mu`.
        let actors_w1 = Arc::clone(&actors);
        let table_w1 = Arc::clone(&table);
        let t_ban = thread::spawn(move || {
            let mut a = actors_w1.lock().unwrap_or_else(|e| e.into_inner());
            let entry = a.entry(ip).or_insert(0);
            *entry = entry.saturating_add(1);
            // Fresh ban at ts=200 (> unban tombstone ts=100) while holding `actors`.
            let applied = table_w1.apply(BanVerdict::Tarpit, 200, 500, 210);
            assert!(applied, "fresh post-unban ts=200 must apply cleanly");
        });

        // Writer 2 (mirrors `admin_ops.rs::clear_ip_memory_state`): acquires `actors -> write_mu`.
        let actors_w2 = Arc::clone(&actors);
        let table_w2 = Arc::clone(&table);
        let t_unban = thread::spawn(move || {
            let mut a = actors_w2.lock().unwrap_or_else(|e| e.into_inner());
            a.remove(&ip);
            table_w2.unban_ip_at(100);
        });

        // Reader (mirrors `BanTable::check`): completely lock-free atomic snapshot read.
        let table_r = Arc::clone(&table);
        let t_reader = thread::spawn(move || {
            let verdict = table_r.check_lock_free(210);
            assert!(
                matches!(verdict, BanVerdict::Allow | BanVerdict::Drop | BanVerdict::Tarpit),
                "unexpected verdict from lock-free snapshot: {verdict:?}"
            );
        });

        t_ban.join().expect("ban writer panicked");
        t_unban.join().expect("unban writer panicked");
        t_reader.join().expect("lock-free reader panicked");

        // Cross-table consistency: because both writers serialize on `actors -> write_mu`,
        // `actors` and `BanTable` can never end in a split-brain state.
        let actor_present = actors
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains_key(&ip);
        let final_verdict = table.check_lock_free(210);
        if actor_present {
            assert_eq!(
                final_verdict,
                BanVerdict::Tarpit,
                "if ban writer committed second, actor and Tarpit verdict must both be present"
            );
        } else {
            assert_eq!(
                final_verdict,
                BanVerdict::Allow,
                "if unban writer committed second, actor and BanTable entry must both be cleared"
            );
        }
    });
}

#[test]
fn loom_unban_tombstone_blocks_stale_outbox_replay_allows_fresh_ban() {
    loom::model(|| {
        let table = Arc::new(LoomBanTable::new());

        // Seed active ban at ts=40 before the unban + stale outbox replay race begins.
        assert!(table.apply(BanVerdict::Drop, 40, 500, 45));
        assert_eq!(table.check_lock_free(45), BanVerdict::Drop);

        // Thread B: stale outbox replay (`ts = 50 <= unban ts = 100`) racing concurrently
        // across the entire unban and fresh-ban lifecycle.
        let table_stale = Arc::clone(&table);
        let t_stale = thread::spawn(move || {
            let _ = table_stale.apply(BanVerdict::Drop, 50, 500, 120);
        });

        // Thread A: operator unban (`ts = 100`) clears the IP and sets tombstone = 100.
        let table_unban = Arc::clone(&table);
        let t_unban = thread::spawn(move || {
            table_unban.unban_ip_at(100);
        });

        // Once Thread A has completed `unban_ip_at(100)`, Thread B's stale `ts = 50` replay
        // MUST NEVER resurrect the IP — whether B ran before A, after A, or has not run yet.
        t_unban.join().expect("unban thread panicked");
        assert_eq!(
            table.check_lock_free(150),
            BanVerdict::Allow,
            "stale ts=50 outbox replay must never resurrect IP after unban_ip_at(100)"
        );

        // Thread C: fresh post-unban enforcement (`ts = 200 > tombstone 100`) racing
        // concurrently with any still-in-flight stale `ts = 50` replay.
        let table_fresh = Arc::clone(&table);
        let t_fresh = thread::spawn(move || {
            let applied = table_fresh.apply(BanVerdict::Tarpit, 200, 500, 210);
            assert!(applied, "fresh post-unban ts=200 command must always apply");
        });

        t_fresh.join().expect("fresh ban thread panicked");
        t_stale.join().expect("stale replay thread panicked");

        let final_snap = table.load_snapshot();
        assert_eq!(
            final_snap.verdict_at(210),
            BanVerdict::Tarpit,
            "fresh post-unban ts=200 ban must always take effect"
        );
        assert_eq!(final_snap.rule_created_at, 200);
        assert!(final_snap.has_tombstone);
        assert_eq!(final_snap.tombstone_ts, 100);
    });
}

#[test]
fn loom_per_ip_conn_limiter_never_exceeds_cap_and_cleans_up() {
    loom::model(|| {
        const CAP: usize = 2;
        let ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9));
        let limiter = Arc::new(LoomPerIpConnLimiter::new());
        // Ghost counters (outside loom's preemption set) independently assert live
        // guard bounds across 100% of real `PerIpConnLimiter` mutex interleavings.
        let active_holders = Arc::new(GhostAtomicUsize::new(0));
        let acquired_total = Arc::new(GhostAtomicUsize::new(0));

        let mut handles = Vec::with_capacity(3);
        for _ in 0..3 {
            let limiter = Arc::clone(&limiter);
            let active_holders = Arc::clone(&active_holders);
            let acquired_total = Arc::clone(&acquired_total);
            handles.push(thread::spawn(move || {
                if let Some(guard) = limiter.try_acquire(ip, CAP) {
                    let prev = active_holders.fetch_add(1, GhostOrdering::SeqCst);
                    assert!(
                        prev < CAP,
                        "concurrent holders exceeded cap={CAP} (prev={prev})"
                    );
                    acquired_total.fetch_add(1, GhostOrdering::SeqCst);
                    let before_release = active_holders.fetch_sub(1, GhostOrdering::SeqCst);
                    assert!(before_release >= 1, "active_holders counter underflowed");
                    drop(guard);
                }
            }));
        }

        for handle in handles {
            handle.join().expect("connection thread panicked");
        }

        assert_eq!(
            active_holders.load(GhostOrdering::SeqCst),
            0,
            "all acquired connection guards must have released"
        );
        let total = acquired_total.load(GhostOrdering::SeqCst);
        assert!(
            (CAP..=3).contains(&total),
            "at least cap={CAP} and at most 3 threads should acquire, got {total}"
        );
        assert_eq!(
            limiter.count(&ip),
            0,
            "per-IP map entry must return to 0 after all RAII guards drop"
        );
        assert!(
            limiter.is_empty(),
            "per-IP map entry must be evicted completely (zero leak) after all guards drop"
        );
    });
}
