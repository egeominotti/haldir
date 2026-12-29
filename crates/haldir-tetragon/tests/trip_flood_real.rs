//! A sustained flood of identical kernel trips must stay cheap to store without hiding anything
//! and without holding up an event that is really new. Real SQLite WAL, real mapper, real sink.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use haldir_core::{ActorKey, DeploymentMode, HaldirConfig};
use haldir_enforce::{BanTable, BanVerdict};
use haldir_storage::SqliteStore;
use haldir_tetragon::{
    CorePipelineSink, MappedTetragonEvent, ObservationSink, TetragonFilterConfig,
    map_json_event_with_forensics,
};
use tempfile::TempDir;

const T0: u64 = 1_700_000_000_000;

struct Rig {
    _dir: TempDir,
    store: SqliteStore,
    sink: CorePipelineSink,
    clock: Arc<AtomicU64>,
    bans: Arc<BanTable>,
}

fn policy() -> HaldirConfig {
    HaldirConfig { mode: DeploymentMode::ForwardAuth, shadow_mode: false, ..HaldirConfig::default() }
}

fn rig(policy: HaldirConfig) -> Rig {
    let dir = TempDir::new().expect("tempdir");
    let store = SqliteStore::open(&dir.path().join("flood.db")).expect("sqlite");
    let clock = Arc::new(AtomicU64::new(T0));
    let tick = Arc::clone(&clock);
    let bans = Arc::new(BanTable::new(Vec::new()));
    let sink = CorePipelineSink::with_clock(
        policy,
        Arc::clone(&bans),
        store.clone(),
        Arc::new(move || tick.load(Ordering::SeqCst)),
    );
    Rig { _dir: dir, store, sink, clock, bans }
}

fn ptrace_event(pid: u32) -> MappedTetragonEvent {
    let line = format!(
        r#"{{"node_name":"web-01","process_kprobe":{{"process":{{"binary":"/usr/sbin/php-fpm8.4","pid":{pid},"uid":0}},"function_name":"__x64_sys_ptrace","action":"KPROBE_ACTION_POST","policy_name":"haldir-anti-rce"}}}}"#
    );
    map(&line)
}

fn map(line: &str) -> MappedTetragonEvent {
    map_json_event_with_forensics(line, &TetragonFilterConfig::default())
        .expect("parse")
        .expect("matched")
}

#[tokio::test]
async fn identical_trip_flood_keeps_stored_rows_bounded() {
    let rig = rig(policy());
    // 32 minutes, as seen in production, at one event per simulated second.
    for i in 0..1_920u64 {
        rig.clock.store(T0 + i * 1_000, Ordering::SeqCst);
        rig.sink.handle_mapped(ptrace_event(812)).await.expect("handle");
    }
    let counts = rig.store.count_rows().expect("counts");
    assert!(counts.canary_trips <= 10, "one row per event: {} trips", counts.canary_trips);
    assert!(counts.audit_events <= 10, "one row per event: {} audits", counts.audit_events);
}

#[tokio::test]
async fn audit_reason_names_rule_hook_binary_and_target() {
    let rig = rig(policy());
    rig.sink
        .handle_mapped(map(
            r#"{"node_name":"web-01","process_kprobe":{"process":{"binary":"/usr/sbin/php-fpm8.4","pid":9,"uid":33},"function_name":"security_bprm_check","args":[{"linux_binprm_arg":{"path":"/usr/bin/dash"}}],"action":"KPROBE_ACTION_POST","policy_name":"haldir-anti-rce"}}"#,
        ))
        .await
        .expect("handle");
    let audits = rig.store.list_audit_events_async(10).await.expect("audits");
    assert_eq!(
        audits[0].reason,
        "kernel_canary_tripped (rule=haldir-anti-rce hook=security_bprm_check \
         binary=/usr/sbin/php-fpm8.4 pid=9 uid=33 target=/usr/bin/dash)"
    );
}

fn repeats_in(reason: &str) -> u64 {
    reason
        .split_once("(repeated=")
        .and_then(|(_, rest)| rest.split(' ').next())
        .map_or(0, |n| n.parse().expect("count"))
}

#[tokio::test]
async fn summaries_account_for_every_event_and_queue_no_enforcement() {
    let rig = rig(policy());
    let total = 71_944u64;
    for i in 0..total {
        let now = T0 + i * 1_920_000 / total;
        rig.clock.store(now, Ordering::SeqCst);
        rig.sink.handle_mapped(ptrace_event(812)).await.expect("handle");
        if i % 200 == 0 {
            rig.sink.flush_summaries(false).await.expect("flush");
        }
    }
    rig.sink.flush_summaries(true).await.expect("final flush");
    let audits = rig.store.list_audit_events_async(1_000).await.expect("audits");
    let repeated: u64 = audits.iter().map(|a| repeats_in(&a.reason)).sum();
    assert_eq!(1 + repeated, total);
    assert!(audits.len() <= 8, "{} rows", audits.len());
    for a in &audits {
        assert!(a.reason.starts_with("kernel_canary_tripped ("), "{}", a.reason);
        assert!(a.reason.contains("rule=haldir-anti-rce hook=__x64_sys_ptrace"), "{}", a.reason);
        assert!(a.reason.contains("binary=/usr/sbin/php-fpm8.4 pid=812 uid=0"), "{}", a.reason);
    }
    let counts = rig.store.count_rows().expect("counts");
    assert_eq!(counts.outbox_pending, 1, "a summary must not enqueue the action again");
}

#[tokio::test]
async fn new_events_in_the_middle_of_a_flood_are_stored_at_once() {
    let rig = rig(policy());
    for _ in 0..500 {
        rig.sink.handle_mapped(ptrace_event(812)).await.expect("handle");
    }
    let exec = |path: &str, pid: u32| {
        map(&format!(
            r#"{{"node_name":"web-01","process_kprobe":{{"process":{{"binary":"/usr/sbin/php-fpm8.4","pid":{pid},"uid":33}},"function_name":"security_bprm_check","args":[{{"linux_binprm_arg":{{"path":"{path}"}}}}],"action":"KPROBE_ACTION_POST","policy_name":"haldir-anti-rce"}}}}"#
        ))
    };
    let trips = || rig.store.count_rows().expect("counts").canary_trips;
    assert_eq!(trips(), 1);
    rig.sink.handle_mapped(ptrace_event(813)).await.expect("other process");
    assert_eq!(trips(), 2);
    // Sixty workers in a row each run the same mail helper...
    for pid in 1_000..1_060 {
        rig.sink.handle_mapped(exec("/usr/bin/dash", pid)).await.expect("mail");
    }
    let before = trips();
    assert!(before <= 2 + 16, "{before}");
    // ...which does not hide a different program.
    rig.sink.handle_mapped(exec("/usr/bin/curl", 1_060)).await.expect("dropper");
    assert_eq!(trips(), before + 1);
    let audits = rig.store.list_audit_events_async(1).await.expect("audits");
    assert!(audits[0].reason.ends_with("target=/usr/bin/curl)"), "{}", audits[0].reason);
}

/// A connection from outside that the policy ended: it bans the peer.
fn accepted(pid: u32) -> MappedTetragonEvent {
    map(&format!(
        r#"{{"node_name":"web-01","process_kprobe":{{"process":{{"binary":"/usr/sbin/php-fpm8.4","pid":{pid},"uid":33}},"function_name":"inet_csk_accept","args":[{{"sock_arg":{{"daddr":"198.51.100.77"}}}}],"action":"KPROBE_ACTION_SIGKILL","policy_name":"haldir-anti-rce-enforce"}}}}"#
    ))
}

#[tokio::test]
async fn a_repeat_enforces_again_once_the_ban_expired_or_was_lifted() {
    let mut cfg = policy();
    cfg.classifier.block_ttl_secs = 100;
    let rig = rig(cfg);
    let peer = ActorKey::Ip("198.51.100.77".parse().expect("ip"));
    let verdict = |at: u64| rig.bans.check(&peer, None, at);
    rig.sink.handle_mapped(accepted(5)).await.expect("first");
    assert_eq!(verdict(T0), BanVerdict::Drop);

    // An operator lifts the ban; the same peer connects again.
    rig.bans.unban_ip_at("198.51.100.77".parse().expect("ip"), T0 + 1_000);
    rig.clock.store(T0 + 2_000, Ordering::SeqCst);
    rig.sink.handle_mapped(accepted(5)).await.expect("after unban");
    assert_eq!(verdict(T0 + 2_000), BanVerdict::Drop);

    // The ban runs out in the middle of the flood.
    let later = T0 + 150_000;
    assert_eq!(verdict(later), BanVerdict::Allow);
    rig.clock.store(later, Ordering::SeqCst);
    rig.sink.handle_mapped(accepted(5)).await.expect("after expiry");
    assert_eq!(verdict(later), BanVerdict::Drop);
}

#[tokio::test]
async fn a_policy_reload_applies_to_the_next_repeat() {
    let mut shadow = policy();
    shadow.shadow_mode = true;
    let rig = rig(shadow);
    let peer = ActorKey::Ip("198.51.100.77".parse().expect("ip"));
    for _ in 0..20 {
        rig.sink.handle_mapped(accepted(5)).await.expect("shadow");
    }
    assert_eq!(rig.store.count_rows().expect("counts").canary_trips, 1);
    assert_eq!(rig.bans.check(&peer, None, T0), BanVerdict::Allow);
    rig.sink.reload_handle().apply(policy());
    rig.sink.handle_mapped(accepted(5)).await.expect("enforcing");
    assert_eq!(rig.bans.check(&peer, None, T0), BanVerdict::Drop);
}

/// Counts what is really emitted through the `metrics` facade.
#[derive(Default)]
struct Counts(Mutex<HashMap<String, Arc<AtomicU64>>>);

impl metrics::Recorder for Counts {
    fn describe_counter(&self, _: metrics::KeyName, _: Option<metrics::Unit>, _: metrics::SharedString) {}
    fn describe_gauge(&self, _: metrics::KeyName, _: Option<metrics::Unit>, _: metrics::SharedString) {}
    fn describe_histogram(&self, _: metrics::KeyName, _: Option<metrics::Unit>, _: metrics::SharedString) {}
    fn register_counter(&self, key: &metrics::Key, _: &metrics::Metadata<'_>) -> metrics::Counter {
        let mut map = self.0.lock().expect("lock");
        let cell: Arc<AtomicU64> = map.entry(key.name().to_owned()).or_default().clone();
        metrics::Counter::from_arc(cell)
    }
    fn register_gauge(&self, _: &metrics::Key, _: &metrics::Metadata<'_>) -> metrics::Gauge {
        metrics::Gauge::noop()
    }
    fn register_histogram(&self, _: &metrics::Key, _: &metrics::Metadata<'_>) -> metrics::Histogram {
        metrics::Histogram::noop()
    }
}

#[test]
fn metrics_count_every_event_of_a_flood() {
    let counts = Counts::default();
    metrics::with_local_recorder(&counts, || {
        tokio::runtime::Builder::new_current_thread().enable_all().build().expect("rt").block_on(async {
            let rig = rig(policy());
            for _ in 0..300 {
                rig.sink.handle_mapped(ptrace_event(812)).await.expect("handle");
            }
        });
    });
    let map = counts.0.lock().expect("lock");
    let get = |name: &str| map.get(name).map_or(0, |c| c.load(Ordering::SeqCst));
    assert_eq!(get("haldir_tetragon_trips_total"), 300);
    assert_eq!(get("haldir_tetragon_policy_trips_total"), 300);
    assert_eq!(get("haldir_tetragon_trips_coalesced_total"), 299);
}

/// A backup may hold the write lock for minutes. The address that a kernel event named meanwhile
/// was not banned at all, neither then nor later.
#[tokio::test(flavor = "multi_thread")]
async fn a_kernel_event_bans_and_is_saved_although_the_database_is_locked() {
    let dir = TempDir::new().expect("tempdir");
    let path = dir.path().join("locked.db");
    let store = SqliteStore::open_with_busy_timeout(&path, 100).expect("sqlite");
    let bans = Arc::new(BanTable::new(Vec::new()));
    let sink = CorePipelineSink::new(policy(), Arc::clone(&bans), store.clone());
    let peer = ActorKey::Ip("198.51.100.77".parse().expect("ip"));

    let lock = rusqlite::Connection::open(&path).expect("second connection");
    lock.execute_batch("BEGIN IMMEDIATE").expect("lock");
    for _ in 0..3 {
        sink.handle_mapped(accepted(5)).await.expect("handled");
    }
    let enforced = || bans.check(&peer, None, u64::try_from(now().as_millis()).expect("time")) != BanVerdict::Allow;
    assert!(enforced(), "not in force: {:?}", store.count_rows());
    lock.execute_batch("COMMIT").expect("unlock");

    let mut saved = (0, 0);
    for _ in 0..200 {
        let rows = store.count_rows().expect("counts");
        saved = (rows.canary_trips, rows.outbox_pending);
        if saved.0 > 0 { break; }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert_eq!(saved, (1, 1), "in memory only, and gone after a restart");
}

fn now() -> std::time::Duration {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).expect("clock")
}
