use std::time::Duration;

use super::*;

/// Holds the lock that serialises stored trips, as a slow disk would, and checks that repeats of
/// a known trip are still answered at once.
#[tokio::test]
async fn repeats_do_not_wait_for_the_event_being_stored() {
    let dir = tempfile::TempDir::new().expect("tempdir");
    let store = SqliteStore::open(&dir.path().join("lock.db")).expect("sqlite");
    let sink = CorePipelineSink::with_clock(
        HaldirConfig { shadow_mode: false, ..HaldirConfig::default() },
        Arc::new(BanTable::new(Vec::new())),
        store.clone(),
        Arc::new(|| 1_700_000_000_000),
    );
    let trip = |rule: &str| Observation::KernelCanaryTripped {
        workload: ActorKey::Workload {
            cluster: "c".to_owned(),
            namespace: "host".to_owned(),
            pod: "web-01".to_owned(),
            pod_ip: None,
        },
        remote_ip: None,
        rule: rule.to_owned(),
    };
    sink.handle(trip("known")).await.expect("first");

    let guard = sink.serialize_mu.lock().await;
    let (blocked_sink, new_trip) = (sink.clone(), trip("new"));
    let blocked = tokio::spawn(async move { blocked_sink.handle(new_trip).await });
    let repeats = async {
        for _ in 0..1_000 {
            sink.handle(trip("known")).await.expect("repeat");
        }
    };
    tokio::time::timeout(Duration::from_secs(5), repeats).await.expect("repeats were held up");
    drop(guard);
    blocked.await.expect("join").expect("new trip");
    assert_eq!(store.count_rows().expect("counts").canary_trips, 2);
}

/// A trip whose write fails must not count as stored: the next one tries again.
#[tokio::test]
async fn a_failed_write_is_retried_by_the_next_event() {
    let dir = tempfile::TempDir::new().expect("tempdir");
    let store = SqliteStore::open(&dir.path().join("fail.db")).expect("sqlite");
    let sink = CorePipelineSink::new(
        HaldirConfig::default(),
        Arc::new(BanTable::new(Vec::new())),
        store.clone(),
    );
    let trip = || Observation::KernelCanaryTripped {
        workload: ActorKey::Workload {
            cluster: "c".to_owned(),
            namespace: "host".to_owned(),
            pod: "web-01".to_owned(),
            pod_ip: None,
        },
        remote_ip: None,
        rule: "r".to_owned(),
    };
    store.close_async().await.expect("close");
    sink.handle(trip()).await.expect_err("store is closed");
    sink.handle(trip()).await.expect_err("must not be swallowed as a repeat");
}
