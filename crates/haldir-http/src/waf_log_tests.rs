use std::net::Ipv4Addr;

use super::*;

fn key(n: u32) -> Key {
    let ip = IpAddr::V4(Ipv4Addr::from(0xC633_6400u32 + n));
    (ip, WafFindingKind::AdaptiveRateLimit, false)
}

fn hit(path: &str, fingerprint: &'static str) -> Group {
    let finding =
        WafFinding { kind: WafFindingKind::AdaptiveRateLimit, fingerprint, location: "rate_guard" };
    Group {
        finding, method: "GET", path: path.to_owned(), count: 1,
        mixed_paths: false, mixed_fingerprints: false,
    }
}

fn total(out: &[Summary]) -> u64 { out.iter().map(|s| s.group.count).sum() }

#[test]
fn three_hours_of_scraping_cost_a_few_lines_and_lose_no_count() {
    let (mut log, mut out, mut single) = (Coalescer::default(), Vec::new(), 0u64);
    let step_ms = 432; // 25,000 detections in three hours, a new page each time
    for n in 0..25_000u64 {
        let now = n * step_ms;
        single += u64::from(log.record(key(1), hit(&format!("/p/{n}"), "a"), now, &mut out).is_some());
        if n % 23 == 0 { log.sweep(now, &mut out); }
    }
    let end = 25_000 * step_ms;
    log.sweep(end + QUIET_AFTER_MS, &mut out);
    assert_eq!(single, 1, "only the first detection is logged at once");
    assert_eq!(single + total(&out), 25_000);
    assert!(out.len() <= 37, "one summary per five minutes, got {}", out.len());
    assert!(out.iter().all(|s| s.group.mixed_paths && !s.group.mixed_fingerprints));
    assert!(log.entries.is_empty(), "a quiet client is forgotten");
    assert!(log.record(key(1), hit("/p/0", "a"), end + QUIET_AFTER_MS, &mut out).is_some());
}

#[test]
fn summary_waits_for_the_interval_or_for_silence() {
    let (mut log, mut out) = (Coalescer::default(), Vec::new());
    assert!(log.record(key(1), hit("/a", "a"), 0, &mut out).is_some());
    assert!(log.record(key(1), hit("/a", "a"), 1_000, &mut out).is_none());
    log.sweep(QUIET_AFTER_MS + 999, &mut out);
    assert!(out.is_empty());
    log.sweep(QUIET_AFTER_MS + 1_000, &mut out);
    assert_eq!((out.len(), total(&out)), (1, 1));
    // A client that never repeats leaves no summary behind.
    log.record(key(2), hit("/a", "a"), 0, &mut out);
    log.sweep(QUIET_AFTER_MS, &mut out);
    assert_eq!(out.len(), 1);
}

#[test]
fn repeated_paths_keep_their_own_count() {
    let (mut log, mut out) = (Coalescer::default(), Vec::new());
    log.record(key(1), hit("/first", "a"), 0, &mut out);
    for (path, fingerprint, times) in
        [("/edit", "a", 5), ("/new", "a", 3), ("/x", "b", 1), ("/y", "a", 1), ("/z", "a", 1), ("/edit", "a", 2)]
    {
        for _ in 0..times { log.record(key(1), hit(path, fingerprint), 10, &mut out); }
    }
    log.close(&mut out);
    let got: Vec<_> = out
        .iter()
        .map(|s| (s.group.path.as_str(), s.group.count, s.group.mixed_paths, s.group.mixed_fingerprints))
        .collect();
    assert_eq!(got, [("/edit", 7, false, false), ("/new", 3, false, false), ("/z", 3, true, true)]);
}

#[test]
fn clients_kinds_and_modes_are_counted_apart() {
    let (mut log, mut out) = (Coalescer::default(), Vec::new());
    let (ip, _, _) = key(1);
    for k in [key(1), key(2), (ip, WafFindingKind::SyntacticXss, false), (ip, WafFindingKind::AdaptiveRateLimit, true)] {
        assert!(log.record(k, hit("/a", "a"), 0, &mut out).is_some());
        assert!(log.record(k, hit("/a", "a"), 0, &mut out).is_none());
    }
    log.close(&mut out);
    assert_eq!((out.len(), total(&out)), (4, 4));
}

#[test]
fn memory_is_bounded_and_eviction_reports_the_oldest_count() {
    let (mut log, mut out) = (Coalescer::default(), Vec::new());
    let clients = u32::try_from(MAX_TRACKED_CLIENTS).expect("small");
    for n in 0..clients {
        log.record(key(n), hit("/a", "a"), u64::from(n), &mut out);
        log.record(key(n), hit("/a", "a"), u64::from(n), &mut out);
    }
    assert!(out.is_empty());
    assert!(log.record(key(clients), hit("/a", "a"), 9_999, &mut out).is_some());
    assert_eq!(log.entries.len(), MAX_TRACKED_CLIENTS);
    assert_eq!((out.len(), out[0].key, out[0].group.count), (1, key(0), 1));
    for n in 0..1_000 { log.record(key(5), hit(&format!("/{n}"), "a"), 10_000, &mut out); }
    assert!(log.entries.values().all(|e| e.groups.len() <= MAX_GROUPS));
}

#[test]
fn a_detection_that_contains_the_client_is_never_held_back() {
    let (log, (client_ip, _, _)) = (WafDetectionLog::default(), key(1));
    let ctx = RequestContext {
        client_ip, client_ip_resolved_from_header: true, effective_peer_trusted: true, trusted_peer: true,
        actor_key: haldir_core::ActorKey::Ip(client_ip), fingerprint: None, tls_ja4: None, method: "GET",
    };
    for mode in [WafMode::Tarpit, WafMode::Block] {
        for _ in 0..3 { log.record(&ctx, "/a", hit("/a", "a").finding, mode, false); }
        assert!(log.lock().entries.is_empty(), "{mode:?} must not be counted for a summary");
    }
    for _ in 0..3 { log.record(&ctx, "/a?token=x", hit("/a", "a").finding, WafMode::Detect, false); }
    let inner = log.lock();
    let pending = &inner.entries[&key(1)].groups;
    assert_eq!((pending.len(), pending[0].count, pending[0].path.as_str()), (1, 2, "/a"));
}

#[tokio::test]
async fn flusher_hands_out_pending_counts_on_shutdown_and_on_abort() {
    for abort in [false, true] {
        let log = Arc::new(WafDetectionLog::default());
        let (tx, rx) = watch::channel(false);
        let task = tokio::spawn(run_flusher(Arc::clone(&log), rx));
        tokio::task::yield_now().await;
        for _ in 0..3 { log.lock().record(key(1), hit("/a", "a"), 0, &mut Vec::new()); }
        assert_eq!(log.lock().entries.len(), 1);
        if abort { task.abort(); } else { tx.send(true).expect("flusher listens"); }
        let _ = task.await;
        let mut guard = log.lock();
        assert!(guard.closed && guard.entries.is_empty());
        // Requests still in flight are logged one by one instead of waiting for a summary.
        assert!(guard.record(key(1), hit("/a", "a"), 1, &mut Vec::new()).is_some());
    }
}
