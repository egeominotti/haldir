use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use axum::Router;
use axum::http::header::{ETAG, IF_NONE_MATCH};
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::routing::get;
use haldir_core::{ActorKey, ThreatIntelAction, ThreatIntelFeedConfig, parse_threat_intel_feed};
use haldir_enforce::{BanTable, BanVerdict, ThreatIntelSyncWorker};
use ipnet::IpNet;
use tokio::net::TcpListener;

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

#[test]
fn pure_threat_intel_parser_strips_comments_caps_entries_and_honors_allowlist() {
    let allow: Vec<IpNet> = vec!["198.51.100.5/32".parse().expect("allow")];
    let raw = "\
# FireHOL / Spamhaus / Rogue22 sample
; semicolon comment
198.51.100.5
198.51.100.0/24
::ffff:198.51.100.5
126.0.0.0/7
fe80::1/128
::/1
203.0.113.10 ; SBL12345
203.0.113.0/24 # botnet
2001:db8:bad::/48
127.0.0.1
not-an-ip
192.0.2.99
";
    let parsed = parse_threat_intel_feed(raw, &allow, 3);
    assert_eq!(parsed.entries.len(), 3, "must cap at max_entries=3");
    assert!(!parsed.entries.iter().any(|n| n.to_string().contains("198.51.100")));
    assert!(!parsed.entries.iter().any(|n| n.to_string().contains("127.0.0.1")));
    assert!(!parsed.entries.iter().any(|n| n.to_string().contains("126.0.0.0")));
    assert!(!parsed.entries.iter().any(|n| n.to_string().contains("fe80")));
    assert!(parsed.skipped_allowlisted >= 3);

    // Reject plaintext HTTP prefix-bypass URLs
    for bad_url in [
        "http://localhost.attacker.example/feed.txt",
        "http://127.0.0.1.attacker.example/feed.txt",
        "http://localhost@evil.example/feed.txt",
    ] {
        let cfg = ThreatIntelFeedConfig {
            name: "bad".to_owned(),
            url: bad_url.to_owned(),
            ..ThreatIntelFeedConfig::default()
        };
        assert!(
            haldir_core::validate_threat_intel_feeds(&[cfg]).is_err(),
            "must reject non-loopback plaintext URL {bad_url}"
        );
    }
}

#[tokio::test]
async fn threat_intel_sync_worker_polls_loopback_feed_honors_etag_and_evicts_stale_entries() {
    let phase = Arc::new(AtomicUsize::new(0));
    let phase_route = Arc::clone(&phase);

    let app = Router::new().route(
        "/feed.txt",
        get(move |headers: HeaderMap| {
            let phase = Arc::clone(&phase_route);
            async move {
                let p = phase.load(Ordering::SeqCst);
                let (etag, body) = if p == 0 {
                    ("\"v1\"", "203.0.113.44\n198.51.100.5\n192.0.2.0/24\n")
                } else {
                    ("\"v2\"", "203.0.113.99\n192.0.2.0/24\n")
                };
                if headers.get(IF_NONE_MATCH).and_then(|v| v.to_str().ok()) == Some(etag) {
                    return (StatusCode::NOT_MODIFIED, [(ETAG, etag)]).into_response();
                }
                (StatusCode::OK, [(ETAG, etag)], body).into_response()
            }
        }),
    );

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let allow: IpNet = "198.51.100.5/32".parse().expect("allow");
    let ban_table = Arc::new(BanTable::new(vec![allow]));
    // Pre-existing local Haldir ban on 203.0.113.55 must survive upstream feed rotations!
    let local_ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 55));
    let local_cmd = haldir_core::EnforcementCommand::new(
        haldir_core::EnforcementAction::DropIp { ip: local_ip, ttl_secs: 3600 },
        None,
        1,
        now_ms(),
        3600,
    );
    ban_table.apply(&local_cmd, now_ms());
    let feed = ThreatIntelFeedConfig {
        name: "test-edl".to_owned(),
        url: format!("http://{addr}/feed.txt"),
        token_env: None,
        poll_interval_secs: 60,
        action: ThreatIntelAction::Drop,
        max_entries: 1000,
        ttl_secs: 3600,
    };
    let mut worker = ThreatIntelSyncWorker::new(vec![feed], Arc::clone(&ban_table)).expect("worker");

    let s1 = worker.sync_all_once(now_ms()).await;
    assert_eq!(s1.feeds_updated, 1);
    assert_eq!(s1.entries_applied, 2);
    assert_eq!(
        ban_table.check(&ActorKey::Ip(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 44))), None, now_ms()),
        BanVerdict::Drop
    );
    assert_eq!(
        ban_table.check(&ActorKey::Ip(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 5))), None, now_ms()),
        BanVerdict::Allow,
        "allowlisted IP must never be banned by threat intel feed"
    );

    // Second sync with unchanged ETag -> 304 Not Modified
    let s2 = worker.sync_all_once(now_ms()).await;
    assert_eq!(s2.feeds_not_modified, 1);
    assert_eq!(s2.feeds_updated, 0);

    // Third sync rotates upstream feed: 203.0.113.44 removed, 203.0.113.99 added
    phase.store(1, Ordering::SeqCst);
    let s3 = worker.sync_all_once(now_ms()).await;
    assert_eq!(s3.feeds_updated, 1);
    assert_eq!(
        ban_table.check(&ActorKey::Ip(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 44))), None, now_ms()),
        BanVerdict::Allow,
        "stale threat-intel IP must be evicted once dropped from upstream feed"
    );
    assert_eq!(
        ban_table.check(&ActorKey::Ip(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 99))), None, now_ms()),
        BanVerdict::Drop
    );
    assert_eq!(
        ban_table.check(&ActorKey::Ip(local_ip), None, now_ms()),
        BanVerdict::Drop,
        "local Haldir ban must NEVER be evicted or tombstoned by threat-intel sync"
    );

    srv.abort();
}
