use std::borrow::Cow;
use std::fs::{self, File};
use std::io::Read;

use flate2::read::MultiGzDecoder;
use haldir_core::{
    BehaviorReaction, BehaviorSurface, ObservabilityConfig, SinkSubmissionKind,
    parse_behavior_kv_line,
};
use haldir_http::behavior_log::{BehaviorRawEvent, init_behavior_channel, run_optional_behavior_writer};
use tempfile::TempDir;
use tokio::sync::watch;

fn make_event(ts_ms: u64, ip_last: u8, rx: BehaviorReaction, reason: &'static str) -> BehaviorRawEvent {
    let mut ip = [0u8; 16];
    ip[10] = 0xff;
    ip[11] = 0xff;
    ip[12] = 203;
    ip[13] = 0;
    ip[14] = 113;
    ip[15] = ip_last;
    BehaviorRawEvent {
        ts_ms,
        actor_ip: ip,
        session_fp: [ip_last; 16],
        surface: BehaviorSurface::Check,
        method: "GET",
        path_hash: 0x1122_3300 + u32::from(ip_last),
        ua_hash: 0xabcd_0000 + u32::from(ip_last),
        static_features: [256; 24],
        flags: 0,
        ja4: None,
        submission: SinkSubmissionKind::None,
        reaction: rx,
        reason: Cow::Borrowed(reason),
        bait_injected: rx == BehaviorReaction::AllowBait,
        sink_stage: None,
        status_code: Some(200),
        shadow_mode: false,
        sentinel_conf_q16: None,
        sentinel_anom_q16: None,
    }
}

#[tokio::test]
async fn gzip_behavior_kv_writer_links_action_reaction_rotates_and_refuses_symlinks() {
    let dir = TempDir::new().expect("tempdir");
    let log_path = dir.path().join("behavior.kv.gz");
    let secret = [0x42u8; 32];

    // 1. Symlink path must be rejected fail-closed at init.
    #[cfg(unix)]
    {
        let target = dir.path().join("real.txt");
        fs::write(&target, b"nope").expect("write target");
        let link = dir.path().join("link.kv.gz");
        std::os::unix::fs::symlink(&target, &link).expect("symlink");
        let bad_cfg = ObservabilityConfig {
            behavior_kv_path: Some(link.to_string_lossy().into_owned()),
            ..ObservabilityConfig::default()
        };
        assert!(init_behavior_channel(&bad_cfg, secret).is_err());
    }

    // 2. Write multi-turn Action|Reaction trajectory to compressed .kv.gz with rotation.
    let cfg = ObservabilityConfig {
        behavior_kv_path: Some(log_path.to_string_lossy().into_owned()),
        behavior_kv_max_bytes: 700,
        behavior_kv_max_backups: 8,
        behavior_kv_allow_sample_bps: 10_000,
        behavior_kv_queue_capacity: 256,
        ..ObservabilityConfig::default()
    };
    let (handle, worker) = init_behavior_channel(&cfg, secret).expect("init writer");
    let handle = handle.expect("enabled handle");
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let task = tokio::spawn(run_optional_behavior_writer(worker, shutdown_rx));

    // Turn 1: allow_bait; Turn 2: tarpit; Turn 3: sink_step (for same session ip_last=7).
    assert!(handle.try_emit(make_event(1_000, 7, BehaviorReaction::AllowBait, "clean"), 10_000));
    assert!(handle.try_emit(make_event(1_350, 7, BehaviorReaction::Tarpit, "hard_canary"), 10_000));
    assert!(handle.try_emit(make_event(1_900, 7, BehaviorReaction::SinkStep, "sink_stealth"), 10_000));

    // Write enough extra distinct sessions to force at least one gzip rotation.
    for i in 10..60u8 {
        assert!(handle.try_emit(
            make_event(2_000 + u64::from(i) * 50, i, BehaviorReaction::Allow, "clean"),
            10_000,
        ));
    }

    // Graceful shutdown must drain and finalize valid gzip members across all files.
    drop(handle);
    let _ = shutdown_tx.send(true);
    task.await.expect("join").expect("writer ok");

    // Verify 0600 permissions on Unix.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&log_path).expect("meta").permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    // Read all rotated backups + active file via MultiGzDecoder and parse every KV line.
    let mut rotated_seen = false;
    let mut all_records = Vec::new();
    for suffix in [".8", ".7", ".6", ".5", ".4", ".3", ".2", ".1", ""] {
        let mut os = log_path.as_os_str().to_os_string();
        os.push(suffix);
        let candidate = std::path::PathBuf::from(os);
        if !candidate.exists() {
            continue;
        }
        if !suffix.is_empty() {
            rotated_seen = true;
        }
        let mut dec = MultiGzDecoder::new(File::open(&candidate).expect("open gz"));
        let mut text = String::new();
        dec.read_to_string(&mut text).expect("valid multi-member gzip");
        for line in text.lines().filter(|l| !l.trim().is_empty()) {
            all_records.push(parse_behavior_kv_line(line).expect("parse kv line"));
        }
    }
    assert!(rotated_seen, "expected at least one rotated .kv.gz.1 backup");
    assert_eq!(all_records.len(), 53, "all 3 trajectory turns + 50 sessions must be preserved");
    let traj: Vec<_> = all_records.iter().filter(|r| r.ts_ms <= 1_900).collect();
    assert_eq!(traj.len(), 3);
    assert_eq!(traj[0].seq, 1);
    assert_eq!(traj[0].prev_rx, None);
    assert_eq!(traj[0].reaction, BehaviorReaction::AllowBait);
    assert_eq!(traj[1].seq, 2);
    assert_eq!(traj[1].dt_ms, 350);
    assert_eq!(traj[1].prev_rx, Some(BehaviorReaction::AllowBait));
    assert_eq!(traj[1].reaction, BehaviorReaction::Tarpit);
    assert_eq!(traj[2].seq, 3);
    assert_eq!(traj[2].dt_ms, 550);
    assert_eq!(traj[2].prev_rx, Some(BehaviorReaction::Tarpit));
    assert_eq!(traj[2].reaction, BehaviorReaction::SinkStep);
    assert_eq!(traj[0].sid, traj[1].sid);
    assert_eq!(traj[1].sid, traj[2].sid);
}

#[tokio::test]
async fn allow_sampling_keeps_100_percent_of_attacks_and_filters_allow_consistently() {
    let dir = TempDir::new().expect("tempdir");
    let log_path = dir.path().join("sampled.kv");
    let cfg = ObservabilityConfig {
        behavior_kv_path: Some(log_path.to_string_lossy().into_owned()),
        behavior_kv_allow_sample_bps: 0,
        ..ObservabilityConfig::default()
    };
    let (handle, worker) = init_behavior_channel(&cfg, [0x99u8; 32]).expect("init");
    let handle = handle.expect("handle");
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let task = tokio::spawn(run_optional_behavior_writer(worker, shutdown_rx));

    // With allow_sample_bps = 0, clean allows are sampled out, but attacks are ALWAYS kept.
    assert!(!handle.try_emit(make_event(100, 1, BehaviorReaction::Allow, "clean"), 0));
    assert!(!handle.try_emit(make_event(200, 2, BehaviorReaction::AllowBait, "clean"), 0));
    assert!(handle.try_emit(make_event(300, 3, BehaviorReaction::Tarpit, "webshell_probe"), 0));
    assert!(handle.try_emit(make_event(400, 4, BehaviorReaction::WafDetect, "script_probe_flood"), 0));

    drop(handle);
    let _ = shutdown_tx.send(true);
    task.await.expect("join").expect("ok");

    let text = fs::read_to_string(&log_path).expect("read plain kv");
    let lines: Vec<_> = text.lines().map(|l| parse_behavior_kv_line(l).expect("parse")).collect();
    assert_eq!(lines.len(), 2);
    assert_eq!(lines[0].reaction, BehaviorReaction::Tarpit);
    assert_eq!(lines[1].reaction, BehaviorReaction::WafDetect);
}
