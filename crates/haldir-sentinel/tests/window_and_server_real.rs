use std::fs;
use std::io::{Read, Write};
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
#[cfg(unix)]
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use fips204::ml_dsa_65;
use fips204::traits::{SerDes, Signer};
use haldir_sentinel_proto::arch::{
    EVENT_FEATURES, EXPECTED_PARAM_COUNT, SUMMARY_FEATURES, TENSOR_SPECS, TensorId, WINDOW_LEN,
};
use haldir_sentinel_proto::features::Q8_ONE;
use haldir_sentinel_proto::hmdl_format::{
    HMDL_ARCH_V1, HMDL_FLAG_INT8_PER_CHANNEL, HMDL_HEADER_LEN, HMDL_MAGIC, HMDL_SIG_DOMAIN,
    HMDL_VERSION, HmdlDtype, HmdlHeader, append_hmdl_signature, serialize_hmdl_unsigned,
};
use haldir_sentinel_proto::wire::{
    HEARTBEAT_FRAME_LEN, SentinelClass, SentinelEventFrame, SentinelHeartbeatFrame,
    SentinelVerdictFrame, TargetScope, VERDICT_FRAME_LEN, VerdictTrigger, WIRE_MAGIC, WIRE_VERSION,
    verify_verdict_mac,
};

use haldir_sentinel::hmdl::verify_hmdl_bytes;
use haldir_sentinel::model::{InferenceOutput, SentinelModel};
use haldir_sentinel::server::{SentinelServerConfig, run_unix_server};
use haldir_sentinel::window::{
    MAX_IP_WINDOWS, MAX_SESSION_WINDOWS, VERDICT_COOLDOWN_MS, WindowTracker, ip_or_v6_64,
};
use haldir_sentinel::workers::{AUTO_WORKERS_CAP, MAX_WORKERS, parse_workers_arg, shard_for_actor};

const STATIC_SLOT_HAS_REFERER: usize = 10;
const STATIC_SLOT_HAS_COOKIE: usize = 12;

struct Xorshift64(u64);

impl Xorshift64 {
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn next_f32(&mut self, lo: f32, hi: f32) -> f32 {
        let u = (self.next_u64() >> 40) as f32 / ((1u32 << 24) as f32);
        lo + (hi - lo) * u
    }

    fn next_i8(&mut self, max_abs: i8) -> i8 {
        let span = (i16::from(max_abs) * 2 + 1) as u64;
        ((self.next_u64() % span) as i16 - i16::from(max_abs)) as i8
    }
}

fn ipv4_mapped(a: u8, b: u8, c: u8, d: u8) -> [u8; 16] {
    [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, a, b, c, d]
}

fn make_event(
    ts_ms: u64,
    actor_ip: [u8; 16],
    session_fp: [u8; 16],
    path_hash: u32,
    ua_hash: u32,
    has_cookie: bool,
    has_referer: bool,
) -> SentinelEventFrame {
    let mut static_features = [0i16; 24];
    static_features[STATIC_SLOT_HAS_COOKIE] = if has_cookie { Q8_ONE } else { 0 };
    static_features[STATIC_SLOT_HAS_REFERER] = if has_referer { Q8_ONE } else { 0 };
    SentinelEventFrame {
        ts_ms,
        actor_ip,
        session_fp,
        path_hash,
        ua_hash,
        static_features,
        flags: 0,
    }
}

fn build_signed_model_bytes(
    shadow_prob_q16: u16,
    anomaly_mse_q16: u32,
) -> (Vec<u8>, Vec<u8>) {
    build_calibrated_model_bytes(60_292, shadow_prob_q16, anomaly_mse_q16)
}

fn build_calibrated_model_bytes(
    tarpit_prob_q16: u16,
    shadow_prob_q16: u16,
    anomaly_mse_q16: u32,
) -> (Vec<u8>, Vec<u8>) {
    let (pk, sk) = ml_dsa_65::try_keygen().expect("keygen");
    let mut rng = Xorshift64(0xCAFE_0123_4567_89AB);
    let owned: Vec<(TensorId, Vec<u8>)> = TENSOR_SPECS
        .iter()
        .map(|spec| {
            let elems = spec.elem_count().expect("elem count");
            let data = match spec.dtype {
                HmdlDtype::I8 => (0..elems).map(|_| rng.next_i8(24) as u8).collect(),
                HmdlDtype::F32 => {
                    let mut buf = Vec::with_capacity(elems * 4);
                    for _ in 0..elems {
                        buf.extend_from_slice(&rng.next_f32(0.002, 0.01).to_le_bytes());
                    }
                    buf
                }
            };
            (spec.id, data)
        })
        .collect();
    let header = HmdlHeader {
        magic: HMDL_MAGIC,
        version: HMDL_VERSION,
        arch_id: HMDL_ARCH_V1,
        flags: HMDL_FLAG_INT8_PER_CHANNEL,
        created_unix_secs: 1_766_340_000,
        param_count: EXPECTED_PARAM_COUNT as u32,
        tensor_count: TENSOR_SPECS.len() as u32,
        payload_len: 0,
        model_id: [0xA1, 0xB2, 0xC3, 0xD4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16],
        tarpit_prob_q16,
        shadow_prob_q16,
        anomaly_mse_q16,
        min_window_events: 6,
        eval_stride: 4,
        reserved: [0; 18],
        payload_blake3: [0; 32],
    };
    let refs: Vec<(TensorId, &[u8])> = owned
        .iter()
        .map(|(id, b)| (*id, b.as_slice()))
        .collect();
    let unsigned = serialize_hmdl_unsigned(&header, &refs).expect("serialize unsigned");
    let mut msg = [0u8; HMDL_SIG_DOMAIN.len() + HMDL_HEADER_LEN];
    msg[..HMDL_SIG_DOMAIN.len()].copy_from_slice(HMDL_SIG_DOMAIN);
    msg[HMDL_SIG_DOMAIN.len()..].copy_from_slice(&unsigned[..HMDL_HEADER_LEN]);
    let sig = sk.try_sign(&msg, &[]).expect("sign");
    let signed = append_hmdl_signature(unsigned, &sig).expect("append sig");
    (signed, pk.into_bytes().to_vec())
}

fn write_mode(path: &Path, bytes: &[u8], mode: u32) {
    fs::write(path, bytes).expect("write");
    #[cfg(unix)]
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).expect("chmod");
}

fn wait_for_socket(path: &Path, timeout: Duration) {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if path.exists() {
            return;
        }
        thread::sleep(Duration::from_millis(10));
    }
    panic!("socket {} did not appear within {:?}", path.display(), timeout);
}

#[test]
fn test_dual_level_window_isolates_cgnat_shoppers_and_catches_rotating_ua() {
    let mut tracker = WindowTracker::new(6, 4, 49_152, 0);
    let mut seq = Box::new([[0i16; EVENT_FEATURES]; WINDOW_LEN]);
    let mut summary = [0.0f32; SUMMARY_FEATURES];
    let mut out = [None, None];
    let scraper_out = InferenceOutput {
        predicted_class: SentinelClass::EvasiveScraper,
        confidence_q16: 65_535,
        anomaly_mse_q16: 0,
        probs: [0.0, 0.0, 1.0, 0.0],
    };

    // Part 1: 5 benign shoppers behind one CGNAT IPv4 (2 reqs each = 10 total, 5 distinct UAs).
    let nat_ip = ipv4_mapped(198, 51, 100, 10);
    let mut ts = 10_000u64;
    let mut ip_eval_count = 0usize;
    for round in 0..2u32 {
        for shopper in 0..5u8 {
            let fp = [shopper + 1; 16];
            let ev = make_event(ts, nat_ip, fp, 100 + round, 10 + u32::from(shopper), true, true);
            ts += 300;
            let count = tracker.process_event(
                &ev,
                &mut seq,
                &mut summary,
                |scope, _, _, _| {
                    if scope == TargetScope::IpOrPrefix {
                        ip_eval_count += 1;
                    }
                    scraper_out
                },
                &mut out,
            );
            assert_eq!(count, 0, "CGNAT shoppers must not trigger Level B emission");
        }
    }
    assert_eq!(ip_eval_count, 0, "CGNAT guard must suppress Level B scoring");
    assert_eq!(tracker.session_len(), 5, "each shopper gets its own Level A ring");
    assert_eq!(tracker.ip_len(), 1);
    for shopper in 0..5u8 {
        let ring = tracker
            .session_ring(nat_ip, [shopper + 1; 16])
            .expect("shopper ring present");
        assert_eq!(ring.len(), 2);
        assert_eq!(ring.distinct_ua_count(), 1);
    }

    // Verify native IPv6 /64 prefix bucketing vs IPv4-mapped preservation.
    let v6_a = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 1];
    let v6_b = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 1, 0xff, 0, 0, 0, 0, 0, 0, 9];
    let v6_other = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 1];
    assert_eq!(ip_or_v6_64(&v6_a), ip_or_v6_64(&v6_b));
    assert_ne!(ip_or_v6_64(&v6_a), ip_or_v6_64(&v6_other));
    assert_eq!(ip_or_v6_64(&nat_ip), nat_ip);

    // Part 2: Rotating-UA evasive scraper (8 reqs, 4 UAs, cookie=0, referer=0, new session_fp each).
    let bot_ip = ipv4_mapped(203, 0, 113, 42);
    let mut saw_ip_verdict = false;
    let mut saw_ua_changed = false;
    for i in 0..8u32 {
        let fp = [0x80 + i as u8; 16];
        let ev = make_event(ts, bot_ip, fp, 500 + i, 1_000 + (i % 4), false, false);
        ts += 500;
        let count = tracker.process_event(
            &ev,
            &mut seq,
            &mut summary,
            |scope, window_seq, len, _| {
                if scope == TargetScope::IpOrPrefix {
                    for row in &window_seq[1..len] {
                        if row[27] > 0 {
                            saw_ua_changed = true;
                        }
                    }
                }
                scraper_out
            },
            &mut out,
        );
        for v in out.iter().take(count).flatten() {
            if v.target_scope == TargetScope::IpOrPrefix {
                saw_ip_verdict = true;
                assert_eq!(v.predicted_class, SentinelClass::EvasiveScraper);
                assert_eq!(v.trigger_kind, VerdictTrigger::Classifier);
                assert_eq!(v.session_fp, [0u8; 16]);
                assert_eq!(v.actor_ip, bot_ip);
                assert_eq!(v.window_events, 6);
            }
        }
    }
    assert!(saw_ip_verdict, "Level B must emit IpOrPrefix verdict for rotating UA scraper");
    assert!(saw_ua_changed, "ua_changed feature [27] must be > 0 for rotating UAs");

    // Part 3: 10s cooldown suppresses immediate re-emission on next cadence step (req 10), then lifts.
    for i in 8..10u32 {
        let ev = make_event(ts, bot_ip, [0x90 + i as u8; 16], 700 + i, 1_000 + (i % 4), false, false);
        ts += 500;
        let count = tracker.process_event(&ev, &mut seq, &mut summary, |_, _, _, _| scraper_out, &mut out);
        assert_eq!(count, 0, "cooldown must suppress re-emission within 10s");
    }
    ts += VERDICT_COOLDOWN_MS + 1_000;
    let mut emitted_after_cooldown = false;
    for i in 10..14u32 {
        let ev = make_event(ts, bot_ip, [0xA0 + i as u8; 16], 800 + i, 1_000 + (i % 4), false, false);
        ts += 100;
        let count = tracker.process_event(&ev, &mut seq, &mut summary, |_, _, _, _| scraper_out, &mut out);
        if count > 0 {
            emitted_after_cooldown = true;
        }
    }
    assert!(emitted_after_cooldown, "verdict must re-emit once 10s cooldown elapses");

    // Part 4: Zero session_fp skips Level B and emits IpOrPrefix from Level A directly.
    let before_ip_len = tracker.ip_len();
    let stateless_ip = ipv4_mapped(192, 0, 2, 77);
    let mut stateless_verdict = None;
    for i in 0..6u32 {
        let ev = make_event(ts, stateless_ip, [0u8; 16], 900 + i, 42, false, false);
        ts += 200;
        let count = tracker.process_event(&ev, &mut seq, &mut summary, |_, _, _, _| scraper_out, &mut out);
        if count > 0 {
            stateless_verdict = out[0];
        }
    }
    assert_eq!(tracker.ip_len(), before_ip_len, "session_fp == [0;16] must skip Level B");
    assert_eq!(stateless_verdict.expect("stateless verdict").target_scope, TargetScope::IpOrPrefix);
}

#[test]
fn test_window_lru_strictly_bounded_under_ip_flood() {
    let mut tracker = WindowTracker::new(6, 4, 49_152, 0);
    let mut seq = Box::new([[0i16; EVENT_FEATURES]; WINDOW_LEN]);
    let mut summary = [0.0f32; SUMMARY_FEATURES];
    let mut out = [None, None];
    let benign = InferenceOutput {
        predicted_class: SentinelClass::Benign,
        confidence_q16: 65_000,
        anomaly_mse_q16: 0,
        probs: [0.99, 0.01, 0.0, 0.0],
    };

    for i in 0..6_000u32 {
        let bytes = i.to_be_bytes();
        let ip = ipv4_mapped(10, bytes[1], bytes[2], bytes[3]);
        let mut fp = [0u8; 16];
        fp[0..4].copy_from_slice(&bytes);
        fp[15] = 1;
        let ev = make_event(100_000 + u64::from(i), ip, fp, i, i, false, false);
        let _ = tracker.process_event(&ev, &mut seq, &mut summary, |_, _, _, _| benign, &mut out);
    }
    assert!(tracker.session_len() <= MAX_SESSION_WINDOWS);
    assert_eq!(tracker.session_len(), MAX_SESSION_WINDOWS);
    assert!(tracker.ip_len() <= MAX_IP_WINDOWS);
    assert_eq!(tracker.ip_len(), MAX_IP_WINDOWS);

    // Oldest entry evicted, newest entry retained.
    let oldest_ip = ipv4_mapped(10, 0, 0, 0);
    let mut oldest_fp = [0u8; 16];
    oldest_fp[15] = 1;
    assert!(tracker.session_ring(oldest_ip, oldest_fp).is_none());
    let newest_bytes = 5_999u32.to_be_bytes();
    let newest_ip = ipv4_mapped(10, newest_bytes[1], newest_bytes[2], newest_bytes[3]);
    let mut newest_fp = [0u8; 16];
    newest_fp[0..4].copy_from_slice(&newest_bytes);
    newest_fp[15] = 1;
    assert!(tracker.session_ring(newest_ip, newest_fp).is_some());

    // Backward timestamp (ts < prev_ts) must clamp dt_log_ms to 0 without underflow.
    let mut backward_dt = None;
    let base_ip = ipv4_mapped(198, 51, 100, 99);
    let base_fp = [0x55; 16];
    for (idx, ts) in [50_000u64, 51_000, 52_000, 53_000, 54_000, 40_000].into_iter().enumerate() {
        let ev = make_event(ts, base_ip, base_fp, idx as u32, 7, true, true);
        let _ = tracker.process_event(
            &ev,
            &mut seq,
            &mut summary,
            |scope, window_seq, len, _| {
                if scope == TargetScope::Session {
                    backward_dt = Some(window_seq[len - 1][0]);
                }
                benign
            },
            &mut out,
        );
    }
    assert_eq!(backward_dt, Some(0), "backward timestamp must yield dt_log_ms == 0");
}

#[cfg(unix)]
#[test]
fn test_unix_server_handles_truncated_frame_and_reconnect_cleanly() {
    let dir = tempfile::tempdir().expect("tempdir");
    let sock_path = dir.path().join("sentinel.sock");
    let (hmdl_bytes, pk_bytes) = build_signed_model_bytes(16_384, 1);
    let verified = verify_hmdl_bytes(&hmdl_bytes, &pk_bytes).expect("verify hmdl");
    let model = Arc::new(SentinelModel::from_verified(&verified).expect("load model"));
    let expected_prefix: [u8; 4] = model.header().model_id[0..4].try_into().expect("4 bytes");

    let secret = b"super-secret-sentinel-key-32byte".to_vec();
    let cfg = SentinelServerConfig {
        socket_path: sock_path.clone(),
        secret: secret.clone(),
        allow_uid: None,
        allow_gid: None,
        workers: 1,
        io_timeout: Duration::from_secs(2),
        idle_timeout: Duration::from_secs(5),
        accept_poll_interval: Duration::from_millis(20),
    };
    let shutdown = Arc::new(AtomicBool::new(false));
    let server_shutdown = Arc::clone(&shutdown);
    let server_model = Arc::clone(&model);
    let handle = thread::spawn(move || run_unix_server(&cfg, &server_model, server_shutdown));

    wait_for_socket(&sock_path, Duration::from_secs(2));
    let mode = fs::symlink_metadata(&sock_path).expect("sock meta").permissions().mode() & 0o777;
    assert_eq!(mode, 0o660, "Unix socket permissions must be 0660");

    // Client #1: 17 garbage bytes + EOF.
    {
        let mut s = UnixStream::connect(&sock_path).expect("connect #1");
        s.write_all(&[0xDE; 17]).expect("write garbage");
        s.shutdown(std::net::Shutdown::Write).expect("shutdown write");
        let mut discard = [0u8; 16];
        let _ = s.read(&mut discard);
    }

    // Client #2: valid magic/version but unknown frame kind 99 + EOF.
    {
        let mut s = UnixStream::connect(&sock_path).expect("connect #2");
        let mut hdr = [0u8; 4];
        hdr[0..2].copy_from_slice(&WIRE_MAGIC.to_le_bytes());
        hdr[2] = WIRE_VERSION;
        hdr[3] = 99;
        s.write_all(&hdr).expect("write unknown kind");
        s.shutdown(std::net::Shutdown::Write).expect("shutdown write");
    }

    // Client #3: valid heartbeat + 6 events -> verified verdict frame.
    {
        let mut s = UnixStream::connect(&sock_path).expect("connect #3");
        s.set_read_timeout(Some(Duration::from_secs(2))).expect("read timeout");
        let hb = SentinelHeartbeatFrame { ts_ms: 1_766_340_123_456 };
        s.write_all(&hb.encode()).expect("send heartbeat");
        let mut hb_reply = [0u8; HEARTBEAT_FRAME_LEN];
        s.read_exact(&mut hb_reply).expect("read heartbeat reply");
        assert_eq!(SentinelHeartbeatFrame::decode(&hb_reply).expect("decode hb"), hb);

        let ip = ipv4_mapped(198, 51, 100, 7);
        let fp = [0x33; 16];
        for i in 0..6u32 {
            let ev = make_event(1_766_340_124_000 + u64::from(i) * 200, ip, fp, i, 77, false, false);
            s.write_all(&ev.encode()).expect("send event");
        }
        let mut verdict_buf = [0u8; VERDICT_FRAME_LEN];
        s.read_exact(&mut verdict_buf).expect("read verdict");
        let verdict = SentinelVerdictFrame::decode(&verdict_buf).expect("decode verdict");
        assert!(verify_verdict_mac(&secret, &verdict), "verdict BLAKE3 MAC must verify");
        assert!(!verify_verdict_mac(b"wrong-secret-key-0123456789abcde", &verdict));
        assert_eq!(verdict.model_id_prefix, expected_prefix);
        assert_eq!(verdict.window_events, 6);
        assert_eq!(verdict.target_scope, TargetScope::Session);
        assert_eq!(verdict.actor_ip, ip);
        assert_eq!(verdict.session_fp, fp);
    }

    shutdown.store(true, Ordering::Release);
    handle.join().expect("server thread join").expect("server clean exit");
    assert!(!sock_path.exists(), "socket file must be removed on clean shutdown");
}

#[cfg(unix)]
#[test]
fn test_stale_socket_cleanup_refuses_regular_file_and_symlink() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (hmdl_bytes, pk_bytes) = build_signed_model_bytes(49_152, 0);
    let verified = verify_hmdl_bytes(&hmdl_bytes, &pk_bytes).expect("verify hmdl");
    let model = SentinelModel::from_verified(&verified).expect("load model");
    let shutdown = Arc::new(AtomicBool::new(false));

    let regular = dir.path().join("not-a-socket");
    fs::write(&regular, b"preserve-me").expect("write regular");
    let cfg = SentinelServerConfig::new(regular.clone(), b"secret-key-at-least-16-bytes".to_vec());
    assert!(run_unix_server(&cfg, &model, Arc::clone(&shutdown)).is_err());
    assert_eq!(fs::read(&regular).expect("read regular"), b"preserve-me");

    let link = dir.path().join("link.sock");
    std::os::unix::fs::symlink(&regular, &link).expect("symlink");
    let cfg_link = SentinelServerConfig::new(link.clone(), b"secret-key-at-least-16-bytes".to_vec());
    assert!(run_unix_server(&cfg_link, &model, shutdown).is_err());
    assert!(fs::symlink_metadata(&link).expect("meta").file_type().is_symlink());
}

/// Starts a sidecar in this process and returns it with the switch that stops it.
#[cfg(unix)]
fn start_server(
    sock_path: &Path,
    model: &Arc<SentinelModel>,
) -> (thread::JoinHandle<Result<(), haldir_sentinel::server::ServerError>>, Arc<AtomicBool>) {
    let cfg = SentinelServerConfig::new(sock_path.to_path_buf(), b"second-copy-secret-key-32-bytes!".to_vec());
    let (model, stop) = (Arc::clone(model), Arc::new(AtomicBool::new(false)));
    let seen = Arc::clone(&stop);
    (thread::spawn(move || run_unix_server(&cfg, &model, seen)), stop)
}

#[cfg(unix)]
fn assert_echoes(sock_path: &Path, label: &str) {
    let mut s = UnixStream::connect(sock_path).unwrap_or_else(|e| panic!("{label}: connect: {e}"));
    s.set_read_timeout(Some(Duration::from_secs(5))).expect("timeout");
    let hb = SentinelHeartbeatFrame { ts_ms: 4_242 };
    s.write_all(&hb.encode()).expect("send hb");
    let mut buf = [0u8; HEARTBEAT_FRAME_LEN];
    s.read_exact(&mut buf).unwrap_or_else(|e| panic!("{label}: read: {e}"));
    assert_eq!(SentinelHeartbeatFrame::decode(&buf).expect("decode"), hb);
}

#[cfg(unix)]
fn small_model() -> Arc<SentinelModel> {
    let (hmdl_bytes, pk_bytes) = build_signed_model_bytes(16_384, 1);
    let verified = verify_hmdl_bytes(&hmdl_bytes, &pk_bytes).expect("verify hmdl");
    Arc::new(SentinelModel::from_verified(&verified).expect("load model"))
}

#[cfg(unix)]
#[test]
fn test_second_sidecar_leaves_the_socket_of_a_running_one_alone() {
    let dir = tempfile::tempdir().expect("tempdir");
    let sock_path = dir.path().join("sentinel.sock");
    let model = small_model();

    let (a, stop_a) = start_server(&sock_path, &model);
    wait_for_socket(&sock_path, Duration::from_secs(2));
    thread::sleep(Duration::from_millis(50));
    assert_echoes(&sock_path, "before the second copy");

    let (b, stop_b) = start_server(&sock_path, &model);
    thread::sleep(Duration::from_millis(500));
    stop_b.store(true, Ordering::Release);
    let second = b.join().expect("join b");
    let message = second.err().map(|e| e.to_string()).unwrap_or_default();
    assert!(message.contains("in use"), "a second copy must refuse a socket that is in use: {message:?}");
    assert_echoes(&sock_path, "after the second copy");

    stop_a.store(true, Ordering::Release);
    a.join().expect("join a").expect("clean exit");
    assert!(!sock_path.exists());
}

/// The socket that a killed sidecar left behind must not keep the next one from starting.
#[cfg(unix)]
#[test]
fn test_sidecar_replaces_the_socket_of_a_dead_one() {
    let dir = tempfile::tempdir().expect("tempdir");
    let sock_path = dir.path().join("sentinel.sock");
    drop(std::os::unix::net::UnixListener::bind(&sock_path).expect("bind"));
    assert!(sock_path.exists(), "std leaves the socket file behind, like a killed process");

    let (server, stop) = start_server(&sock_path, &small_model());
    thread::sleep(Duration::from_millis(500));
    assert_echoes(&sock_path, "after the leftover");
    stop.store(true, Ordering::Release);
    server.join().expect("join").expect("clean exit");
    assert!(!sock_path.exists());
}

/// Somebody removed the socket and another process made its own there: it is not ours to remove.
#[cfg(unix)]
#[test]
fn test_sidecar_removes_only_its_own_socket_when_it_stops() {
    let dir = tempfile::tempdir().expect("tempdir");
    let sock_path = dir.path().join("sentinel.sock");
    let model = small_model();
    let (old, stop_old) = start_server(&sock_path, &model);
    wait_for_socket(&sock_path, Duration::from_secs(2));
    thread::sleep(Duration::from_millis(50));
    fs::remove_file(&sock_path).expect("remove");
    let (new, stop_new) = start_server(&sock_path, &model);
    wait_for_socket(&sock_path, Duration::from_secs(2));
    thread::sleep(Duration::from_millis(50));

    stop_old.store(true, Ordering::Release);
    old.join().expect("join old").expect("clean exit");
    assert_echoes(&sock_path, "after the old one stopped");
    stop_new.store(true, Ordering::Release);
    new.join().expect("join new").expect("clean exit");
    assert!(!sock_path.exists());
}

/// Nobody can connect to a stopped process whose backlog is full, but its socket is not a leftover.
#[cfg(target_os = "linux")]
#[test]
fn test_second_sidecar_neither_waits_for_nor_replaces_a_frozen_one() {
    use rustix::net::{AddressFamily, SocketAddrUnix, SocketFlags, SocketType, bind, connect, listen, socket_with};

    let dir = tempfile::tempdir().expect("tempdir");
    let sock_path = dir.path().join("sentinel.sock");
    let addr = SocketAddrUnix::new(&sock_path).expect("address");
    let open = || {
        let flags = SocketFlags::NONBLOCK | SocketFlags::CLOEXEC;
        socket_with(AddressFamily::UNIX, SocketType::STREAM, flags, None).expect("socket")
    };
    let frozen = open();
    bind(&frozen, &addr).expect("bind");
    listen(&frozen, 1).expect("listen");
    let mut waiting = Vec::new();
    loop {
        let client = open();
        if connect(&client, &addr).is_err() {
            break;
        }
        waiting.push(client);
        assert!(waiting.len() < 64, "the backlog never fills");
    }

    let (server, stop) = start_server(&sock_path, &small_model());
    thread::sleep(Duration::from_secs(1));
    let returned = server.is_finished();
    stop.store(true, Ordering::Release);
    drop(frozen);
    let second = server.join().expect("join");
    assert!(returned, "the second copy waits for the frozen one");
    assert!(second.is_err_and(|e| e.to_string().contains("in use")));
    assert!(sock_path.exists());
}

/// `haldir` compares verdicts with its own `sentinel.tarpit_threshold`, not with the value signed in
/// the model, so the sidecar must say when that value is above the default (0.92).
#[cfg(unix)]
#[test]
fn test_sidecar_reports_a_tarpit_threshold_calibrated_above_the_default() {
    let dir = tempfile::tempdir().expect("tempdir");
    let model_path = dir.path().join("model.hmdl");
    let pk_path = dir.path().join("model.pk");
    let secret_path = dir.path().join("sentinel.key");
    write_mode(&secret_path, b"top-secret-hmac-key-never-log-me", 0o600);
    for (calibrated_q16, expected) in [
        (60_292, None),
        (62_949, Some("sentinel.tarpit_threshold = 0.9606")),
        (65_535, Some("keep sentinel.mode = \"shadow\"")),
    ] {
        let (hmdl, pk) = build_calibrated_model_bytes(calibrated_q16, 49_152, 0);
        write_mode(&model_path, &hmdl, 0o644);
        write_mode(&pk_path, &pk, 0o644);
        let sock_path = dir.path().join(format!("{calibrated_q16}.sock"));
        let child = Command::new(env!("CARGO_BIN_EXE_haldir-sentinel"))
            .args(["--socket", sock_path.to_str().expect("utf8")])
            .args(["--model", model_path.to_str().expect("utf8")])
            .args(["--model-pk", pk_path.to_str().expect("utf8")])
            .args(["--secret-file", secret_path.to_str().expect("utf8")])
            .arg("--no-sandbox")
            .stderr(std::process::Stdio::piped())
            .spawn()
            .expect("spawn sidecar");
        wait_for_socket(&sock_path, Duration::from_secs(10));
        let pid = child.id().to_string();
        assert!(Command::new("kill").args(["-TERM", &pid]).status().expect("SIGTERM").success());
        let out = child.wait_with_output().expect("wait sidecar");
        assert!(out.status.success());
        let stderr = String::from_utf8_lossy(&out.stderr);
        match expected {
            Some(advice) => assert!(stderr.contains(advice), "{calibrated_q16}: {stderr}"),
            None => assert_eq!(stderr, ""),
        }
    }
}

#[cfg(unix)]
#[test]
fn test_cli_fail_closed_and_sigterm_shutdown() {
    let bin = env!("CARGO_BIN_EXE_haldir-sentinel");
    let out_ver = Command::new(bin).arg("--version").output().expect("run --version");
    assert!(out_ver.status.success());
    assert!(String::from_utf8_lossy(&out_ver.stdout).contains("haldir-sentinel"));

    let out_help = Command::new(bin).arg("--help").output().expect("run --help");
    assert!(out_help.status.success());

    let dir = tempfile::tempdir().expect("tempdir");
    let (hmdl_bytes, pk_bytes) = build_signed_model_bytes(49_152, 0);
    let model_path = dir.path().join("model.hmdl");
    let pk_path = dir.path().join("model.pk");
    let secret_path = dir.path().join("sentinel.key");
    let sock_path = dir.path().join("sentinel.sock");
    let secret_text = "top-secret-hmac-key-never-log-me";

    write_mode(&model_path, &hmdl_bytes, 0o644);
    write_mode(&pk_path, &pk_bytes, 0o644);
    write_mode(&secret_path, secret_text.as_bytes(), 0o600);

    // 1. Tampered .hmdl must exit non-zero without creating socket.
    let mut tampered = hmdl_bytes.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 0x01;
    let bad_model = dir.path().join("bad.hmdl");
    write_mode(&bad_model, &tampered, 0o644);
    let bad_out = Command::new(bin)
        .args(["--socket", sock_path.to_str().expect("utf8")])
        .args(["--model", bad_model.to_str().expect("utf8")])
        .args(["--model-pk", pk_path.to_str().expect("utf8")])
        .args(["--secret-file", secret_path.to_str().expect("utf8")])
        .arg("--no-sandbox")
        .output()
        .expect("run tampered");
    assert!(!bad_out.status.success());
    assert!(!sock_path.exists());
    assert!(!String::from_utf8_lossy(&bad_out.stderr).contains(secret_text));

    // 2. World-readable 0644 secret must exit non-zero without creating socket.
    let world_secret = dir.path().join("world.key");
    write_mode(&world_secret, secret_text.as_bytes(), 0o644);
    let ww_out = Command::new(bin)
        .args(["--socket", sock_path.to_str().expect("utf8")])
        .args(["--model", model_path.to_str().expect("utf8")])
        .args(["--model-pk", pk_path.to_str().expect("utf8")])
        .args(["--secret-file", world_secret.to_str().expect("utf8")])
        .arg("--no-sandbox")
        .output()
        .expect("run world secret");
    assert!(!ww_out.status.success());
    assert!(!sock_path.exists());
    assert!(!String::from_utf8_lossy(&ww_out.stderr).contains(secret_text));

    // 3. Symlink secret and short secret must fail closed.
    let sym_secret = dir.path().join("sym.key");
    std::os::unix::fs::symlink(&secret_path, &sym_secret).expect("symlink secret");
    let sym_out = Command::new(bin)
        .args(["--socket", sock_path.to_str().expect("utf8")])
        .args(["--model", model_path.to_str().expect("utf8")])
        .args(["--model-pk", pk_path.to_str().expect("utf8")])
        .args(["--secret-file", sym_secret.to_str().expect("utf8")])
        .arg("--no-sandbox")
        .output()
        .expect("run sym secret");
    assert!(!sym_out.status.success());
    assert!(!sock_path.exists());

    let short_secret = dir.path().join("short.key");
    write_mode(&short_secret, b"too-short", 0o600);
    let sh_out = Command::new(bin)
        .args(["--socket", sock_path.to_str().expect("utf8")])
        .args(["--model", model_path.to_str().expect("utf8")])
        .args(["--model-pk", pk_path.to_str().expect("utf8")])
        .args(["--secret-file", short_secret.to_str().expect("utf8")])
        .arg("--no-sandbox")
        .output()
        .expect("run short secret");
    assert!(!sh_out.status.success());
    assert!(!sock_path.exists());

    // 4. Invalid --workers values fail closed with exit code 2 without creating socket.
    for bad_w in ["0", "33", "bogus"] {
        let w_out = Command::new(bin)
            .args(["--socket", sock_path.to_str().expect("utf8")])
            .args(["--model", model_path.to_str().expect("utf8")])
            .args(["--model-pk", pk_path.to_str().expect("utf8")])
            .args(["--secret-file", secret_path.to_str().expect("utf8")])
            .args(["--workers", bad_w])
            .arg("--no-sandbox")
            .output()
            .expect("run bad workers");
        assert!(!w_out.status.success(), "--workers {bad_w} must fail closed");
        assert!(!sock_path.exists());
    }

    // 5. Valid startup (--workers 2) serves heartbeat and shuts down cleanly on SIGTERM, removing socket.
    let mut child = Command::new(bin)
        .args(["--socket", sock_path.to_str().expect("utf8")])
        .args(["--model", model_path.to_str().expect("utf8")])
        .args(["--model-pk", pk_path.to_str().expect("utf8")])
        .args(["--secret-file", secret_path.to_str().expect("utf8")])
        .args(["--workers", "2"])
        .arg("--no-sandbox")
        .spawn()
        .expect("spawn valid sidecar");
    wait_for_socket(&sock_path, Duration::from_secs(3));
    let mut s = UnixStream::connect(&sock_path).expect("connect daemon");
    s.set_read_timeout(Some(Duration::from_secs(2))).expect("timeout");
    let hb = SentinelHeartbeatFrame { ts_ms: 999_888_777 };
    s.write_all(&hb.encode()).expect("write hb");
    let mut buf = [0u8; HEARTBEAT_FRAME_LEN];
    s.read_exact(&mut buf).expect("read hb");
    assert_eq!(SentinelHeartbeatFrame::decode(&buf).expect("decode hb"), hb);
    drop(s);

    let pid = child.id().to_string();
    let kill_status = Command::new("kill")
        .args(["-TERM", &pid])
        .status()
        .expect("send SIGTERM");
    assert!(kill_status.success());
    let exit = child.wait().expect("wait child");
    assert!(exit.success(), "sidecar must exit 0 on SIGTERM, got {exit:?}");
    assert!(!sock_path.exists(), "SIGTERM must remove socket file");
}

#[test]
fn test_backward_clock_jump_does_not_extend_cooldown() {
    let mut tracker = WindowTracker::new(6, 4, 49_152, 0);
    let mut seq = Box::new([[0i16; EVENT_FEATURES]; WINDOW_LEN]);
    let mut summary = [0.0f32; SUMMARY_FEATURES];
    let mut out = [None, None];
    let attack = InferenceOutput {
        predicted_class: SentinelClass::StealthAiAgent,
        confidence_q16: 65_535,
        anomaly_mse_q16: 0,
        probs: [0.0, 1.0, 0.0, 0.0],
    };
    let ip = ipv4_mapped(198, 51, 100, 88);
    let fp = [0x44; 16];

    // Events 1..6 trigger verdict at ts = 100_000.
    let mut emitted_at_100k = 0usize;
    for i in 0..6u64 {
        let ev = make_event(95_000 + i * 1_000, ip, fp, i as u32, 7, false, false);
        emitted_at_100k += tracker.process_event(&ev, &mut seq, &mut summary, |_, _, _, _| attack, &mut out);
    }
    assert_eq!(emitted_at_100k, 1, "initial verdict must emit at ts = 100_000");

    // Events 7..10 at ts = 105_000 are within forward 10s cooldown -> suppressed.
    let mut emitted_at_105k = 0usize;
    for i in 0..4u64 {
        let ev = make_event(102_000 + i * 1_000, ip, fp, 10 + i as u32, 7, false, false);
        emitted_at_105k += tracker.process_event(&ev, &mut seq, &mut summary, |_, _, _, _| attack, &mut out);
    }
    assert_eq!(emitted_at_105k, 0, "forward event within 10s cooldown must stay suppressed");

    // Events 11..14 after backward clock jump to ts = 50_000 must NOT stay silenced indefinitely.
    let mut emitted_at_50k = 0usize;
    for i in 0..4u64 {
        let ev = make_event(50_000 + i, ip, fp, 20 + i as u32, 7, false, false);
        emitted_at_50k += tracker.process_event(&ev, &mut seq, &mut summary, |_, _, _, _| attack, &mut out);
    }
    assert_eq!(emitted_at_50k, 1, "backward clock jump must not extend cooldown indefinitely");
}

#[cfg(unix)]
#[test]
fn test_concurrent_idle_peer_does_not_block_other_clients() {
    let dir = tempfile::tempdir().expect("tempdir");
    let sock_path = dir.path().join("sentinel.sock");
    let (hmdl_bytes, pk_bytes) = build_signed_model_bytes(16_384, 1);
    let verified = verify_hmdl_bytes(&hmdl_bytes, &pk_bytes).expect("verify hmdl");
    let model = Arc::new(SentinelModel::from_verified(&verified).expect("load model"));
    let secret = b"concurrent-peer-secret-key-32byt".to_vec();
    let cfg = SentinelServerConfig::new(sock_path.clone(), secret.clone());
    let shutdown = Arc::new(AtomicBool::new(false));
    let server_shutdown = Arc::clone(&shutdown);
    let server_model = Arc::clone(&model);
    let handle = thread::spawn(move || run_unix_server(&cfg, &server_model, server_shutdown));

    wait_for_socket(&sock_path, Duration::from_secs(2));

    // Client 1 connects and stays idle (simulating persistent Haldir connection).
    let mut client1 = UnixStream::connect(&sock_path).expect("connect client 1");
    client1.set_read_timeout(Some(Duration::from_secs(2))).expect("timeout 1");
    thread::sleep(Duration::from_millis(50));

    // Client 2 connects concurrently (simulating `haldir doctor` probe or reconnect) and gets replies immediately.
    let mut client2 = UnixStream::connect(&sock_path).expect("connect client 2");
    client2.set_read_timeout(Some(Duration::from_secs(2))).expect("timeout 2");
    let hb2 = SentinelHeartbeatFrame { ts_ms: 222_333_444 };
    client2.write_all(&hb2.encode()).expect("client 2 send hb");
    let mut reply2 = [0u8; HEARTBEAT_FRAME_LEN];
    client2.read_exact(&mut reply2).expect("client 2 must not be blocked by idle client 1");
    assert_eq!(SentinelHeartbeatFrame::decode(&reply2).expect("decode hb2"), hb2);

    // Client 2 also gets a verified verdict while Client 1 remains open and idle.
    let ip = ipv4_mapped(192, 0, 2, 55);
    let fp = [0x66; 16];
    for i in 0..6u32 {
        let ev = make_event(1_766_340_200_000 + u64::from(i) * 100, ip, fp, i, 91, false, false);
        client2.write_all(&ev.encode()).expect("client 2 send event");
    }
    let mut verdict_buf = [0u8; VERDICT_FRAME_LEN];
    client2.read_exact(&mut verdict_buf).expect("client 2 read verdict");
    let verdict = SentinelVerdictFrame::decode(&verdict_buf).expect("decode verdict");
    assert!(verify_verdict_mac(&secret, &verdict));

    // Client 1 subsequently sends a heartbeat and also receives its reply cleanly.
    let hb1 = SentinelHeartbeatFrame { ts_ms: 111_222_333 };
    client1.write_all(&hb1.encode()).expect("client 1 send hb");
    let mut reply1 = [0u8; HEARTBEAT_FRAME_LEN];
    client1.read_exact(&mut reply1).expect("client 1 read hb reply");
    assert_eq!(SentinelHeartbeatFrame::decode(&reply1).expect("decode hb1"), hb1);

    drop(client1);
    drop(client2);
    shutdown.store(true, Ordering::Release);
    handle.join().expect("join").expect("clean exit");
}

#[test]
fn test_shard_for_actor_and_parse_workers_arg() {
    assert_eq!(parse_workers_arg("1"), Ok(1));
    assert_eq!(parse_workers_arg("8"), Ok(8));
    assert_eq!(parse_workers_arg(&MAX_WORKERS.to_string()), Ok(MAX_WORKERS));
    let auto = parse_workers_arg("auto").expect("auto valid");
    assert!((1..=AUTO_WORKERS_CAP).contains(&auto));
    assert!(parse_workers_arg("0").is_err());
    assert!(parse_workers_arg(&(MAX_WORKERS + 1).to_string()).is_err());
    assert!(parse_workers_arg("abc").is_err());

    let v6_a = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 1];
    let v6_b = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 1, 0xde, 0xad, 0xbe, 0xef, 0, 0, 0, 9];
    for w in [1usize, 2, 4, 8, 16, 32] {
        assert_eq!(
            shard_for_actor(&v6_a, w),
            shard_for_actor(&v6_b, w),
            "same IPv6 /64 prefix must always map to the same shard for workers={w}"
        );
    }

    let mut seen = [false; 8];
    for i in 0..64u8 {
        let ip = ipv4_mapped(198, 51, 100, i);
        seen[shard_for_actor(&ip, 8)] = true;
    }
    assert!(seen.iter().all(|&b| b), "sequential IPv4 addresses must spread across all 8 shards");
}

#[cfg(unix)]
fn send_workload_and_collect_verdicts(
    sock_path: &Path,
    secret: &[u8],
) -> Vec<SentinelVerdictFrame> {
    let mut s = UnixStream::connect(sock_path).expect("connect");
    s.set_read_timeout(Some(Duration::from_secs(5))).expect("timeout");
    let mut payload = Vec::new();
    let mut ts = 1_766_500_000_000u64;

    // 12 IPv4 actors x 6 events (Level A)
    for a in 0..12u8 {
        let ip = ipv4_mapped(198, 51, 100, 10 + a);
        let fp = [0x10 + a; 16];
        for i in 0..6u32 {
            payload.extend_from_slice(&make_event(ts, ip, fp, 100 + i, 50 + u32::from(a), false, false).encode());
            ts += 100;
        }
    }
    // 2 rotating-UA native IPv6 /64 actors (2 host IDs in same /64 -> Level B)
    for prefix in 0..2u8 {
        for i in 0..8u32 {
            let mut ip = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 10 + prefix, 0, 0, 0, 0, 0, 0, 0, 0];
            ip[15] = (i % 2) as u8 + 1;
            let fp = [0x80 + prefix * 16 + i as u8; 16];
            payload.extend_from_slice(&make_event(ts, ip, fp, 500 + i, 1000 + (i % 4), false, false).encode());
            ts += 100;
        }
    }
    // CGNAT IPv4: 5 shoppers x 2 events (must suppress Level B)
    let nat_ip = ipv4_mapped(203, 0, 113, 99);
    for round in 0..2u32 {
        for sh in 0..5u8 {
            payload.extend_from_slice(
                &make_event(ts, nat_ip, [0xE0 + sh; 16], 900 + round, 2000 + u32::from(sh), true, true).encode(),
            );
            ts += 100;
        }
    }
    let hb = SentinelHeartbeatFrame { ts_ms: 42_424_242 };
    payload.extend_from_slice(&hb.encode());
    s.write_all(&payload).expect("write workload");

    let mut verdicts = Vec::new();
    let mut hdr = [0u8; 4];
    loop {
        s.read_exact(&mut hdr).expect("read header");
        match hdr[3] {
            2 => {
                let mut rest = [0u8; VERDICT_FRAME_LEN - 4];
                s.read_exact(&mut rest).expect("read verdict");
                let mut full = [0u8; VERDICT_FRAME_LEN];
                full[..4].copy_from_slice(&hdr);
                full[4..].copy_from_slice(&rest);
                let v = SentinelVerdictFrame::decode(&full).expect("decode verdict");
                assert!(verify_verdict_mac(secret, &v), "verdict MAC must verify");
                verdicts.push(v);
            }
            3 => {
                let mut rest = [0u8; HEARTBEAT_FRAME_LEN - 4];
                s.read_exact(&mut rest).expect("read hb");
                let mut full = [0u8; HEARTBEAT_FRAME_LEN];
                full[..4].copy_from_slice(&hdr);
                full[4..].copy_from_slice(&rest);
                assert_eq!(SentinelHeartbeatFrame::decode(&full).expect("decode hb"), hb);
                break;
            }
            other => panic!("unexpected wire kind {other}"),
        }
    }
    verdicts.sort_by_key(|v| (v.actor_ip, v.session_fp, v.target_scope.as_u8(), v.ts_ms));
    verdicts
}

#[cfg(unix)]
#[test]
fn test_multi_worker_parity_and_heartbeat_barrier_ordering() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (hmdl_bytes, pk_bytes) = build_signed_model_bytes(16_384, 1);
    let verified = verify_hmdl_bytes(&hmdl_bytes, &pk_bytes).expect("verify hmdl");
    let model = Arc::new(SentinelModel::from_verified(&verified).expect("load model"));
    let secret = b"multi-worker-parity-secret-32byt".to_vec();

    // Run identical workload on workers=1 and workers=4 and assert exact bit-for-bit verdict parity.
    let mut collected = Vec::new();
    for workers in [1usize, 4usize] {
        let sock_path = dir.path().join(format!("sentinel-w{workers}.sock"));
        let mut cfg = SentinelServerConfig::new(sock_path.clone(), secret.clone());
        cfg.workers = workers;
        cfg.accept_poll_interval = Duration::from_millis(10);
        let shutdown = Arc::new(AtomicBool::new(false));
        let sh = Arc::clone(&shutdown);
        let m = Arc::clone(&model);
        let handle = thread::spawn(move || run_unix_server(&cfg, &m, sh));
        wait_for_socket(&sock_path, Duration::from_secs(2));

        let verdicts = send_workload_and_collect_verdicts(&sock_path, &secret);
        assert!(verdicts.len() >= 12, "workers={workers} expected >= 12 verdicts, got {}", verdicts.len());
        collected.push(verdicts);

        // On workers=4, also verify 4 concurrent peers with barriers simultaneously.
        if workers == 4 {
            let mut clients = Vec::new();
            for cid in 0..4u8 {
                let sp = sock_path.clone();
                let sec = secret.clone();
                clients.push(thread::spawn(move || {
                    let mut s = UnixStream::connect(&sp).expect("connect conc");
                    s.set_read_timeout(Some(Duration::from_secs(5))).expect("timeout");
                    let mut buf = Vec::new();
                    for a in 0..8u8 {
                        let ip = ipv4_mapped(10, cid, 0, a + 1);
                        let fp = [0x40 + cid * 16 + a; 16];
                        for step in 0..6u32 {
                            buf.extend_from_slice(
                                &make_event(1_766_600_000_000 + u64::from(step) * 50, ip, fp, step, 33, false, false).encode(),
                            );
                        }
                    }
                    let hb = SentinelHeartbeatFrame { ts_ms: 88_000 + u64::from(cid) };
                    buf.extend_from_slice(&hb.encode());
                    s.write_all(&buf).expect("write conc");
                    let mut got = 0usize;
                    let mut hdr = [0u8; 4];
                    loop {
                        s.read_exact(&mut hdr).expect("read conc hdr");
                        if hdr[3] == 2 {
                            let mut rest = [0u8; VERDICT_FRAME_LEN - 4];
                            s.read_exact(&mut rest).expect("read conc verdict");
                            let mut full = [0u8; VERDICT_FRAME_LEN];
                            full[..4].copy_from_slice(&hdr);
                            full[4..].copy_from_slice(&rest);
                            let v = SentinelVerdictFrame::decode(&full).expect("decode");
                            assert!(verify_verdict_mac(&sec, &v));
                            got += 1;
                        } else if hdr[3] == 3 {
                            let mut rest = [0u8; HEARTBEAT_FRAME_LEN - 4];
                            s.read_exact(&mut rest).expect("read conc hb");
                            break;
                        } else {
                            panic!("unexpected kind {}", hdr[3]);
                        }
                    }
                    assert_eq!(got, 8, "client {cid} must receive all 8 verdicts before heartbeat barrier");
                }));
            }
            for c in clients {
                c.join().expect("client join");
            }
        }

        shutdown.store(true, Ordering::Release);
        handle.join().expect("server join").expect("clean exit");
        assert!(!sock_path.exists());
    }
    assert_eq!(collected[0], collected[1], "workers=4 verdicts must match workers=1 bit-for-bit");
}

#[test]
fn test_server_config_debug_redacts_secret() {
    let secret = b"top-secret-verdict-hmac-key-2026".to_vec();
    let cfg = SentinelServerConfig::new(std::path::PathBuf::from("/tmp/sentinel.sock"), secret);
    let compact = format!("{cfg:?}");
    let pretty = format!("{cfg:#?}");
    for rendered in [&compact, &pretty] {
        assert!(rendered.contains("<redacted>"), "Debug must redact secret: {rendered}");
        assert!(!rendered.contains("116, 111, 112"), "Debug leaked raw secret bytes: {rendered}");
        assert!(!rendered.contains("top-secret"), "Debug leaked raw secret text: {rendered}");
    }
}

#[cfg(unix)]
#[test]
fn test_cleanup_stale_socket_preserves_datagram_and_inaccessible_live_sockets() {
    use std::os::unix::net::{UnixDatagram, UnixListener};

    let dir = tempfile::tempdir().expect("tempdir");
    let model = small_model();
    let shutdown = Arc::new(AtomicBool::new(true));

    // 1. Live SOCK_DGRAM socket (connect with SOCK_STREAM yields EPROTOTYPE) must NOT be unlinked.
    let dgram_path = dir.path().join("other-dgram.sock");
    let _dgram = UnixDatagram::bind(&dgram_path).expect("bind dgram");
    let cfg_dgram = SentinelServerConfig::new(dgram_path.clone(), b"secret-key-at-least-16-bytes".to_vec());
    let err_dgram = run_unix_server(&cfg_dgram, &model, Arc::clone(&shutdown))
        .expect_err("must refuse live datagram socket")
        .to_string();
    assert!(err_dgram.contains("in use"), "expected SocketInUse, got: {err_dgram}");
    assert!(dgram_path.exists(), "must not unlink live datagram socket");

    // 2. Live SOCK_STREAM socket with 0000 permissions (EACCES for non-root) must NOT be unlinked.
    let locked_path = dir.path().join("locked-stream.sock");
    let _locked = UnixListener::bind(&locked_path).expect("bind locked");
    fs::set_permissions(&locked_path, fs::Permissions::from_mode(0o000)).expect("chmod 0000");
    let cfg_locked = SentinelServerConfig::new(locked_path.clone(), b"secret-key-at-least-16-bytes".to_vec());
    let err_locked = run_unix_server(&cfg_locked, &model, shutdown)
        .expect_err("must refuse inaccessible live stream socket")
        .to_string();
    assert!(err_locked.contains("in use"), "expected SocketInUse, got: {err_locked}");
    assert!(locked_path.exists(), "must not unlink inaccessible live stream socket");
    let _ = fs::set_permissions(&locked_path, fs::Permissions::from_mode(0o600));
}

#[cfg(unix)]
#[test]
fn test_concurrent_socket_binds_preserve_0660_mode_and_directory_umask() {
    let dir = tempfile::tempdir().expect("tempdir");
    let model = small_model();

    let mut servers = Vec::new();
    for i in 0..6usize {
        let sock = dir.path().join(format!("concurrent-{i}.sock"));
        let (handle, stop) = start_server(&sock, &model);
        servers.push((sock, handle, stop));
    }

    let dir_root = dir.path().to_path_buf();
    let dir_workers: Vec<_> = (0..2usize)
        .map(|worker| {
            let root = dir_root.clone();
            thread::spawn(move || {
                for step in 0..25usize {
                    let sub = root.join(format!("mk-{worker}-{step}"));
                    fs::create_dir(&sub).expect("concurrent create_dir");
                    fs::write(sub.join("probe"), b"ok").expect("write inside newly created dir");
                    let tmp = tempfile::tempdir_in(&root).expect("concurrent tempdir_in");
                    fs::write(tmp.path().join("ok"), b"1").expect("write inside tempdir");
                }
            })
        })
        .collect();

    for (sock, _, _) in &servers {
        wait_for_socket(sock, Duration::from_secs(3));
        assert_echoes(sock, "concurrent bind");
        let mode = fs::symlink_metadata(sock).expect("sock meta").permissions().mode() & 0o777;
        assert_eq!(mode, 0o660, "socket {} mode must be 0660, got {mode:o}", sock.display());
    }
    for worker in dir_workers {
        worker.join().expect("dir worker");
    }
    for (sock, handle, stop) in servers {
        stop.store(true, Ordering::Release);
        handle.join().expect("join").expect("clean exit");
        assert!(!sock.exists());
    }

    // A failed bind (missing parent directory) must restore umask cleanly via RAII guard.
    let bad_sock = dir.path().join("missing-parent/sentinel.sock");
    let bad_cfg = SentinelServerConfig::new(bad_sock, b"secret-key-at-least-16-bytes".to_vec());
    assert!(run_unix_server(&bad_cfg, &model, Arc::new(AtomicBool::new(true))).is_err());

    let after_dir = dir.path().join("after-failed-bind");
    fs::create_dir(&after_dir).expect("create_dir after failed bind");
    fs::write(after_dir.join("ok"), b"ok").expect("write inside dir after failed bind");
    let after_sock = after_dir.join("ok.sock");
    let (handle, stop) = start_server(&after_sock, &model);
    wait_for_socket(&after_sock, Duration::from_secs(3));
    assert_echoes(&after_sock, "after failed bind");
    let mode = fs::symlink_metadata(&after_sock).expect("meta").permissions().mode() & 0o777;
    assert_eq!(mode, 0o660, "socket after failed bind must be 0660, got {mode:o}");
    stop.store(true, Ordering::Release);
    handle.join().expect("join").expect("clean exit");
}
