use std::collections::HashSet;
use std::fs::{self, File};
use std::io::Write;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use flate2::Compression;
use flate2::write::GzEncoder;
use haldir_sentinel::hmdl::load_verified_hmdl;
use haldir_sentinel::model::{ScratchBuf, SentinelModel};
use haldir_sentinel_proto::arch::{EVENT_FEATURES, EXPECTED_PARAM_COUNT, SUMMARY_FEATURES, WINDOW_LEN};
use haldir_sentinel_proto::features::{
    FLAG_STATUS_4XX, FLAG_STATUS_404, FLAG_UA_COHERENCE_MISMATCH, Q8_ONE, STATUS_FLAGS_MASK,
};
use haldir_sentinel_proto::wire::SentinelClass;
use haldir_sentinel_train::caddy_extract::{ExtractMode, ExtractOptions, extract_caddy_logs};
use haldir_sentinel_train::dataset::{DatasetSample, read_hds, split_grouped, write_hds};
use haldir_sentinel_train::error::TrainError;
use haldir_sentinel_train::export::{keygen_to_dir, validate_sk_file, verify_hmdl_file, write_signed_hmdl};
use haldir_sentinel_train::nn_bwd::backward_sample;
use haldir_sentinel_train::nn_fwd::{forward_sample, forward_sample_loss};
use haldir_sentinel_train::nn_params::ModelParams;
use haldir_sentinel_train::nn_train::{TrainConfig, train_model};
use haldir_sentinel_train::quantize::{calibrate_and_quantize, quantize_row_i8};
use haldir_sentinel_train::quantize_eval::infer_quantized;
use haldir_sentinel_train::sim_gen::generate_sim_windows;

struct CaddyLine<'a> {
    ts: f64,
    ip: &'a str,
    uri: &'a str,
    status: u16,
    decision: Option<&'a str>,
    ua: &'a str,
    has_cookie: bool,
    referer: Option<&'a str>,
}

fn caddy_line(row: CaddyLine<'_>) -> String {
    let mut headers = serde_json::Map::new();
    headers.insert("User-Agent".to_owned(), serde_json::json!([row.ua]));
    headers.insert("Accept".to_owned(), serde_json::json!(["text/html"]));
    headers.insert("Accept-Encoding".to_owned(), serde_json::json!(["gzip, br"]));
    headers.insert("Accept-Language".to_owned(), serde_json::json!(["en-US,en;q=0.9"]));
    headers.insert("Sec-Fetch-Site".to_owned(), serde_json::json!(["same-origin"]));
    headers.insert("Sec-Fetch-Mode".to_owned(), serde_json::json!(["navigate"]));
    headers.insert("Sec-Fetch-Dest".to_owned(), serde_json::json!(["document"]));
    if row.has_cookie {
        headers.insert("Cookie".to_owned(), serde_json::json!(["PRESENT"]));
    }
    if let Some(ref_val) = row.referer {
        headers.insert("Referer".to_owned(), serde_json::json!([ref_val]));
    }
    let mut obj = serde_json::json!({
        "ts": row.ts,
        "status": row.status,
        "request": {
            "client_ip": row.ip,
            "remote_ip": row.ip,
            "method": "GET",
            "uri": row.uri,
            "host": "shop.example.test",
            "headers": headers
        }
    });
    if let Some(dec) = row.decision {
        obj.as_object_mut()
            .expect("json object")
            .insert("haldir_decision".to_owned(), serde_json::json!(dec));
    }
    obj.to_string()
}

#[test]
fn test_caddy_extract_plain_and_gzip_strips_pii_and_honors_haldir_decision() {
    let dir = tempfile::tempdir().expect("tempdir");
    let plain_path = dir.path().join("access.jsonl");
    let gz_path = dir.path().join("access.jsonl.gz");
    let out_path = dir.path().join("benign.hds");

    let secret_ip_allow = "198.51.100.42";
    let secret_ip_bad = "203.0.113.99";
    let ua = "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_0) AppleWebKit/537.36 Chrome/130.0 Safari/537.36";

    let mut plain_lines = Vec::new();
    for i in 0..8 {
        let uri = format!("/product/item-{i}?ref=nav");
        plain_lines.push(caddy_line(CaddyLine {
            ts: 1_766_340_000.0 + f64::from(i) * 1.5,
            ip: secret_ip_allow,
            uri: &uri,
            status: 200,
            decision: Some("allow"),
            ua,
            has_cookie: true,
            referer: Some("https://shop.example.test/shop"),
        }));
    }
    // Filtered records: tarpit, block, agent_trap, 403, 502, probe path, empty-UA POST /wp-login.php.
    for (i, (dec, status, uri)) in [
        (Some("tarpit"), 200, "/product/t"),
        (Some("block"), 403, "/product/b"),
        (Some("agent_trap"), 200, "/product/a"),
        (Some("allow"), 403, "/product/forbidden"),
        (Some("allow"), 502, "/product/err"),
        (Some("allow"), 200, "/.env"),
    ]
    .into_iter()
    .enumerate()
    {
        plain_lines.push(caddy_line(CaddyLine {
            ts: 1_766_340_100.0 + i as f64,
            ip: secret_ip_bad,
            uri,
            status,
            decision: dec,
            ua,
            has_cookie: false,
            referer: None,
        }));
    }
    plain_lines.push(
        serde_json::json!({
            "ts": 1_766_340_120.0,
            "status": 200,
            "haldir_decision": "allow",
            "request": {
                "client_ip": secret_ip_bad,
                "remote_ip": secret_ip_bad,
                "method": "POST",
                "uri": "/wp-login.php",
                "host": "shop.example.test",
                "headers": { "User-Agent": [""] }
            }
        })
        .to_string(),
    );
    fs::write(&plain_path, plain_lines.join("\n")).expect("write plain");

    let mut gz_lines = Vec::new();
    for i in 0..7 {
        let uri = format!("/blog/post-{i}");
        gz_lines.push(caddy_line(CaddyLine {
            ts: 1_766_340_200.0 + f64::from(i) * 2.0,
            ip: "198.51.100.77",
            uri: &uri,
            status: 200,
            decision: Some("allow"),
            ua,
            has_cookie: true,
            referer: Some("https://shop.example.test/"),
        }));
    }
    let gz_file = File::create(&gz_path).expect("create gz");
    let mut enc = GzEncoder::new(gz_file, Compression::fast());
    writeln!(enc, "{}", gz_lines.join("\n")).expect("write gz");
    enc.finish().expect("finish gz");

    let stats = extract_caddy_logs(
        &[
            plain_path.to_string_lossy().into_owned(),
            gz_path.to_string_lossy().into_owned(),
        ],
        &out_path,
        ExtractOptions {
            min_events: 6,
            max_windows: None,
            mode: ExtractMode::Benign,
        },
    )
    .expect("extract caddy logs");

    assert!(stats.windows_emitted >= 2, "expected >=2 windows, got {stats:?}");
    assert!(stats.events_filtered >= 7, "expected filtered events, got {stats:?}");

    let raw_hds = fs::read(&out_path).expect("read raw hds");
    assert_eq!(&raw_hds[..4], b"HDS1");
    assert!(
        !raw_hds.windows(secret_ip_allow.len()).any(|w| w == secret_ip_allow.as_bytes()),
        "raw allow IP leaked into .hds"
    );
    assert!(
        !raw_hds.windows(secret_ip_bad.len()).any(|w| w == secret_ip_bad.as_bytes()),
        "raw blocked IP leaked into .hds"
    );
    assert!(
        !raw_hds.windows("198.51.100.77".len()).any(|w| w == b"198.51.100.77"),
        "raw gz IP leaked into .hds"
    );

    let samples = read_hds(&out_path).expect("parse hds");
    assert_eq!(samples.len(), stats.windows_emitted);
    for s in &samples {
        assert_eq!(s.label, SentinelClass::Benign);
        assert!((6..=WINDOW_LEN as u8).contains(&s.len));
        // Redacted Cookie: "PRESENT" must set full feature index 16 to Q8_ONE (256).
        assert_eq!(s.events[0][16], Q8_ONE, "Cookie: PRESENT must be recognized");
    }
}

/// Extracts benign windows of at least 6 events from `logs`, given in this order.
fn extract_benign(logs: &[&Path], out: &Path) -> Vec<DatasetSample> {
    let inputs: Vec<String> = logs.iter().map(|p| p.to_string_lossy().into_owned()).collect();
    let opts = ExtractOptions { min_events: 6, max_windows: None, mode: ExtractMode::Benign };
    let stats = extract_caddy_logs(&inputs, out, opts).expect("extract caddy logs");
    assert_eq!(stats.parse_errors, 0);
    let samples = read_hds(out).expect("read hds");
    assert_eq!(samples.len(), stats.windows_emitted);
    samples
}

fn page_view(ts: f64, ip: &str, uri: &str) -> String {
    caddy_line(CaddyLine {
        ts,
        ip,
        uri,
        status: 200,
        decision: Some("allow"),
        ua: "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_0) AppleWebKit/537.36 Chrome/130.0 Safari/537.36",
        has_cookie: true,
        referer: Some("https://shop.example.test/shop"),
    })
}

#[test]
fn test_caddy_extract_keeps_rotated_sessions_whatever_the_input_order() {
    const DAY: f64 = 86_400.0;
    let dir = tempfile::tempdir().expect("tempdir");
    let (old_log, new_log) = (dir.path().join("requests.log.1"), dir.path().join("requests.log"));
    let out = dir.path().join("benign.hds");

    // Yesterday: 50 interleaved sessions. Today: more one-hit visitors than the extractor tracks.
    let mut old = String::new();
    for hit in 0..40u32 {
        for session in 0..50u32 {
            let ts = 1_766_340_000.0 + f64::from(hit * 50 + session) * 0.2;
            old += &page_view(ts, &format!("198.51.100.{session}"), &format!("/product/{hit}"));
            old.push('\n');
        }
    }
    let mut new = String::new();
    for visitor in 0..66_000u32 {
        let [_, a, b, c] = visitor.to_be_bytes();
        new += &page_view(1_766_340_000.0 + DAY + f64::from(visitor) * 0.5, &format!("10.{a}.{b}.{c}"), "/");
        new.push('\n');
    }
    fs::write(&old_log, old).expect("write old log");
    fs::write(&new_log, new).expect("write new log");

    // Newest first. Each session of 40 requests gives a window at the 32nd and one at the end.
    assert_eq!(extract_benign(&[&new_log, &old_log], &out).len(), 100);
}

#[test]
fn test_caddy_extract_never_joins_a_session_across_a_step_back_in_time() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (old_log, new_log) = (dir.path().join("requests.log.1"), dir.path().join("requests.log"));
    let out = dir.path().join("benign.hds");
    let pages: Vec<String> = (0..20u32)
        .map(|i| {
            // Requests logged a little out of order are still one session.
            let ts = 1_766_340_000.0 + f64::from(i) * 5.0 - if i == 15 { 5.5 } else { 0.0 };
            page_view(ts, "198.51.100.42", &format!("/product/{i}"))
        })
        .collect();
    fs::write(&old_log, pages[..10].join("\n")).expect("write old log");
    fs::write(&new_log, pages[10..].join("\n")).expect("write new log");

    let joined = extract_benign(&[&old_log, &new_log], &out);
    assert_eq!(joined.iter().map(|s| s.len).collect::<Vec<_>>(), [20]);

    let split = extract_benign(&[&new_log, &old_log], &out);
    assert_eq!(split.iter().map(|s| s.len).collect::<Vec<_>>(), [10, 10]);
    assert_eq!(split[0].session_group_hash, split[1].session_group_hash);
    let older = split.iter().find(|s| s.events[5][0] == s.events[4][0]).expect("evenly spaced half");
    assert!(older.events[1..10].iter().all(|e| e[0] == older.events[1][0] && e[0] > 0));
}

#[test]
fn test_keygen_never_replaces_an_existing_key() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (pk_path, sk_path) = keygen_to_dir(dir.path()).expect("first keygen");
    let (pk, sk) = (fs::read(&pk_path).expect("pk"), fs::read(&sk_path).expect("sk"));

    let err = keygen_to_dir(dir.path()).expect_err("second keygen must fail").to_string();
    assert!(err.contains("already exists"), "{err}");
    assert_eq!(fs::read(&pk_path).expect("pk"), pk);
    assert_eq!(fs::read(&sk_path).expect("sk"), sk);

    // Half a pair is not replaced or completed either: the two halves would not match.
    fs::remove_file(&sk_path).expect("move the secret key offline");
    let err = keygen_to_dir(dir.path()).expect_err("keygen next to a .pk must fail").to_string();
    assert!(err.contains("already exists"), "{err}");
    assert_eq!(fs::read(&pk_path).expect("pk"), pk);
    assert!(!sk_path.exists());
}

#[test]
fn test_verify_hmdl_tells_which_tarpit_threshold_to_configure() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (pk_path, sk_path) = keygen_to_dir(dir.path()).expect("keygen");
    let (quantized, mut metrics) = calibrate_and_quantize(&ModelParams::init_seeded(3), &[]);
    let model_path = dir.path().join("model.hmdl");
    for (calibrated_q16, expected) in [
        (60_292, "sentinel.tarpit_threshold = 0.9200"),
        (62_949, "sentinel.tarpit_threshold = 0.9606"),
        (65_535, "keep sentinel.mode = \"shadow\""),
    ] {
        metrics.tarpit_prob_q16 = calibrated_q16;
        write_signed_hmdl(&quantized, &metrics, &sk_path, &model_path, 6, 4, 1_766_340_000).expect("sign");
        let out = std::process::Command::new(env!("CARGO_BIN_EXE_haldir-sentinel-train"))
            .arg("verify-hmdl")
            .args(["--model", &model_path.to_string_lossy(), "--pk", &pk_path.to_string_lossy()])
            .output()
            .expect("run verify-hmdl");
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        assert!(stdout.contains(expected), "{calibrated_q16}: {stdout}");
    }
}

#[test]
fn test_grouped_split_zero_session_leakage() {
    let samples = generate_sim_windows(123, 240);
    let (train, val) = split_grouped(&samples, 0.2, 7);
    assert!(!train.is_empty());
    assert!(!val.is_empty());
    assert_eq!(train.len() + val.len(), samples.len());
    let train_groups: HashSet<u64> = train.iter().map(|s| s.session_group_hash).collect();
    let val_groups: HashSet<u64> = val.iter().map(|s| s.session_group_hash).collect();
    assert!(
        train_groups.is_disjoint(&val_groups),
        "session leakage detected between train and val"
    );

    // Also verify .hds round-trip preserves exact bytes and fields.
    let dir = tempfile::tempdir().expect("tempdir");
    let hds_path = dir.path().join("rt.hds");
    write_hds(&hds_path, &train).expect("write hds");
    let loaded = read_hds(&hds_path).expect("read hds");
    assert_eq!(loaded.len(), train.len());
    assert_eq!(loaded[0].session_group_hash, train[0].session_group_hash);
    assert_eq!(loaded[0].label, train[0].label);
    assert_eq!(loaded[0].len, train[0].len);
    assert_eq!(loaded[0].events, train[0].events);
}

#[test]
fn test_quantize_zero_channel_no_nan() {
    let zero_row = [0.0_f32; 16];
    let mut out = [7_i8; 16];
    let scale = quantize_row_i8(&zero_row, &mut out);
    assert!(scale.is_finite() && scale == 1.0);
    assert_eq!(out, [0_i8; 16]);

    let nan_row = [f32::NAN, f32::INFINITY, f32::NEG_INFINITY, 0.0];
    let mut out2 = [3_i8; 4];
    let scale2 = quantize_row_i8(&nan_row, &mut out2);
    assert!(scale2.is_finite() && scale2 == 1.0);
    assert_eq!(out2, [0_i8; 4]);
}

#[test]
fn test_analytic_backprop_matches_finite_differences() {
    let mut params = ModelParams::init_seeded(999);
    let mut events = [[0_i16; EVENT_FEATURES]; WINDOW_LEN];
    // len=20 ensures Block 2 (d=4) tap 0 (t>=8) and Block 3 (d=8) taps 0-1 (t>=8, t>=16) are active.
    for (t, row) in events.iter_mut().take(20).enumerate() {
        for (j, cell) in row.iter_mut().enumerate() {
            *cell = (((t * 17 + j * 13) % 21) as i16 - 10) * 32;
        }
    }
    let mut summary = [0.0_f32; SUMMARY_FEATURES];
    for (i, slot) in summary.iter_mut().enumerate() {
        *slot = (i as f32 - 7.5) * 0.08;
    }
    let sample = DatasetSample {
        session_group_hash: 42,
        label: SentinelClass::Benign,
        len: 20,
        events,
        summary,
    };

    let mut grads = ModelParams::zeros();
    let cache = forward_sample(&params, &sample, 0.0, 0);
    let (_cls_l, _ae_l) = backward_sample(&params, &sample, &cache, 1.0, 0.5, 0.04, &mut grads);

    // Explicitly verify Block 2 (tensor 13) tap 0 and Block 3 (tensor 18) taps 0-1 are exercised.
    assert!(grads.tensor_slice(13)[0].abs() > 1e-6, "b2 dw tap 0 gradient unexpectedly zero");
    assert!(grads.tensor_slice(18)[0].abs() > 1e-6, "b3 dw tap 0 gradient unexpectedly zero");
    assert!(grads.tensor_slice(18)[1].abs() > 1e-6, "b3 dw tap 1 gradient unexpectedly zero");

    // Check sampled parameters across ALL 38 learned tensors (every stage: in_proj, b0..b3, trunk1..3, cls, ae).
    let eps = 1e-3_f32;
    let total_tensors = params.tensor_count();
    assert_eq!(total_tensors, 38);
    let mut checked = 0usize;
    for t_idx in 0..total_tensors {
        let t_len = params.tensor_slice(t_idx).len();
        let indices: Vec<usize> = if matches!(t_idx, 3 | 8 | 13 | 18) {
            vec![0, 1, 2, t_len / 3, (2 * t_len) / 3, t_len - 1]
        } else {
            vec![0, t_len / 3, (2 * t_len) / 3, t_len - 1]
        };
        for p_idx in indices {
            let orig = params.tensor_slice(t_idx)[p_idx];
            params.tensor_slice_mut(t_idx)[p_idx] = orig + eps;
            let l_plus = forward_sample_loss(&params, &sample, 1.0, 0.5, 0.04);
            params.tensor_slice_mut(t_idx)[p_idx] = orig - eps;
            let l_minus = forward_sample_loss(&params, &sample, 1.0, 0.5, 0.04);
            params.tensor_slice_mut(t_idx)[p_idx] = orig;

            let fd = ((l_plus - l_minus) / (2.0 * f64::from(eps))) as f32;
            let ana = grads.tensor_slice(t_idx)[p_idx];
            let tol = 3e-3_f32 + 5e-2_f32 * ana.abs().max(fd.abs());
            assert!(
                (ana - fd).abs() <= tol,
                "grad mismatch tensor={t_idx} idx={p_idx}: ana={ana} fd={fd} diff={} tol={tol}",
                (ana - fd).abs()
            );
            checked += 1;
        }
    }
    assert!(checked >= 150);

    // Non-benign sample must produce exact 0.0 gradients on ae_enc (34,35) and ae_dec (36,37).
    let attack_sample = DatasetSample {
        label: SentinelClass::StealthAiAgent,
        ..sample
    };
    let mut attack_grads = ModelParams::zeros();
    let attack_cache = forward_sample(&params, &attack_sample, 0.0, 0);
    let (_cl, ae_l) = backward_sample(&params, &attack_sample, &attack_cache, 1.0, 0.5, 0.04, &mut attack_grads);
    assert_eq!(ae_l, 0.0);
    for t_idx in 34..=37 {
        assert!(
            attack_grads.tensor_slice(t_idx).iter().all(|&g| g == 0.0),
            "expected zero AE grad for non-benign sample on tensor {t_idx}"
        );
    }
}

#[test]
fn test_end_to_end_train_quantize_sign_and_infer_in_sentinel() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (pk_path, sk_path) = keygen_to_dir(dir.path()).expect("keygen");
    assert_eq!(fs::metadata(&pk_path).expect("pk meta").len(), 1952);
    let sk_meta = fs::metadata(&sk_path).expect("sk meta");
    assert_eq!(sk_meta.len(), 4032);
    #[cfg(unix)]
    assert_eq!(sk_meta.permissions().mode() & 0o777, 0o600);

    let samples = generate_sim_windows(42, 240);
    let (train_set, val_set) = split_grouped(&samples, 0.2, 42);
    let cfg = TrainConfig {
        epochs: 3,
        batch_size: 32,
        lr: 0.004,
        weight_decay: 0.01,
        dropout: 0.1,
        ae_loss_weight: 0.5,
        label_smoothing: 0.04,
        status_dropout: 0.5,
        seed: 42,
        threads: 4,
        ..TrainConfig::default()
    };
    let (params, history) = train_model(&train_set, &cfg).expect("train model");
    assert_eq!(params.param_count(), EXPECTED_PARAM_COUNT);
    assert_eq!(history.len(), 3);
    assert!(
        history[2].total_loss < history[0].total_loss,
        "expected loss to decrease: {history:?}"
    );

    let (quantized, metrics) = calibrate_and_quantize(&params, &val_set);
    assert!(metrics.tarpit_prob_q16 >= 60_292, "tarpit_prob_q16 fell below 0.92 floor: {}", metrics.tarpit_prob_q16);
    assert_eq!(metrics.shadow_prob_q16, 49_152);
    assert!(metrics.shadow_prob_q16 <= metrics.tarpit_prob_q16);
    assert!(metrics.tarpit_benign_fpr.is_finite() && metrics.shadow_benign_fpr.is_finite());
    assert!(metrics.tarpit_attack_recall <= metrics.shadow_attack_recall);
    assert!(metrics.tarpit_benign_fpr <= metrics.shadow_benign_fpr);

    let model_path = dir.path().join("sentinel-v1.hmdl");
    let hdr = write_signed_hmdl(&quantized, &metrics, &sk_path, &model_path, 6, 4, 1_766_340_000)
        .expect("write signed hmdl");
    let verified_cli = verify_hmdl_file(&model_path, &pk_path).expect("verify hmdl");
    assert_eq!(verified_cli.model_id, hdr.model_id);

    // Load directly into `haldir-sentinel` and verify exact numeric parity with `quantize_eval`.
    let verified_rt = load_verified_hmdl(&model_path, &pk_path).expect("sentinel load");
    let model = SentinelModel::from_verified(&verified_rt).expect("sentinel model");
    let mut scratch = ScratchBuf::new();
    for sample in val_set.iter().take(16) {
        let q_out = infer_quantized(&quantized, sample);
        let rt_out = model.infer(&sample.events, usize::from(sample.len), &sample.summary, &mut scratch);
        assert!(rt_out.probs.iter().all(|p| p.is_finite() && *p >= 0.0 && *p <= 1.0));
        let sum: f32 = rt_out.probs.iter().sum();
        assert!((sum - 1.0).abs() < 1e-4, "probs sum {sum}");
        assert_eq!(q_out.predicted_class, usize::from(rt_out.predicted_class.as_u8()));
        assert_eq!(q_out.confidence_q16, rt_out.confidence_q16);
        assert_eq!(q_out.anomaly_mse_q16, rt_out.anomaly_mse_q16);
        for (qp, rp) in q_out.probs.iter().zip(rt_out.probs.iter()) {
            assert!((qp - rp).abs() < 1e-5, "prob mismatch qp={qp} rp={rp}");
        }
    }
}

#[test]
fn test_train_cli_rejects_invalid_sk_and_window_args_before_training() {
    let dir = tempfile::tempdir().expect("tempdir");
    let bin = env!("CARGO_BIN_EXE_haldir-sentinel-train");
    let missing_sim = dir.path().join("does-not-exist.hds");
    let out_model = dir.path().join("out.hmdl");
    let bad_sk = dir.path().join("bad.sk");
    fs::write(&bad_sk, [0xAAu8; 64]).expect("write short sk");
    let (_, valid_sk) = keygen_to_dir(dir.path()).expect("keygen");

    // Bad --sk must fail with key error before opening --sim.
    let res_sk = std::process::Command::new(bin)
        .args(["train", "--sim", &missing_sim.to_string_lossy(), "--sk", &bad_sk.to_string_lossy(), "--out", &out_model.to_string_lossy()])
        .output()
        .expect("run cli");
    assert!(!res_sk.status.success());
    let stderr_sk = String::from_utf8_lossy(&res_sk.stderr);
    assert!(stderr_sk.contains("invalid ML-DSA-65 key"), "unexpected stderr: {stderr_sk}");

    // Bad --min-window-events must fail before opening --sim.
    let res_min = std::process::Command::new(bin)
        .args(["train", "--sim", &missing_sim.to_string_lossy(), "--sk", &valid_sk.to_string_lossy(), "--out", &out_model.to_string_lossy(), "--min-window-events", "3"])
        .output()
        .expect("run cli");
    assert!(!res_min.status.success());
    let stderr_min = String::from_utf8_lossy(&res_min.stderr);
    assert!(stderr_min.contains("min_window_events"), "unexpected stderr: {stderr_min}");

    // Bad --eval-stride (0 and 33) must fail before opening --sim.
    for stride in ["0", "33"] {
        let res_s = std::process::Command::new(bin)
            .args(["train", "--sim", &missing_sim.to_string_lossy(), "--sk", &valid_sk.to_string_lossy(), "--out", &out_model.to_string_lossy(), "--eval-stride", stride])
            .output()
            .expect("run cli");
        assert!(!res_s.status.success());
        let stderr_s = String::from_utf8_lossy(&res_s.stderr);
        assert!(stderr_s.contains("eval_stride"), "unexpected stderr for stride={stride}: {stderr_s}");
    }
}

#[test]
fn test_temperature_scaling_calibrates_overconfident_logits() {
    let samples = generate_sim_windows(77, 160);
    let mut params = ModelParams::init_seeded(11);
    // Artificially inflate cls_head logits 12x to simulate extreme OOD overconfidence.
    for w in &mut params.cls_head.w {
        *w *= 12.0;
    }
    for b in &mut params.cls_head.b {
        *b *= 12.0;
    }
    let (_qmodel, metrics) = calibrate_and_quantize(&params, &samples);
    assert!(
        metrics.temperature > 1.2,
        "expected T > 1.2 to soften overconfident logits, got {}",
        metrics.temperature
    );
    assert!(
        metrics.val_nll_after < metrics.val_nll_before,
        "expected calibrated NLL {} < uncalibrated NLL {}",
        metrics.val_nll_after,
        metrics.val_nll_before
    );
}

#[test]
fn test_caddy_extract_attack_mode_and_spoofed_chrome_filter() {
    let dir = tempfile::tempdir().expect("tempdir");
    let log_path = dir.path().join("mixed.jsonl");
    let benign_hds = dir.path().join("benign.hds");
    let attack_hds = dir.path().join("attack.hds");

    let mut lines = Vec::new();
    let chrome = "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_5) AppleWebKit/537.36 Chrome/131.0 Safari/537.36";
    // 1. Clean human session (7 reqs; empty haldir_decision "" as emitted in passive/shadow Caddy logs must stay benign!)
    for i in 0..7 {
        let uri = format!("/product/clean-{i}");
        lines.push(caddy_line(CaddyLine {
            ts: 1_766_340_000.0 + f64::from(i) * 2.0,
            ip: "198.51.100.10",
            uri: &uri,
            status: 200,
            decision: if i % 2 == 0 { Some("allow") } else { Some("") },
            ua: chrome,
            has_cookie: true,
            referer: Some("https://shop.example.test/shop"),
        }));
    }
    // 2. Spoofed desktop Chrome bot with NO Accept-Language / Sec-Ch-Ua / Sec-Fetch-* (8 reqs)
    for i in 0..8 {
        lines.push(
            serde_json::json!({
                "ts": 1_766_340_100.0 + f64::from(i) * 0.6,
                "status": 404,
                "haldir_decision": "allow",
                "request": {
                    "client_ip": "203.0.113.55",
                    "remote_ip": "203.0.113.55",
                    "method": "GET",
                    "uri": format!("/colore/fake-{i}"),
                    "host": "shop.example.test",
                    "headers": {
                        "User-Agent": [chrome],
                        "Accept": ["text/html"],
                        "Accept-Encoding": ["gzip, br"]
                    }
                }
            })
            .to_string(),
        );
    }
    // 3. Confirmed Haldir-blocked slow credential stuffer (7 reqs, 401/403)
    for i in 0..7 {
        lines.push(
            serde_json::json!({
                "ts": 1_766_340_200.0 + f64::from(i) * 5.0,
                "status": 401,
                "haldir_decision": "tarpit",
                "request": {
                    "client_ip": "203.0.113.88",
                    "remote_ip": "203.0.113.88",
                    "method": "POST",
                    "uri": "/wp-login.php",
                    "host": "shop.example.test",
                    "headers": {
                        "User-Agent": [chrome],
                        "Accept": ["text/html"],
                        "Accept-Language": ["en-US"]
                    }
                }
            })
            .to_string(),
        );
    }
    fs::write(&log_path, lines.join("\n")).expect("write log");

    let log_str = log_path.to_string_lossy().into_owned();
    let b_stats = extract_caddy_logs(
        std::slice::from_ref(&log_str),
        &benign_hds,
        ExtractOptions {
            min_events: 6,
            max_windows: None,
            mode: ExtractMode::Benign,
        },
    )
    .expect("extract benign");
    let b_samples = read_hds(&benign_hds).expect("read benign");
    assert_eq!(b_stats.windows_emitted, 1, "spoofed Chrome bot must be filtered from benign");
    assert_eq!(b_samples[0].label, SentinelClass::Benign);

    let a_stats = extract_caddy_logs(
        &[log_str],
        &attack_hds,
        ExtractOptions {
            min_events: 6,
            max_windows: None,
            mode: ExtractMode::Attack,
        },
    )
    .expect("extract attacks");
    let a_samples = read_hds(&attack_hds).expect("read attacks");
    assert_eq!(a_stats.windows_emitted, 2, "expected both spoofed scraper + tarpit auth attack");
    assert!(a_samples.iter().all(|s| s.label != SentinelClass::Benign));
    assert!(a_samples.iter().any(|s| s.label == SentinelClass::SlowAttack));
    assert!(a_samples.iter().any(|s| {
        s.label == SentinelClass::EvasiveScraper
            && ((s.events[0][31] as u32) & FLAG_UA_COHERENCE_MISMATCH) != 0
            && ((s.events[0][31] as u32) & (FLAG_STATUS_4XX | FLAG_STATUS_404))
                == (FLAG_STATUS_4XX | FLAG_STATUS_404)
    }));
    let raw_attack = fs::read(&attack_hds).expect("raw attack hds");
    assert!(!raw_attack.windows(12).any(|w| w == b"203.0.113.55" || w == b"203.0.113.88"));
}

#[test]
fn test_sim_covers_modern_benign_and_attack_profiles() {
    let samples = generate_sim_windows(2026, 1200);
    let has_benign_api_client = samples.iter().any(|s| {
        s.label == SentinelClass::Benign
            && s.events[0][9] == 4 * Q8_ONE
            && s.events[0][26] >= 2 * Q8_ONE
            && s.events[0][19] == 7 * Q8_ONE
    });
    let has_benign_webhook = samples.iter().any(|s| {
        s.label == SentinelClass::Benign
            && s.events[0][2] == 2 * Q8_ONE
            && s.events[0][9] == 4 * Q8_ONE
            && s.events[0][16] == 0
    });
    let has_graphql_cli_attack = samples.iter().any(|s| {
        s.label != SentinelClass::Benign
            && s.events[0][2] == 2 * Q8_ONE
            && s.events[0][9] == 4 * Q8_ONE
            && s.events[0][19] == 5 * Q8_ONE
    });
    let has_search_flood = samples.iter().any(|s| {
        s.label != SentinelClass::Benign
            && s.events[0][2] == 0
            && s.events[0][9] == 0
            && s.events[0][8] > 2 * Q8_ONE
    });
    let has_card_testing = samples.iter().any(|s| {
        s.label == SentinelClass::SlowAttack
            && s.events[0][2] == 2 * Q8_ONE
            && s.events[0][9] == 2 * Q8_ONE
    });
    let has_ua_mismatch_attack = samples.iter().any(|s| {
        s.label != SentinelClass::Benign
            && ((s.events[0][31] as u32) & FLAG_UA_COHERENCE_MISMATCH) != 0
    });
    let has_status_4xx_attack = samples.iter().any(|s| {
        s.label != SentinelClass::Benign
            && ((s.events[0][31] as u32) & STATUS_FLAGS_MASK) != 0
    });
    assert!(has_benign_api_client, "missing benign authenticated REST API client");
    assert!(has_benign_webhook, "missing benign JSON webhook");
    assert!(has_graphql_cli_attack, "missing POST /graphql CLI scraper");
    assert!(has_search_flood, "missing L7 cache-busting search flood");
    assert!(has_card_testing, "missing WooCommerce card-testing attack");
    assert!(has_ua_mismatch_attack, "missing spoofed-UA coherence-mismatch attack");
    assert!(has_status_4xx_attack, "missing post-response 4xx attack windows");
}

#[cfg(unix)]
#[test]
fn test_write_atomic_ignores_predictable_tmp_symlink_and_cleans_up_on_error() {
    let dir = tempfile::tempdir().expect("tempdir");
    let decoy = dir.path().join("decoy.txt");
    fs::write(&decoy, b"untouched-decoy").expect("write decoy");
    let predictable_tmp = dir.path().join("sentinel-model-mldsa65.tmp");
    std::os::unix::fs::symlink(&decoy, &predictable_tmp).expect("symlink predictable tmp");

    let (pk_path, sk_path) = keygen_to_dir(dir.path()).expect("keygen must ignore predictable .tmp");
    assert_eq!(
        fs::read(&decoy).expect("read decoy"),
        b"untouched-decoy",
        "write_atomic followed predictable .tmp symlink and leaked key material"
    );
    assert!(
        fs::symlink_metadata(&predictable_tmp)
            .expect("predictable tmp meta")
            .file_type()
            .is_symlink(),
        "predictable .tmp symlink must remain untouched"
    );
    let sk_meta = fs::symlink_metadata(&sk_path).expect("sk meta");
    assert!(sk_meta.file_type().is_file(), "sk must be a regular file, not a symlink");
    assert_eq!(sk_meta.permissions().mode() & 0o777, 0o600);
    assert_eq!(fs::read(&pk_path).expect("pk").len(), 1952);
    assert_eq!(fs::read(&sk_path).expect("sk").len(), 4032);

    // Rename error (target path is an existing directory) must clean up its unique temp file.
    let (quantized, metrics) = calibrate_and_quantize(&ModelParams::init_seeded(5), &[]);
    let out_dir_conflict = dir.path().join("blocked.hmdl");
    fs::create_dir(&out_dir_conflict).expect("create conflicting dir");
    assert!(
        write_signed_hmdl(&quantized, &metrics, &sk_path, &out_dir_conflict, 6, 4, 1_766_340_000)
            .is_err(),
        "writing model onto an existing directory must fail"
    );
    let leftovers: Vec<_> = fs::read_dir(dir.path())
        .expect("read dir")
        .filter_map(Result::ok)
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|name| name.ends_with(".tmp") && name != "sentinel-model-mldsa65.tmp")
        .collect();
    assert!(leftovers.is_empty(), "leftover temp files after rename error: {leftovers:?}");
}

#[cfg(unix)]
#[test]
fn test_read_sk_file_rejects_world_accessible_keys() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (_, sk_path) = keygen_to_dir(dir.path()).expect("keygen");
    validate_sk_file(&sk_path).expect("0600 sk must validate");

    let (quantized, metrics) = calibrate_and_quantize(&ModelParams::init_seeded(9), &[]);
    let model_path = dir.path().join("model.hmdl");
    for bad_mode in [0o644, 0o604, 0o601] {
        fs::set_permissions(&sk_path, fs::Permissions::from_mode(bad_mode)).expect("chmod bad");
        let err = validate_sk_file(&sk_path)
            .expect_err(&format!("mode {bad_mode:04o} sk must be rejected"));
        assert!(
            matches!(err, TrainError::InvalidKey { .. }),
            "expected InvalidKey for mode {bad_mode:04o}, got {err:?}"
        );
        let sign_err = write_signed_hmdl(&quantized, &metrics, &sk_path, &model_path, 6, 4, 1_766_340_000)
            .expect_err(&format!("signing with mode {bad_mode:04o} sk must fail"));
        assert!(matches!(sign_err, TrainError::InvalidKey { .. }));
    }

    fs::set_permissions(&sk_path, fs::Permissions::from_mode(0o600)).expect("restore 0600");
    validate_sk_file(&sk_path).expect("restored 0600 sk must validate");
}

#[test]
fn test_caddy_extract_counts_invalid_utf8_lines_as_parse_errors() {
    let dir = tempfile::tempdir().expect("tempdir");
    let log_path = dir.path().join("mixed-utf8.jsonl");
    let out_path = dir.path().join("benign.hds");

    let mut raw = Vec::new();
    for i in 0..4u32 {
        let line = page_view(1_766_340_000.0 + f64::from(i) * 2.0, "198.51.100.12", &format!("/p/{i}"));
        raw.extend_from_slice(line.as_bytes());
        raw.push(b'\n');
    }
    raw.extend_from_slice(b"{\"ts\": 1766340010.0, \"bad\": \"\xff\xfe\"}\n");
    for i in 4..8u32 {
        let line = page_view(1_766_340_000.0 + f64::from(i) * 2.0, "198.51.100.12", &format!("/p/{i}"));
        raw.extend_from_slice(line.as_bytes());
        raw.push(b'\n');
    }
    raw.extend_from_slice(b"\x80\x81not-utf8-trailing-line");
    fs::write(&log_path, &raw).expect("write raw log");

    let stats = extract_caddy_logs(
        &[log_path.to_string_lossy().into_owned()],
        &out_path,
        ExtractOptions {
            min_events: 6,
            max_windows: None,
            mode: ExtractMode::Benign,
        },
    )
    .expect("invalid UTF-8 lines must be counted as parse errors, not abort extraction");

    assert_eq!(stats.lines_read, 10);
    assert_eq!(stats.parse_errors, 2);
    assert_eq!(stats.events_kept, 8);
    assert_eq!(stats.windows_emitted, 1);
}
