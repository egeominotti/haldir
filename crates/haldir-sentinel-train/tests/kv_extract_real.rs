use std::fs::File;
use std::io::{Read, Write};

use flate2::Compression;
use flate2::read::MultiGzDecoder;
use flate2::write::GzEncoder;
use haldir_sentinel_proto::arch::STATIC_FEATURES;
use haldir_sentinel_proto::behavior_kv::{
    BehaviorKvRecord, BehaviorReaction, BehaviorSurface, SinkSubmissionKind,
    encode_behavior_kv_line,
};
use haldir_sentinel_proto::features::{RawRequestView, extract_static_features};
use haldir_sentinel_proto::wire::SentinelClass;
use haldir_sentinel_train::dataset::read_hds;
use haldir_sentinel_train::kv_extract::{KvExtractOptions, extract_behavior_kv};
use serde_json::Value;
use tempfile::TempDir;

fn feat(method: &str, path: &str, ua: &str) -> ([i16; STATIC_FEATURES], u32, u32, u32) {
    let e = extract_static_features(&RawRequestView {
        method,
        path,
        query: None,
        host: Some("shop.example.com"),
        allowed_origin: Some("https://shop.example.com"),
        headers: &[
            ("user-agent", ua),
            ("accept", "text/html"),
            ("accept-language", "it-IT,it;q=0.9"),
            ("cookie", "sid=abc"),
            ("referer", "https://shop.example.com/"),
        ],
    });
    (e.static_features, e.path_hash, e.ua_hash, e.canonical_flags)
}

#[test]
fn extract_kv_builds_clean_benign_and_retroactively_labeled_attack_hds_and_ar_embeddings() {
    let dir = TempDir::new().expect("tempdir");
    let kv_gz = dir.path().join("prod.kv.gz");
    let benign_hds = dir.path().join("benign.hds");
    let attacks_hds = dir.path().join("attacks.hds");
    let emb_gz = dir.path().join("ar_embeddings.jsonl.gz");

    let mut lines = Vec::new();
    // Session 1: 8 clean benign turns -> MUST land only in benign.hds.
    for i in 0..8u64 {
        let path = format!("/product/{i}");
        let (fv, ph, uh, fl) = feat("GET", &path, "Mozilla/5.0 Chrome/125.0");
        let rec = BehaviorKvRecord {
            ts_ms: 10_000 + i * 1_200,
            sid: 0xaaaa_0001,
            ip_h: 0x1111_0001,
            seq: (i + 1) as u32,
            dt_ms: if i == 0 { 0 } else { 1_200 },
            prev_rx: if i == 0 { None } else { Some(BehaviorReaction::AllowBait) },
            surface: BehaviorSurface::Check,
            method: "GET".to_owned(),
            path_hash: ph,
            ua_hash: uh,
            static_features: fv,
            flags: fl,
            ja4: None,
            submission: SinkSubmissionKind::None,
            reaction: BehaviorReaction::AllowBait,
            reason: "clean".to_owned(),
            bait_injected: true,
            sink_stage: None,
            status_code: Some(200),
            shadow_mode: false,
            sentinel_conf_q16: None,
            sentinel_anom_q16: None,
        };
        lines.push(encode_behavior_kv_line(&rec));
    }

    // Session 2: 6 clean-looking recon turns followed by webshell trap + Goal-Sink overthink step!
    // Retroactive labeling MUST put this entire session into attacks.hds (never benign.hds)
    // and export linked Action|Reaction -> next_actor_reaction transitions + 32+16 embeddings!
    for i in 0..8u64 {
        let (sf, rx, why, sub, stage, path) = match i {
            0..=5 => (
                BehaviorSurface::Check,
                BehaviorReaction::AllowBait,
                "clean",
                SinkSubmissionKind::None,
                None,
                format!("/catalog/p{i}"),
            ),
            6 => (
                BehaviorSurface::Check,
                BehaviorReaction::Tarpit,
                "exploit_trap:webshell_probe",
                SinkSubmissionKind::None,
                None,
                "/wp-content/shell.php".to_owned(),
            ),
            _ => (
                BehaviorSurface::Sink,
                BehaviorReaction::SinkStep,
                "sink:stealth",
                SinkSubmissionKind::OverthinkOk,
                Some("overthink_verify".to_owned()),
                "/wp-content/shell.php".to_owned(),
            ),
        };
        let (fv, ph, uh, fl) = feat("GET", &path, "python-requests/2.31");
        let prev = match i {
            0 => None,
            1..=6 => Some(BehaviorReaction::AllowBait),
            _ => Some(BehaviorReaction::Tarpit),
        };
        let rec = BehaviorKvRecord {
            ts_ms: 20_000 + i * 250,
            sid: 0xbbbb_0002,
            ip_h: 0x2222_0002,
            seq: (i + 1) as u32,
            dt_ms: if i == 0 { 0 } else { 250 },
            prev_rx: prev,
            surface: sf,
            method: "GET".to_owned(),
            path_hash: ph,
            ua_hash: uh,
            static_features: fv,
            flags: fl,
            ja4: None,
            submission: sub,
            reaction: rx,
            reason: why.to_owned(),
            bait_injected: rx == BehaviorReaction::AllowBait,
            sink_stage: stage,
            status_code: Some(if i == 6 { 403 } else { 200 }),
            shadow_mode: false,
            sentinel_conf_q16: None,
            sentinel_anom_q16: None,
        };
        lines.push(encode_behavior_kv_line(&rec));
    }

    let mut enc = GzEncoder::new(File::create(&kv_gz).expect("create gz"), Compression::fast());
    for l in &lines {
        writeln!(enc, "{l}").expect("write kv");
    }
    enc.finish().expect("finish gz");

    let stats = extract_behavior_kv(
        &[kv_gz.to_string_lossy().into_owned()],
        KvExtractOptions {
            min_events: 6,
            max_windows: None,
            out_benign: Some(benign_hds.clone()),
            out_attacks: Some(attacks_hds.clone()),
            out_embeddings: Some(emb_gz.clone()),
        },
    )
    .expect("extract kv");

    assert_eq!(stats.lines_read, 16);
    assert_eq!(stats.parse_errors, 0);
    assert_eq!(stats.benign_windows, 1);
    assert_eq!(stats.attack_windows, 1);
    assert_eq!(stats.embedding_rows, 16);

    let benign_samples = read_hds(&benign_hds).expect("read benign hds");
    assert_eq!(benign_samples.len(), 1);
    assert_eq!(benign_samples[0].label, SentinelClass::Benign);

    let attack_samples = read_hds(&attacks_hds).expect("read attacks hds");
    assert_eq!(attack_samples.len(), 1);
    assert_ne!(attack_samples[0].label, SentinelClass::Benign);

    // Inspect Action|Reaction embedding JSONL.GZ output.
    let mut dec = MultiGzDecoder::new(File::open(&emb_gz).expect("open emb gz"));
    let mut body = String::new();
    dec.read_to_string(&mut body).expect("read emb gz");
    let rows: Vec<Value> = body
        .lines()
        .map(|l| serde_json::from_str(l).expect("valid json row"))
        .collect();
    assert_eq!(rows.len(), 16);

    // Verify turn 7 (seq=7, webshell tarpit) has next_actor_reaction pointing to turn 8 (sink_step overthink_ok).
    let turn7 = rows
        .iter()
        .find(|r| r["sid"] == "00000000bbbb0002" && r["seq"] == 7)
        .expect("turn 7");
    assert_eq!(turn7["prev_rx"], "allow_bait");
    assert_eq!(turn7["reaction"]["decision"], "tarpit");
    assert_eq!(turn7["next_actor_reaction"]["surface"], "sink");
    assert_eq!(turn7["next_actor_reaction"]["submission"], "overthink_ok");
    assert_eq!(turn7["next_actor_reaction"]["next_rx"], "sink_step");
    assert_eq!(turn7["step_embedding_32"].as_array().expect("32").len(), 32);
    assert_eq!(turn7["window_embedding_16"].as_array().expect("16").len(), 16);
    assert!(turn7["session_label"].as_str().expect("lbl").starts_with("attack:"));
}

#[test]
fn extract_kv_cli_binary_runs_end_to_end_on_gz_input() {
    let dir = TempDir::new().expect("tempdir");
    let kv_path = dir.path().join("cli_input.kv");
    let out_benign = dir.path().join("cli_benign.hds");
    let out_emb = dir.path().join("cli_emb.jsonl");

    let mut file = File::create(&kv_path).expect("create kv");
    for i in 0..6u64 {
        let (fv, ph, uh, fl) = feat("GET", &format!("/p/{i}"), "Mozilla/5.0");
        let rec = BehaviorKvRecord {
            ts_ms: 50_000 + i * 500,
            sid: 0x1234_5678,
            ip_h: 0x9999_0001,
            seq: (i + 1) as u32,
            dt_ms: if i == 0 { 0 } else { 500 },
            prev_rx: if i == 0 { None } else { Some(BehaviorReaction::Allow) },
            surface: BehaviorSurface::Inline,
            method: "GET".to_owned(),
            path_hash: ph,
            ua_hash: uh,
            static_features: fv,
            flags: fl,
            ja4: None,
            submission: SinkSubmissionKind::None,
            reaction: BehaviorReaction::Allow,
            reason: "clean".to_owned(),
            bait_injected: false,
            sink_stage: None,
            status_code: Some(200),
            shadow_mode: false,
            sentinel_conf_q16: None,
            sentinel_anom_q16: None,
        };
        writeln!(file, "{}", encode_behavior_kv_line(&rec)).expect("write");
    }
    drop(file);

    let bin = env!("CARGO_BIN_EXE_haldir-sentinel-train");
    let output = std::process::Command::new(bin)
        .args([
            "extract-kv",
            "--log",
            kv_path.to_str().expect("utf8"),
            "--out-benign",
            out_benign.to_str().expect("utf8"),
            "--out-embeddings",
            out_emb.to_str().expect("utf8"),
            "--min-events",
            "6",
        ])
        .output()
        .expect("run haldir-sentinel-train");
    assert!(
        output.status.success(),
        "cli failed: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(read_hds(&out_benign).expect("read hds").len(), 1);
    let text = std::fs::read_to_string(&out_emb).expect("read emb");
    assert_eq!(text.lines().count(), 6);
}
