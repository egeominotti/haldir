use haldir_core::{BehaviorReaction, PassiveOnlySanitizer, parse_behavior_kv_line};
use haldir_edge_core::EdgeEngine;
use serde_json::{Value, json};

const NOW_MS: u64 = 1_803_892_662_000;
const NODE_SECRET: &str = "0707070707070707070707070707070707070707070707070707070707070707";
const CANARY_SECRET: &str = "0909090909090909090909090909090909090909090909090909090909090909";

fn full_config() -> Value {
    json!({
        "nodeSecretHex": NODE_SECRET,
        "canarySecretHex": CANARY_SECRET,
        "allowedOrigin": "https://shop.example",
        "wpUsersDecoy": true,
        "exploitTraps": true,
        "injectWebCanaries": true,
        "wafEnabled": true,
        "mazeTemplate": "wordpress",
        "tarpitSink": "adaptive",
        "dlpEnabled": true,
        "dlpBlock": true,
        "dlpMaxScanBytes": 4096,
        "behaviorKvEnabled": true
    })
}

#[test]
fn render_tarpit_serves_decoys_adaptive_sink_and_passes_passive_sanitizer() {
    let mut engine = EdgeEngine::new(&full_config().to_string()).expect("engine");

    // 1. Trapped client requesting /.git/index gets format-faithful DIRC binary decoy
    let git_raw = engine.render_tarpit_json(
        &json!({
            "clientIp": "203.0.113.50",
            "method": "GET",
            "uri": "/.git/index",
            "headers": [["host", "shop.example"]]
        })
        .to_string(),
        NOW_MS,
    );
    let git: Value = serde_json::from_str(&git_raw).expect("git json");
    assert_eq!(git["status"], 200);
    assert!(git["body"].as_str().is_some_and(|b| b.starts_with("DIRC")));

    // 2. Trapped client requesting /wp-json/wp/v2/users/me gets realistic 401
    let wp_raw = engine.render_tarpit_json(
        &json!({
            "clientIp": "203.0.113.50",
            "method": "GET",
            "uri": "/wp-json/wp/v2/users/me",
            "headers": [["host", "shop.example"]]
        })
        .to_string(),
        NOW_MS + 100,
    );
    let wp: Value = serde_json::from_str(&wp_raw).expect("wp json");
    assert_eq!(wp["status"], 401);
    assert!(wp["body"].as_str().is_some_and(|b| b.contains("rest_not_logged_in")));

    // 3. Trapped client requesting / gets adaptive sink or maze response passing PassiveOnlySanitizer
    let sink_raw = engine.render_tarpit_json(
        &json!({
            "clientIp": "203.0.113.50",
            "method": "GET",
            "uri": "/wp-json/wp/v2/posts",
            "headers": [["host", "shop.example"], ["accept", "application/json"]]
        })
        .to_string(),
        NOW_MS + 200,
    );
    let sink: Value = serde_json::from_str(&sink_raw).expect("sink json");
    assert_eq!(sink["status"], 200);
    let body = sink["body"].as_str().expect("sink body");
    assert!(!body.is_empty());
    assert!(PassiveOnlySanitizer::sanitize(body, "https://shop.example").is_ok());
}

#[test]
fn response_dlp_detects_secret_leaks_and_skips_binary_and_oversized_bodies() {
    let engine = EdgeEngine::new(&full_config().to_string()).expect("engine");
    let passwd = b"root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n";

    let hit = engine
        .scan_response_dlp("text/plain; charset=utf-8", passwd)
        .expect("passwd leak detected");
    let hit_json: Value = serde_json::from_str(&hit).expect("dlp json");
    assert_eq!(hit_json["block"], true);
    assert!(hit_json["kind"].as_str().is_some_and(|k| !k.is_empty()));

    // Binary MIME is skipped
    assert!(engine.scan_response_dlp("image/png", passwd).is_none());

    // Body beyond dlpMaxScanBytes (4096) does not panic and ignores bytes past the cap
    let mut big = vec![b'a'; 5000];
    big.extend_from_slice(passwd);
    assert!(engine.scan_response_dlp("text/plain", &big).is_none());

    // Clean HTML produces no finding
    assert!(engine.scan_response_dlp("text/html", b"<html><body>Hello shop</body></html>").is_none());
}

#[test]
fn behavior_kv_line_roundtrips_with_haldir_core_parser_and_tracks_seq_dt_prx() {
    let mut engine = EdgeEngine::new(&full_config().to_string()).expect("engine");
    let ip = "203.0.113.99";

    let r1: Value = serde_json::from_str(
        &engine.inspect_json(
            &json!({
                "clientIp": ip,
                "method": "GET",
                "uri": "/",
                "headers": [["host", "shop.example"], ["user-agent", "Mozilla/5.0"]]
            })
            .to_string(),
            NOW_MS,
        ),
    )
    .expect("r1");
    let line1 = r1["behaviorKvLine"].as_str().expect("kv line 1");
    assert!(!line1.contains(ip), "must never leak raw IP: {line1}");
    let rec1 = parse_behavior_kv_line(line1).expect("parse kv 1");
    assert_eq!(rec1.seq, 1);
    assert_eq!(rec1.dt_ms, 0);
    assert_eq!(rec1.prev_rx, None);
    assert_eq!(rec1.reaction, BehaviorReaction::AllowBait);

    let r2: Value = serde_json::from_str(
        &engine.inspect_json(
            &json!({
                "clientIp": ip,
                "method": "GET",
                "uri": "/.env",
                "headers": [["host", "shop.example"], ["user-agent", "Mozilla/5.0"]]
            })
            .to_string(),
            NOW_MS + 1_250,
        ),
    )
    .expect("r2");
    let line2 = r2["behaviorKvLine"].as_str().expect("kv line 2");
    assert!(!line2.contains(ip), "must never leak raw IP: {line2}");
    let rec2 = parse_behavior_kv_line(line2).expect("parse kv 2");
    assert_eq!(rec2.sid, rec1.sid);
    assert_eq!(rec2.seq, 2);
    assert_eq!(rec2.dt_ms, 1_250);
    assert_eq!(rec2.prev_rx, Some(BehaviorReaction::AllowBait));
    assert_eq!(rec2.reaction, BehaviorReaction::Tarpit);
}
