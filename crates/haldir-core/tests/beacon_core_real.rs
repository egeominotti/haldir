use std::net::IpAddr;

use haldir_core::{
    BEACON_JS_MIN, BEACON_NONCE_WINDOW_MS, BeaconActionMode, BeaconError,
    FLAG_BEACON_ANOMALOUS_TIMING, FLAG_BEACON_CDP_AUTOMATION, FLAG_BEACON_DOM_CANARY,
    FLAG_BEACON_HEADLESS_RENDER, FLAG_BEACON_SYNTHETIC_INPUT, FLAG_BEACON_UA_MISMATCH,
    FLAG_BEACON_VERIFIED, FLAG_BEACON_WEBDRIVER, HaldirConfig, evaluate_beacon_payload,
    mint_beacon_nonce, verify_beacon_nonce,
};

const SECRET: [u8; 32] = [0x42; 32];
const UA: &str = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/131.0.0.0";

#[test]
fn beacon_nonce_binds_ip_prefix_ua_and_time_window() {
    let ip_v4: IpAddr = "203.0.113.10".parse().expect("ip");
    let ip_mapped: IpAddr = "::ffff:203.0.113.10".parse().expect("mapped");
    let ip_other: IpAddr = "203.0.113.11".parse().expect("other");
    let t0 = 1_798_850_000_000u64;

    let nonce = mint_beacon_nonce(&SECRET, ip_v4, Some(UA), t0);
    assert!(verify_beacon_nonce(&SECRET, ip_v4, Some(UA), &nonce, t0));
    assert!(verify_beacon_nonce(&SECRET, ip_mapped, Some(UA), &nonce, t0));
    assert!(verify_beacon_nonce(&SECRET, ip_v4, Some(UA), &nonce, t0 + BEACON_NONCE_WINDOW_MS));
    assert!(!verify_beacon_nonce(
        &SECRET,
        ip_v4,
        Some(UA),
        &nonce,
        t0 + BEACON_NONCE_WINDOW_MS * 2 + 1
    ));
    assert!(!verify_beacon_nonce(&SECRET, ip_other, Some(UA), &nonce, t0));
    assert!(!verify_beacon_nonce(&SECRET, ip_v4, Some("curl/8.0"), &nonce, t0));

    // IPv6 /64 prefix continuity
    let v6_a: IpAddr = "2001:db8:abcd:1234::1".parse().expect("v6a");
    let v6_b: IpAddr = "2001:db8:abcd:1234::9999".parse().expect("v6b");
    let v6_other: IpAddr = "2001:db8:abcd:1235::1".parse().expect("v6c");
    let n6 = mint_beacon_nonce(&SECRET, v6_a, Some(UA), t0);
    assert!(verify_beacon_nonce(&SECRET, v6_b, Some(UA), &n6, t0));
    assert!(!verify_beacon_nonce(&SECRET, v6_other, Some(UA), &n6, t0));
}

#[test]
fn beacon_evaluation_enforces_hybrid_tarpit_on_canary_and_scoring() {
    let ip: IpAddr = "198.51.100.42".parse().expect("ip");
    let t0 = 1_798_850_000_000u64;
    let nonce = mint_beacon_nonce(&SECRET, ip, Some(UA), t0);

    // 1. Clean human report
    let human_json = format!(r#"{{"n":"{nonce}","w":false,"c":false,"h":false,"u":"{UA}","s":false,"d":false,"t":1500,"m":14}}"#);
    let eval = evaluate_beacon_payload(&SECRET, ip, Some(UA), human_json.as_bytes(), t0, BeaconActionMode::TarpitOnCanary)
        .expect("human");
    assert_eq!(eval.flags, FLAG_BEACON_VERIFIED);
    assert_eq!(eval.automation_score, 0);
    assert!(!eval.should_tarpit);
    assert_eq!(eval.reason, "beacon:human");

    // 2. Playwright/CDP automation WITHOUT DOM canary -> telemetry only under TarpitOnCanary, tarpit under TarpitOnAutomation
    let bot_json = format!(r#"{{"n":"{nonce}","w":true,"c":true,"h":true,"u":"DifferentUA/1.0","s":true,"d":false,"t":5,"m":0}}"#);
    let eval_hybrid = evaluate_beacon_payload(&SECRET, ip, Some(UA), bot_json.as_bytes(), t0, BeaconActionMode::TarpitOnCanary)
        .expect("hybrid");
    assert!(!eval_hybrid.should_tarpit);
    assert_eq!(eval_hybrid.automation_score, 100);
    assert_eq!(
        eval_hybrid.flags,
        FLAG_BEACON_VERIFIED
            | FLAG_BEACON_WEBDRIVER
            | FLAG_BEACON_CDP_AUTOMATION
            | FLAG_BEACON_HEADLESS_RENDER
            | FLAG_BEACON_UA_MISMATCH
            | FLAG_BEACON_SYNTHETIC_INPUT
            | FLAG_BEACON_ANOMALOUS_TIMING
    );

    let eval_strict = evaluate_beacon_payload(&SECRET, ip, Some(UA), bot_json.as_bytes(), t0, BeaconActionMode::TarpitOnAutomation)
        .expect("strict");
    assert!(eval_strict.should_tarpit);

    // 3. Hard DOM honeypot canary -> tarpit under TarpitOnCanary, observe-only under Observe
    let canary_json = format!(r#"{{"n":"{nonce}","d":true,"t":10,"m":0}}"#);
    let eval_canary = evaluate_beacon_payload(&SECRET, ip, Some(UA), canary_json.as_bytes(), t0, BeaconActionMode::TarpitOnCanary)
        .expect("canary");
    assert!(eval_canary.dom_canary_tripped);
    assert!(eval_canary.should_tarpit);
    assert_ne!(eval_canary.flags & FLAG_BEACON_DOM_CANARY, 0);
    assert_eq!(eval_canary.reason, "beacon:dom_canary");

    let eval_obs = evaluate_beacon_payload(&SECRET, ip, Some(UA), canary_json.as_bytes(), t0, BeaconActionMode::Observe)
        .expect("obs");
    assert!(!eval_obs.should_tarpit);

    // 4. Oversized payload rejected fail-closed
    let huge = vec![b' '; 2049];
    assert_eq!(
        evaluate_beacon_payload(&SECRET, ip, Some(UA), &huge, t0, BeaconActionMode::TarpitOnCanary),
        Err(BeaconError::PayloadTooLarge)
    );
}

#[test]
fn beacon_config_validates_and_embedded_js_matches_bun_bundle() {
    let cfg = HaldirConfig::from_toml(
        r#"
[http.beacon]
enabled = true
path_prefix = "/_haldir/b"
action = "tarpit_on_canary"
"#,
    )
    .expect("valid beacon config");
    assert!(cfg.http.beacon.enabled);
    assert_eq!(cfg.http.beacon.action, BeaconActionMode::TarpitOnCanary);

    assert!(
        HaldirConfig::from_toml("[http.beacon]\npath_prefix = \"/_haldir/admin\"\n").is_err(),
        "must reject admin prefix collision"
    );

    let bundle_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../packages/haldir-beacon/dist/haldir-beacon.min.js");
    let disk_js = std::fs::read_to_string(&bundle_path).expect("read packages/haldir-beacon dist");
    assert_eq!(BEACON_JS_MIN.trim(), disk_js.trim());
}
