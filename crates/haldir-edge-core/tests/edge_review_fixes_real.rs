use haldir_core::SinkWords;
use haldir_edge_core::EdgeEngine;
use serde_json::{Value, json};

const NOW_MS: u64 = 1_803_892_662_000;
const NODE_SECRET: &str = "0707070707070707070707070707070707070707070707070707070707070707";
const CANARY_SECRET: &str = "0909090909090909090909090909090909090909090909090909090909090909";

fn cfg() -> Value {
    json!({
        "nodeSecretHex": NODE_SECRET,
        "canarySecretHex": CANARY_SECRET,
        "allowedOrigin": "https://shop.example",
        "wpUsersDecoy": true,
        "exploitTraps": true,
        "wafEnabled": true,
        "wafLoginMaxAttempts": 5,
        "tarpitSink": "adaptive",
        "mazeTemplate": "wordpress"
    })
}

#[test]
fn missing_client_ip_enforces_stateless_traps_without_banning_shared_bucket() {
    let mut engine = EdgeEngine::new(&cfg().to_string()).expect("engine");
    let trap: Value = serde_json::from_str(
        &engine.inspect_json(
            &json!({
                "clientIp": null,
                "method": "GET",
                "uri": "/.env",
                "headers": [["host", "shop.example"]]
            })
            .to_string(),
            NOW_MS,
        ),
    )
    .expect("json");
    assert_eq!(trap["decision"], "tarpit");
    assert!(trap["banAction"].is_null(), "missing IP must never emit shared banAction: {trap}");
    assert!(trap["body"].as_str().is_some_and(|b| b.contains("AWS_ACCESS_KEY_ID=")));

    let clean: Value = serde_json::from_str(
        &engine.inspect_json(
            &json!({
                "clientIp": null,
                "method": "GET",
                "uri": "/",
                "headers": [["host", "shop.example"]]
            })
            .to_string(),
            NOW_MS + 100,
        ),
    )
    .expect("json");
    assert_eq!(clean["decision"], "allow");
}

#[test]
fn login_observe_only_xmlrpc_never_bans_while_wp_login_enforces() {
    let mut engine = EdgeEngine::new(&cfg().to_string()).expect("engine");
    // xmlrpc is ObserveOnly in haldir-core: even well past wafLoginMaxAttempts=5, must NOT ban!
    for i in 0..15 {
        let out: Value = serde_json::from_str(
            &engine.inspect_json(
                &json!({
                    "clientIp": "203.0.113.60",
                    "method": "POST",
                    "uri": "/xmlrpc.php",
                    "headers": [["host", "shop.example"], ["content-type", "text/xml"]]
                })
                .to_string(),
                NOW_MS + i * 100,
            ),
        )
        .expect("json");
        assert_eq!(out["decision"], "allow", "xmlrpc attempt {i} must stay observe-only: {out}");
        assert!(out["banAction"].is_null());
    }

    // wp-login.php is Enforced: attempt 6 (>5) must tarpit + emit banAction
    let mut tripped = false;
    for i in 0..7 {
        let out: Value = serde_json::from_str(
            &engine.inspect_json(
                &json!({
                    "clientIp": "203.0.113.61",
                    "method": "POST",
                    "uri": "/wp-login.php",
                    "headers": [["host", "shop.example"], ["content-type", "application/x-www-form-urlencoded"]]
                })
                .to_string(),
                NOW_MS + i * 100,
            ),
        )
        .expect("json");
        if out["decision"] == "tarpit" {
            tripped = true;
            assert_eq!(out["banAction"]["verdict"], "tarpit");
        }
    }
    assert!(tripped, "enforced /wp-login.php must trip after limit");
}

#[test]
fn adaptive_sink_advances_using_per_node_sink_words_in_query_and_post_json() {
    let mut engine = EdgeEngine::new(&cfg().to_string()).expect("engine");
    let secret = [7u8; 32];
    let words = SinkWords::of(&secret);
    let token_key = words.say("sync_token").expect("sync_token");
    let next_url_key = words.say("next_url").expect("next_url");
    let step_key = words.say("step").expect("step");

    // Step 1: initial adaptive JSON sink response
    let r1: Value = serde_json::from_str(
        &engine.render_tarpit_json(
            &json!({
                "clientIp": "203.0.113.70",
                "method": "GET",
                "uri": "/wp-json/wp/v2/posts",
                "headers": [["host", "shop.example"], ["accept", "application/json"]]
            })
            .to_string(),
            NOW_MS,
        ),
    )
    .expect("r1");
    let body1: Value = serde_json::from_str(r1["body"].as_str().expect("body1")).expect("json1");
    let next_url = body1[next_url_key].as_str().expect("next_url");
    assert_eq!(body1[step_key].as_str(), Some("1/4"), "step 1 body: {body1}");

    // Step 2 via query string using per-node token_key (next_url)
    let r2: Value = serde_json::from_str(
        &engine.render_tarpit_json(
            &json!({
                "clientIp": "203.0.113.70",
                "method": "GET",
                "uri": next_url,
                "headers": [["host", "shop.example"], ["accept", "application/json"]]
            })
            .to_string(),
            NOW_MS + 500,
        ),
    )
    .expect("r2");
    let body2: Value = serde_json::from_str(r2["body"].as_str().expect("body2")).expect("json2");
    assert_eq!(body2[step_key].as_str(), Some("2/4"), "must advance to step 2/4 via SinkWords: {body2}");

    // Extract token from step 2's next_url and submit Step 3 via JSON POST body
    let next_url_2 = body2[next_url_key].as_str().expect("next_url_2");
    let token_val = next_url_2
        .split_once(&format!("{token_key}="))
        .map(|(_, v)| v.split('&').next().unwrap_or(v))
        .expect("token_val");
    let post_body = serde_json::json!({ token_key: token_val }).to_string();
    let r3: Value = serde_json::from_str(
        &engine.render_tarpit_json(
            &json!({
                "clientIp": "203.0.113.70",
                "method": "POST",
                "uri": "/wp-json/wp/v2/posts",
                "headers": [["host", "shop.example"], ["accept", "application/json"], ["content-type", "application/json"]],
                "body": post_body
            })
            .to_string(),
            NOW_MS + 1_000,
        ),
    )
    .expect("r3");
    let body3: Value = serde_json::from_str(r3["body"].as_str().expect("body3")).expect("json3");
    assert_eq!(body3[step_key].as_str(), Some("3/4"), "must advance to step 3/4 via JSON POST body: {body3}");
}
