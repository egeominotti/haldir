use haldir_edge_core::EdgeEngine;
use serde_json::{Value, json};

const NOW_MS: u64 = 1_803_892_662_000;
const NODE_SECRET: &str = "0707070707070707070707070707070707070707070707070707070707070707";
const CANARY_SECRET: &str = "0909090909090909090909090909090909090909090909090909090909090909";

fn base_config() -> Value {
    json!({
        "nodeSecretHex": NODE_SECRET,
        "canarySecretHex": CANARY_SECRET,
        "allowedOrigin": "https://shop.example",
        "allowlistCidrs": ["198.51.100.5/32"],
        "shadowMode": false,
        "wpUsersDecoy": true,
        "exploitTraps": true,
        "injectWebCanaries": true,
        "wafEnabled": true,
        "wafRateLimitRpm": 120,
        "maxTrackedIps": 4096
    })
}

fn inspect(engine: &mut EdgeEngine, req: Value, now_ms: u64) -> Value {
    let out = engine.inspect_json(&req.to_string(), now_ms);
    serde_json::from_str(&out).expect("valid inspect json")
}

#[test]
fn rejects_invalid_hex_secrets_and_out_of_range_caps() {
    let mut bad_secret = base_config();
    bad_secret["nodeSecretHex"] = json!("not-hex");
    assert!(EdgeEngine::new(&bad_secret.to_string()).is_err());

    let mut short_secret = base_config();
    short_secret["canarySecretHex"] = json!("0102");
    assert!(EdgeEngine::new(&short_secret.to_string()).is_err());

    let mut zero_cap = base_config();
    zero_cap["maxTrackedIps"] = json!(0);
    assert!(EdgeEngine::new(&zero_cap.to_string()).is_err());

    let mut huge_cap = base_config();
    huge_cap["maxTrackedIps"] = json!(65_537);
    assert!(EdgeEngine::new(&huge_cap.to_string()).is_err());

    let mut bad_cidr = base_config();
    bad_cidr["allowlistCidrs"] = json!(["not-a-cidr"]);
    assert!(EdgeEngine::new(&bad_cidr.to_string()).is_err());
}

#[test]
fn allowlist_canonicalizes_ipv4_mapped_ipv6_and_never_bans() {
    let mut engine = EdgeEngine::new(&base_config().to_string()).expect("engine");
    for ip in ["198.51.100.5", "::ffff:198.51.100.5"] {
        for uri in ["/.env", "/?id=1' UNION SELECT 1,2--", "/wp-json/wp/v2/users"] {
            let out = inspect(
                &mut engine,
                json!({
                    "clientIp": ip,
                    "method": "GET",
                    "uri": uri,
                    "headers": [["host", "shop.example"]]
                }),
                NOW_MS,
            );
            assert_eq!(out["decision"], "allow", "ip={ip} uri={uri}: {out}");
            assert!(out["banAction"].is_null(), "allowlisted ip must never ban: {out}");
        }
    }
}

#[test]
fn null_byte_uri_returns_400_and_malformed_json_fails_open() {
    let mut engine = EdgeEngine::new(&base_config().to_string()).expect("engine");
    let bad_path = inspect(
        &mut engine,
        json!({
            "clientIp": "203.0.113.10",
            "method": "GET",
            "uri": "/%00/admin",
            "headers": [["host", "shop.example"]]
        }),
        NOW_MS,
    );
    assert_eq!(bad_path["decision"], "bad_request");
    assert_eq!(bad_path["status"], 400);

    let malformed: Value =
        serde_json::from_str(&engine.inspect_json("{not valid json", NOW_MS)).expect("json");
    assert_eq!(malformed["decision"], "allow");
    assert_eq!(malformed["reason"], "invalid_input_fail_open");
}

#[test]
fn detects_canary_exploit_trap_wp_users_subpaths_and_waf() {
    let mut engine = EdgeEngine::new(&base_config().to_string()).expect("engine");

    // 1. Clean request receives allow + stealth link and x-request-id headers
    let clean = inspect(
        &mut engine,
        json!({
            "clientIp": "203.0.113.20",
            "method": "GET",
            "uri": "/",
            "headers": [["host", "shop.example"], ["accept", "text/html"]]
        }),
        NOW_MS,
    );
    assert_eq!(clean["decision"], "allow", "{clean}");
    let headers = clean["headers"].as_array().expect("headers");
    let link = headers
        .iter()
        .find(|h| h[0].as_str().is_some_and(|k| k.eq_ignore_ascii_case("link")))
        .and_then(|h| h[1].as_str())
        .expect("stealth link header");
    assert!(
        headers.iter().any(|h| h[0].as_str().is_some_and(|k| k.eq_ignore_ascii_case("x-request-id"))),
        "missing x-request-id: {clean}"
    );
    let bait_path = link
        .strip_prefix('<')
        .and_then(|s| s.split('>').next())
        .expect("bait path");

    // 2. Following injected stealth canary triggers tarpit + banAction
    let canary_hit = inspect(
        &mut engine,
        json!({
            "clientIp": "203.0.113.20",
            "method": "GET",
            "uri": bait_path,
            "headers": [["host", "shop.example"]]
        }),
        NOW_MS + 1000,
    );
    assert_eq!(canary_hit["decision"], "tarpit", "{canary_hit}");
    assert_eq!(canary_hit["banAction"]["verdict"], "tarpit", "{canary_hit}");

    // 3. Exploit trap (/.env) triggers tarpit + decoy body + banAction
    let env_hit = inspect(
        &mut engine,
        json!({
            "clientIp": "203.0.113.21",
            "method": "GET",
            "uri": "/.env",
            "headers": [["host", "shop.example"]]
        }),
        NOW_MS + 2000,
    );
    assert_eq!(env_hit["decision"], "tarpit", "{env_hit}");
    assert_eq!(env_hit["status"], 200);
    assert!(env_hit["body"].as_str().is_some_and(|b| b.contains("AWS_ACCESS_KEY_ID=")));
    assert_eq!(env_hit["banAction"]["verdict"], "tarpit");

    // 4. WP users decoy subpaths + root rest_route + crawler-safe sitemap
    let wp_list = inspect(
        &mut engine,
        json!({
            "clientIp": "203.0.113.22",
            "method": "GET",
            "uri": "/?rest_route=/wp/v2/users",
            "headers": [["host", "shop.example"]]
        }),
        NOW_MS + 3000,
    );
    assert_eq!(wp_list["decision"], "tarpit");
    assert_eq!(wp_list["status"], 200);
    assert!(wp_list["banAction"].is_null(), "wp_users_decoy must not ban clean IP");
    let users: Value = serde_json::from_str(wp_list["body"].as_str().expect("body")).expect("json");
    let id1 = users[0]["id"].as_u64().expect("id1");

    let wp_single = inspect(
        &mut engine,
        json!({
            "clientIp": "203.0.113.22",
            "method": "GET",
            "uri": format!("/wp-json/wp/v2/users/{id1}"),
            "headers": [["host", "shop.example"]]
        }),
        NOW_MS + 3100,
    );
    assert_eq!(wp_single["status"], 200);
    let obj: Value = serde_json::from_str(wp_single["body"].as_str().expect("body")).expect("json");
    assert!(obj.is_object() && obj["id"].as_u64() == Some(id1));

    let wp_me = inspect(
        &mut engine,
        json!({
            "clientIp": "203.0.113.22",
            "method": "GET",
            "uri": "/wp-json/wp/v2/users/me",
            "headers": [["host", "shop.example"]]
        }),
        NOW_MS + 3200,
    );
    assert_eq!(wp_me["status"], 401);
    assert!(wp_me["body"].as_str().is_some_and(|b| b.contains("rest_not_logged_in")));

    let wp_map = inspect(
        &mut engine,
        json!({
            "clientIp": "203.0.113.22",
            "method": "GET",
            "uri": "/wp-sitemap-users-1.xml",
            "headers": [["host", "shop.example"]]
        }),
        NOW_MS + 3300,
    );
    assert_eq!(wp_map["status"], 404);
    assert!(wp_map["banAction"].is_null());

    // 5. Syntactic SQLi triggers WAF tarpit + banAction
    let sqli = inspect(
        &mut engine,
        json!({
            "clientIp": "203.0.113.23",
            "method": "GET",
            "uri": "/products?id=1'%20UNION%20SELECT%201,2--",
            "headers": [["host", "shop.example"]]
        }),
        NOW_MS + 4000,
    );
    assert_eq!(sqli["decision"], "tarpit", "{sqli}");
    assert_eq!(sqli["banAction"]["verdict"], "tarpit", "{sqli}");
}
