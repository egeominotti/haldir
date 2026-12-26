//! Replays of slow login brute force and of the legitimate traffic that looks closest to it.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};

use haldir_core::{
    AdaptiveRateGuard, ConfigError, HaldirConfig, LoginAttemptGuard, LoginPathClass,
    MAX_LOGIN_TRACKED_IPS, WafConfig, WafFindingKind, classify_login_submission,
};
use proptest::prelude::*;

const SECOND: u64 = 1_000;
const MINUTE: u64 = 60 * SECOND;
const HOUR: u64 = 60 * MINUTE;
/// Midnight UTC of an arbitrary day.
const DAY_START: u64 = 20_000 * 24 * HOUR;
const ENFORCED: LoginPathClass = LoginPathClass::Enforced;
const OBSERVED: LoginPathClass = LoginPathClass::ObserveOnly;

fn ip(last: u8) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(198, 51, 100, last))
}

fn class(cfg: &WafConfig, path: &str) -> Option<LoginPathClass> {
    classify_login_submission(cfg, "POST", path)
}

/// Replays evenly spaced attempts against the default limit, with a tarpit of the default length
/// after each finding (a banned client never reaches the guard). Returns the time of the first
/// finding and how many attempts reached the backend.
fn replay_attack(attempts: u64, duration_ms: u64) -> (Option<u64>, u64) {
    let cfg = HaldirConfig::default();
    let (limit, ban_ms) = (cfg.waf.login_attempt_limit, cfg.classifier.tarpit_ttl_secs * SECOND);
    let mut guard = LoginAttemptGuard::new();
    let (mut first, mut banned_until, mut reached_backend) = (None, 0, 0);
    for n in 0..attempts {
        let at = DAY_START + n * duration_ms / attempts;
        if at < banned_until {
            continue;
        }
        if guard.record(ENFORCED, ip(1), at) > limit {
            first = first.or(Some(at - DAY_START));
            banned_until = at + ban_ms;
        } else {
            reached_backend += 1;
        }
    }
    (first, reached_backend)
}

#[test]
fn a_slow_attack_never_trips_the_per_minute_guard_but_trips_this_one() {
    // The defect: 400 attempts in 44 hours is one every 6.6 minutes, against 120 per minute.
    let mut rate = AdaptiveRateGuard::new();
    let limit_rpm = WafConfig::default().rate_limit_rpm;
    for n in 0..400 {
        assert!(!rate.check_and_record(ip(1), DAY_START + n * 44 * HOUR / 400, limit_rpm));
    }

    let (first, reached) = replay_attack(400, 44 * HOUR);
    let first = first.expect("the slow attack must be found");
    assert!(first < 17 * HOUR, "found after {} minutes", first / MINUTE);
    assert!(reached <= 300, "{reached} of 400 attempts reached the backend");

    let (first, reached) = replay_attack(2_000, 44 * HOUR);
    assert!(first.expect("the busier attack must be found") < 4 * HOUR);
    assert!(reached <= 300, "{reached} of 2000 attempts reached the backend");
}

/// Sixty people behind one address: everyone signs in between 09:00 and 10:00 and again after
/// lunch, and one sign-in in ten is mistyped and repeated.
#[test]
fn a_shared_office_address_stays_under_the_limit_all_week() {
    let limit = WafConfig::default().login_attempt_limit;
    let mut guard = LoginAttemptGuard::new();
    let mut busiest = 0;
    for day in 0..5 {
        for opening in [9 * HOUR, 14 * HOUR] {
            for n in 0..66 {
                let at = DAY_START + day * 24 * HOUR + opening + n * HOUR / 66;
                busiest = busiest.max(guard.record(ENFORCED, ip(2), at));
            }
        }
    }
    // The second morning must not add up with the first one: the window forgets by the hour.
    assert_eq!(busiest, 132);
    assert!(busiest <= limit);
}

#[test]
fn a_person_who_mistypes_the_password_stays_far_below_the_limit() {
    let mut guard = LoginAttemptGuard::new();
    let last = (0..20).map(|n| guard.record(ENFORCED, ip(3), DAY_START + n * 15 * SECOND)).max();
    assert!(last.expect("attempts") * 5 < WafConfig::default().login_attempt_limit);
}

/// Forty XML-RPC calls an hour from one address, as a plugin's servers or a mobile app make them,
/// outnumber the 9 an hour of the slow attack. No count separates the two, so that path is only
/// reported, and its volume must not use up the sign-in allowance of the same address.
#[test]
fn app_traffic_on_xmlrpc_is_never_enforced_and_does_not_count_as_sign_in() {
    let cfg = WafConfig::default();
    let xmlrpc = class(&cfg, "/xmlrpc.php").expect("tracked path");
    assert_eq!(xmlrpc, OBSERVED);
    let mut guard = LoginAttemptGuard::new();
    let mut last = 0;
    for n in 0..40 * 48 {
        last = guard.record(xmlrpc, ip(4), DAY_START + n * HOUR / 40);
    }
    assert!(last > cfg.login_attempt_limit, "legitimate use alone goes over the limit: {last}");
    assert_eq!(guard.record(ENFORCED, ip(4), DAY_START + 48 * HOUR), 1);

    // An operator who knows nothing legitimate uses the path can have it enforced.
    let strict = WafConfig { login_extra_paths: vec!["xmlrpc".to_owned()], ..WafConfig::default() };
    assert_eq!(class(&strict, "/xmlrpc.php"), Some(ENFORCED));
}

/// The documented limit of any per-address guard: 128 attempts from 113 addresses.
#[test]
fn a_widely_distributed_attack_is_not_caught() {
    let mut guard = LoginAttemptGuard::new();
    let busiest = (0..128u64)
        .map(|n| guard.record(ENFORCED, ip((n % 113) as u8), DAY_START + n * 44 * HOUR / 128))
        .max();
    assert_eq!(busiest, Some(1), "each address looks like one person signing in once a day");
}

#[test]
fn login_endpoints_are_recognised_by_shape_and_ordinary_paths_are_not() {
    let cfg = WafConfig::default();
    for path in [
        "/login", "/login/", "/LOGIN", "/account/login", "/api/v1/auth/login", "/user/login.php",
        "/users/sign_in", "/login.do", "/login;jsessionid=1", "/login?next=/cart",
        "/index.php/customer/account/loginPost", "/wp-login.php", "/blog/wp-login.php",
        // Same script on a PHP server, written to slip past an exact match.
        "//wp-login.php", "/x/../wp-login.php", "/%77p-login.php", "/wp-login.php/x.css",
        // The same with PATH_INFO that is no valid path text by itself.
        "/%77p-login.php/%25", "/%77p-login.php/%ff", "/%77p-login.php/%zz",
    ] {
        assert_eq!(class(&cfg, path), Some(ENFORCED), "{path}");
        assert_eq!(classify_login_submission(&cfg, "GET", path), None, "GET {path}");
    }
    for path in [
        "/", "/cart", "/login/history", "/login-help", "/blog/how-to-login-safely", "/signin-oidc",
        "/oauth/token", "/api/token/refresh", "/webhooks/payment", "/wp-admin/admin-ajax.php",
        "/wp-comments-post.php", "/my-account", "",
    ] {
        assert_eq!(class(&cfg, path), None, "{path}");
    }
}

#[test]
fn a_path_that_cannot_be_normalised_is_still_compared_decoded() {
    let cfg = WafConfig {
        login_extra_paths: vec!["/members/enter.php".to_owned()],
        ..WafConfig::default()
    };
    let long = format!("/%77p-login.php/{}", "a".repeat(5000));
    // Longer than `normalize_path_cow` accepts, with dot segments a server resolves.
    let long_dots = format!("/members/{}enter.php", "x/../".repeat(1000));
    let long_tail = format!("/login/{}", "x/../".repeat(1000));
    for path in [
        "/members/%65nter.php/%25", "/x/../members/enter.php/%25", "//members/enter.php/%ff",
        &long, &long_dots, &long_tail,
    ] {
        assert_eq!(class(&cfg, path), Some(ENFORCED), "{path}");
    }
    for path in ["/cart/%25", "/%ff", "/members/%65nter/%25", "/%"] {
        assert_eq!(class(&cfg, path), None, "{path}");
    }
}

#[test]
fn the_operator_can_extend_replace_or_switch_off_the_list() {
    let from = |toml: &str| HaldirConfig::from_toml(toml).expect("valid config").waf;

    let extended = from("[waf]\nlogin_extra_paths = [\"/my-account\", \"authenticate\"]\n");
    assert_eq!(class(&extended, "/my-account/"), Some(ENFORCED));
    assert_eq!(class(&extended, "/my-account/orders"), None, "a full path is not a prefix");
    assert_eq!(class(&extended, "/shop/my-account"), None, "a full path starts at the root");
    assert_eq!(class(&extended, "/realms/shop/login-actions/authenticate"), Some(ENFORCED));
    assert_eq!(class(&extended, "/login"), Some(ENFORCED), "the built-in list stays");

    let replaced = from("[waf]\nlogin_paths = [\"/enter.php\"]\nlogin_observe_paths = []\n");
    assert_eq!(class(&replaced, "/enter.php"), Some(ENFORCED));
    assert_eq!(class(&replaced, "/enter.php/x"), Some(ENFORCED));
    assert_eq!(class(&replaced, "/login"), None);
    assert_eq!(class(&replaced, "/xmlrpc.php"), None);

    let off = from("[waf]\nlogin_attempt_limit = 0\n");
    assert_eq!(class(&off, "/login"), None);
    assert_eq!(class(&off, "/xmlrpc.php"), None);
}

#[test]
fn defaults_load_from_an_existing_config_and_bad_values_fail_at_startup() {
    let old = HaldirConfig::from_toml("[waf]\nenabled = true\nrate_limit_rpm = 120\n");
    assert_eq!(old.expect("existing config keeps loading").waf.login_attempt_limit, 150);
    assert_eq!(WafFindingKind::LoginBruteForce.as_str(), "login_brute_force");

    assert!(HaldirConfig::from_toml("[waf]\nlogin_attempt_limit = 10000\n").is_ok());
    assert_eq!(
        HaldirConfig::from_toml("[waf]\nlogin_attempt_limit = 10001\n"),
        Err(ConfigError::InvalidValue {
            field: "waf.login_attempt_limit",
            reason: "must be <= 10000",
        })
    );
    let many = format!("[{}]", vec!["\"login\""; 65].join(","));
    for key in ["login_paths", "login_extra_paths", "login_observe_paths"] {
        for bad in ["[\"\"]", "[\"  \"]", "[\"account/login\"]", "[\"/login?x=1\"]", "[\"*\"]", &many] {
            let result = HaldirConfig::from_toml(&format!("[waf]\n{key} = {bad}\n"));
            assert!(
                matches!(result, Err(ConfigError::InvalidValue { field, .. }) if field.ends_with(key)),
                "{key} = {bad}: {result:?}"
            );
        }
    }
}

#[test]
fn memory_is_bounded_and_a_flood_of_new_addresses_keeps_the_persistent_attacker() {
    let mut guard = LoginAttemptGuard::new();
    for _ in 0..100 {
        guard.record(ENFORCED, ip(9), DAY_START);
    }
    for n in 0..MAX_LOGIN_TRACKED_IPS as u32 + 200 {
        let flood = IpAddr::V4(Ipv4Addr::from(0xCB00_7100 + n));
        guard.record(ENFORCED, flood, DAY_START + HOUR);
        assert!(guard.tracked_ips(ENFORCED) <= MAX_LOGIN_TRACKED_IPS);
    }
    assert_eq!(guard.record(ENFORCED, ip(9), DAY_START + HOUR), 101);

    // A day later every one of them has expired and makes room.
    guard.record(ENFORCED, ip(10), DAY_START + 25 * HOUR);
    assert_eq!(guard.tracked_ips(ENFORCED), 1);
}

#[test]
fn a_corrected_clock_cannot_keep_a_client_over_the_limit() {
    let mut guard = LoginAttemptGuard::new();
    for _ in 0..500 {
        guard.record(ENFORCED, ip(11), DAY_START + 365 * 24 * HOUR);
    }
    assert_eq!(guard.record(ENFORCED, ip(11), DAY_START), 1);
    // A small step back keeps counting.
    assert_eq!(guard.record(ENFORCED, ip(11), DAY_START - 5 * SECOND), 2);
    assert_eq!(guard.record(ENFORCED, ip(11), u64::MAX), 1);
}

#[test]
fn ipv4_mapped_addresses_share_one_counter() {
    let mut guard = LoginAttemptGuard::new();
    guard.record(ENFORCED, ip(12), DAY_START);
    let mapped = IpAddr::V6(Ipv4Addr::new(198, 51, 100, 12).to_ipv6_mapped());
    assert_eq!(guard.record(ENFORCED, mapped, DAY_START), 2);
}

proptest! {
    /// The per-hour ring equals a naive count of the attempts in the current and past 23 hours.
    #[test]
    fn the_count_matches_a_naive_model(gaps in prop::collection::vec(0u64..30 * HOUR, 1..200)) {
        let mut guard = LoginAttemptGuard::new();
        let mut by_hour: BTreeMap<u64, u32> = BTreeMap::new();
        let mut now = DAY_START;
        for gap in gaps {
            // Mostly bursts, with an occasional long pause.
            now += if gap % 5 == 0 { gap } else { gap / 200 };
            let hour = now / HOUR;
            *by_hour.entry(hour).or_default() += 1;
            let expected: u32 = by_hour.range(hour - 23..=hour).map(|(_, n)| *n).sum();
            prop_assert_eq!(guard.record(ENFORCED, ip(13), now), expected);
        }
    }

    #[test]
    fn classification_never_panics(path in "\\PC{0,80}", entry in "\\PC{0,12}") {
        let cfg = WafConfig { login_extra_paths: vec![entry], ..WafConfig::default() };
        let _ = class(&cfg, &path);
    }
}
