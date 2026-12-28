use haldir_core::{
    AUDIT_PATH_REDACTED, CanaryEngine, CanaryId, CanaryKind, DEFAULT_HTTP_ROUTE_SCOPE, KeyRing,
    MAX_AUDIT_PATH_BYTES, audit_safe_path,
};
use proptest::prelude::*;

#[test]
fn ordinary_and_probe_paths_stay_readable() {
    for path in [
        "/", "/wp-login.php", "/.env", "/.git/config", "//xmlrpc.php", "/wp-admin/admin-ajax.php",
        "/wp-content/themes/twentytwentyfour/style.css", "/wp-includes/js/jquery/jquery-3.7.1.min.js",
        "/phpmyadmin4.8.5/index.php", "/shell20211028.php", "/shop/red-running-shoes-42-eu",
        "/blog/2026/12/24/how-to-bake-20-cakes", "/orders/100234", "/api/v2/users/", "/H&M/sale",
        "/caff%C3%A8-in-grani", "/getElementById", "*",
        "/wiki/How-To-Bake-20-Cakes-In-An-Old-Oven", "/Products/Summer_Sale_2026_Red_Shoes",
        "/p/samsung-galaxy-s24-ultra-256gb-5g", "/p/iPhone15-Pro-Max-256GB-Blue",
        "/wiki/460th_Fighter-Interceptor_Squadron", "/wiki/List_of_Bengali_films_of_the_1930s",
    ] {
        assert_eq!(audit_safe_path(path), path);
    }
}

#[test]
fn query_tokens_and_personal_data_are_removed() {
    for (raw, want) in [
        ("", "/"),
        ("/login?token=abc", "/login"),
        ("/a#access_token=abc", "/a"),
        ("https://bob:hunter2@example.com/pay?card=4111", "/pay"),
        ("https://example.com", "/"),
        ("/cart;jsessionid=8F3A/view", "/cart;[redacted]/view"),
        ("/sso/token=abc/x", "/sso/token=[redacted]/x"),
        ("/u/jane@example.com/edit", "/u/[redacted]/edit"),
        ("/u/jane%40example.com", "/u/[redacted]"),
        ("/u/jane%252540example.com", "/u/[redacted]"),
        ("/login%3Ftoken%3Dabc", "/[redacted]"),
        ("/bad%zz/x", "/[redacted]/x"),
        ("/null%00", "/[redacted]"),
        ("/tel/393331234567", "/tel/[redacted]"),
        ("/reset/9f86d081884c7d659a2feaa0", "/reset/[redacted]"),
        ("/o/3f2b8c1e-7d4a-4b1c-9e2f-5a6b7c8d9e0f", "/o/[redacted]"),
        ("/t/eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2ln", "/t/[redacted]"),
        ("/invite/aB3xK9mQ", "/invite/[redacted]"),
        // A canary token that looked like words with hyphens. One in 51,000 did.
        ("/x/AcfmeOAeolO-Wyb_Bel7-2_UT-nwphiUUg/y", "/x/[redacted]/y"),
        ("/x/AKIAIOSFODNN7EXAMPLE", "/x/[redacted]"),
        ("/a\r\n{\"forged\":1}\u{1b}[31m\u{202e}b", "/a__{\"forged\":1}_[31m_b"),
    ] {
        assert_eq!(audit_safe_path(raw), want, "raw: {raw:?}");
    }
}

#[test]
fn length_is_bounded_and_truncation_is_visible() {
    let long = audit_safe_path(&"/ab".repeat(5_000));
    assert!(long.len() <= MAX_AUDIT_PATH_BYTES && long.ends_with("..."), "{long}");
    // Cutting the raw input must not turn the front half of a token into a harmless-looking word.
    let split_token = format!("{}secretpart1x2y3z4w5v", "x/".repeat(2_042));
    assert!(!audit_safe_path(&split_token).contains("secret"));
    assert_eq!(audit_safe_path(&"a".repeat(9_000)), "/...");
}

proptest! {
    #[test]
    fn output_is_bounded_printable_and_has_no_query(raw in "\\PC{0,400}|[ -~\\x00-\\x1f%/]{0,900}") {
        let safe = audit_safe_path(&raw);
        prop_assert!(safe.len() <= MAX_AUDIT_PATH_BYTES);
        prop_assert!(!safe.contains(['?', '#', ' ']) && !safe.chars().any(char::is_control));
    }

    #[test]
    fn haldir_canary_tokens_never_survive(id in any::<[u8; 8]>(), secret in any::<[u8; 32]>()) {
        let engine = CanaryEngine::new(KeyRing::new(1, secret, Vec::new()), Vec::new());
        let token = engine.mint_stateless(CanaryKind::Route, CanaryId(id), DEFAULT_HTTP_ROUTE_SCOPE);
        prop_assert_eq!(audit_safe_path(&format!("/x/{token}/y")), format!("/x/{AUDIT_PATH_REDACTED}/y"));
    }

    #[test]
    fn long_hex_ids_are_redacted(hex in "[0-9a-f]{24,64}") {
        prop_assert_eq!(audit_safe_path(&format!("/f/{hex}")), format!("/f/{AUDIT_PATH_REDACTED}"));
    }
}
