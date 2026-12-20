use haldir_core::{
    PassiveOnlySanitizer, WafConfig, WafFindingKind, WafRequestView, inspect_request,
    is_path_excluded,
};

const SQLI_CORPUS: &str = include_str!("corpus/sqli_evasions.txt");
const XSS_CORPUS: &str = include_str!("corpus/xss_evasions.txt");
const SHELL_CORPUS: &str = include_str!("corpus/shell_evasions.txt");
const BENIGN_CORPUS: &str = include_str!("corpus/benign_italian_ecommerce.txt");
const SANITIZER_CORPUS: &str = include_str!("corpus/sanitizer_attacks.txt");
const TRAVERSAL_CORPUS: &str = include_str!("corpus/path_traversals.txt");

fn enabled_waf() -> WafConfig {
    WafConfig {
        enabled: true,
        ..WafConfig::default()
    }
}

fn corpus_lines(raw: &str) -> Vec<&str> {
    raw.lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .collect()
}

fn expand_ctrl_markers(line: &str) -> String {
    line.replace("<TAB>", "\t")
        .replace("<CR>", "\r")
        .replace("<LF>", "\n")
}

#[test]
fn corpus_sqli_evasions_100_percent_caught() {
    let cfg = enabled_waf();
    let entries = corpus_lines(SQLI_CORPUS);
    assert!(!entries.is_empty(), "sqli_evasions.txt must not be empty");

    for entry in entries {
        let finding = if entry.starts_with('{') {
            let req = WafRequestView {
                method: "POST",
                path: "/api/search",
                query: None,
                headers: &[("Content-Type", "application/json")],
                body: Some(entry.as_bytes()),
                is_http10: false,
            };
            inspect_request(&cfg, &req)
        } else if entry.starts_with('&') {
            let req = WafRequestView {
                method: "GET",
                path: "/search",
                query: Some(entry),
                headers: &[],
                body: None,
                is_http10: false,
            };
            inspect_request(&cfg, &req)
        } else {
            let q = format!("q={entry}");
            let req = WafRequestView {
                method: "GET",
                path: "/search",
                query: Some(&q),
                headers: &[],
                body: None,
                is_http10: false,
            };
            inspect_request(&cfg, &req)
        };
        assert_eq!(
            finding.map(|f| f.kind),
            Some(WafFindingKind::SyntacticSqli),
            "missed SQLi corpus entry: {entry:?} (got {finding:?})"
        );
    }
}

#[test]
fn corpus_xss_evasions_100_percent_caught() {
    let cfg = enabled_waf();
    let entries = corpus_lines(XSS_CORPUS);
    assert!(!entries.is_empty(), "xss_evasions.txt must not be empty");

    for raw in entries {
        let entry = expand_ctrl_markers(raw);
        let finding = if entry.starts_with('{') {
            let req = WafRequestView {
                method: "POST",
                path: "/api/profile",
                query: None,
                headers: &[("Content-Type", "application/json")],
                body: Some(entry.as_bytes()),
                is_http10: false,
            };
            inspect_request(&cfg, &req)
        } else {
            let q = format!("input={entry}");
            let req = WafRequestView {
                method: "GET",
                path: "/profile",
                query: Some(&q),
                headers: &[],
                body: None,
                is_http10: false,
            };
            inspect_request(&cfg, &req)
        };
        assert_eq!(
            finding.map(|f| f.kind),
            Some(WafFindingKind::SyntacticXss),
            "missed XSS corpus entry: {raw:?} (got {finding:?})"
        );
    }
}

#[test]
fn corpus_shell_evasions_100_percent_caught() {
    let cfg = enabled_waf();
    let entries = corpus_lines(SHELL_CORPUS);
    assert!(!entries.is_empty(), "shell_evasions.txt must not be empty");

    for entry in entries {
        let finding = if entry.starts_with('{') {
            let req = WafRequestView {
                method: "POST",
                path: "/api/tools/ping",
                query: None,
                headers: &[("Content-Type", "application/json")],
                body: Some(entry.as_bytes()),
                is_http10: false,
            };
            inspect_request(&cfg, &req)
        } else if entry.contains('&') {
            let req = WafRequestView {
                method: "POST",
                path: "/api/tools/ping",
                query: None,
                headers: &[("Content-Type", "text/plain")],
                body: Some(entry.as_bytes()),
                is_http10: false,
            };
            inspect_request(&cfg, &req)
        } else {
            let q = format!("host={entry}");
            let req = WafRequestView {
                method: "GET",
                path: "/tools/ping",
                query: Some(&q),
                headers: &[],
                body: None,
                is_http10: false,
            };
            inspect_request(&cfg, &req)
        };
        assert_eq!(
            finding.map(|f| f.kind),
            Some(WafFindingKind::SyntacticShell),
            "missed shell corpus entry: {entry:?} (got {finding:?})"
        );
    }
}

#[test]
fn corpus_benign_italian_ecommerce_zero_false_positives() {
    let cfg = enabled_waf();
    let entries = corpus_lines(BENIGN_CORPUS);
    assert!(!entries.is_empty(), "benign_italian_ecommerce.txt must not be empty");

    for entry in entries {
        let finding = if entry.starts_with('{') {
            let req = WafRequestView {
                method: "POST",
                path: "/api/v1/checkout",
                query: None,
                headers: &[
                    ("Host", "shop.example.it"),
                    ("Content-Type", "application/json"),
                    ("Accept-Language", "it-IT,it;q=0.9"),
                ],
                body: Some(entry.as_bytes()),
                is_http10: false,
            };
            inspect_request(&cfg, &req)
        } else {
            let req = WafRequestView {
                method: "GET",
                path: "/shop/search",
                query: Some(entry),
                headers: &[
                    ("Host", "shop.example.it"),
                    ("Accept-Language", "it-IT,it;q=0.9"),
                ],
                body: None,
                is_http10: false,
            };
            inspect_request(&cfg, &req)
        };
        assert_eq!(
            finding, None,
            "FALSE POSITIVE on benign Italian e-commerce corpus entry: {entry:?} -> {finding:?}"
        );
    }
}

#[test]
fn corpus_sanitizer_attacks_100_percent_rejected() {
    let entries = corpus_lines(SANITIZER_CORPUS);
    assert!(!entries.is_empty(), "sanitizer_attacks.txt must not be empty");

    for raw in entries {
        let payload = expand_ctrl_markers(raw);
        let res = PassiveOnlySanitizer::sanitize(&payload, "https://shop.example.it");
        assert!(
            res.is_err(),
            "PassiveOnlySanitizer MUST reject attack corpus entry: {raw:?} (got Ok)"
        );
    }
}

#[test]
fn corpus_path_traversals_100_percent_rejected_by_is_path_excluded() {
    let entries = corpus_lines(TRAVERSAL_CORPUS);
    assert!(!entries.is_empty(), "path_traversals.txt must not be empty");

    let excludes = vec!["/api/editor".to_owned(), "/wp-admin/".to_owned()];
    for path in entries {
        assert!(
            !is_path_excluded(path, &excludes),
            "is_path_excluded MUST reject traversal/bypass corpus entry: {path:?}"
        );
    }
}
