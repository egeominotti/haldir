//! What a visitor who has read the source of Haldir tries apart from the words: headers that go together, dates, the same question
//! asked twice, and what happens to a question that nobody expected.

mod suspect_support;

use std::collections::BTreeSet;

use haldir_core::DeploymentMode;
use haldir_core::decoys::check_path;
use suspect_support::*;

/// Addresses where the app has nothing and Haldir answers every visitor.
const DECOYS: [&str; 8] = ["/llms.txt", "/.well-known/agent.json", "/openapi.json", "/graphql", "/assets/app.js.map", "/internal/config", "/admin/api/users", "/wp-json/wp/v2/users"];
/// The same for those who ask for what no browser asks for.
const FILES: [&str; 6] = ["/.env", "/wp-config.php.bak", "/storage/logs/laravel.log", "/backup.sql", "/.git/config", "/.aws/credentials"];

fn header<'a>(seen: &'a Seen, name: &str) -> Option<&'a str> { seen.headers.get(name).map(|value| value.to_str().expect("text")) }

#[tokio::test]
async fn an_answer_of_haldir_has_the_headers_of_the_app_and_none_of_its_own() {
    let (app, client) = (serve_app().await, client());
    for node in &nodes(DeploymentMode::Inline, app, |_| {}).await[..4] {
        let check = check_path(&node.company);
        for (at, path) in ["/", "/stock.json", "/robots.txt", "/nothing", check.as_str()].iter().chain(&DECOYS).chain(&FILES).enumerate() {
            let seen = send(node.get(&client, 10 + at as u8, path)).await;
            assert_eq!([header(&seen, "server"), header(&seen, "x-powered-by")], [Some("nginx"), Some("Express")], "{path}: {:?}", seen.headers);
            let names: BTreeSet<&str> = seen.headers.keys().map(|name| name.as_str()).collect();
            let odd: Vec<_> = names.iter().filter(|name| name.contains("haldir") || name.contains("tarpit") || name.contains("trace") || name.contains("decoy")).collect();
            assert!(odd.is_empty(), "{path}: {odd:?}");
        }
    }
}

#[tokio::test]
async fn the_number_of_a_request_never_comes_twice_and_has_nothing_to_do_with_the_link() {
    let (app, client) = (serve_app().await, client());
    let node = node(1, DeploymentMode::Inline, app, |_| {}).await;
    let mut seen_before = BTreeSet::new();
    for _ in 0..30 {
        let seen = send(node.get(&client, 9, "/")).await;
        let (id, link) = (header(&seen, "x-request-id").expect("a number").to_owned(), header(&seen, "link").expect("the bait"));
        assert!(!link.contains(&id) && !seen.body.contains(&id), "{id} {link}");
        assert!(seen_before.insert(id.clone()), "{id} came twice");
    }
}

/// A decoy that only visitors without cookies see tells whoever asks twice what it is.
#[tokio::test]
async fn a_cookie_or_another_browser_changes_nothing() {
    let (app, client) = (serve_app().await, client());
    let node = node(2, DeploymentMode::Inline, app, |_| {}).await;
    for (at, path) in DECOYS.iter().chain(&FILES).enumerate() {
        let ask = || node.get(&client, 30 + at as u8, path);
        let first = send(ask()).await;
        for (name, value) in [("Cookie", "_ga=GA1.1.4711; lang=en"), ("User-Agent", "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36"), ("Accept", "*/*")] {
            let again = send(ask().header(name, value)).await;
            assert_eq!((again.status, shape(&again.body)), (first.status, shape(&first.body)), "{path} with {name}");
        }
    }
}

/// A text without what changes from one minute to the next: the bait links and the clock.
fn shape(text: &str) -> BTreeSet<String> { phrases(text) }

#[tokio::test]
async fn what_the_app_does_not_have_gets_the_answer_of_the_app() {
    let (app, client) = (serve_app().await, client());
    for node in &nodes(DeploymentMode::Inline, app, |_| {}).await[..3] {
        for path in ["/nothing/of/the/kind", "/index.html", "/api/v1/things", "/_internal/verify", "/_internal/audit/x", "/_haldir/check", "/_haldir/admin/bait-snippet"] {
            let own = send(client.get(format!("http://{app}{path}"))).await;
            let seen = send(node.get(&client, 9, path)).await;
            assert_eq!((seen.status, &seen.body), (own.status, &own.body), "{path}");
        }
    }
}

/// Haldir says no without a word of its own.
#[tokio::test]
async fn a_refusal_has_no_text() {
    let (app, client) = (serve_app().await, client());
    for mode in [DeploymentMode::Inline, DeploymentMode::Standalone] {
        let node = node(3, mode, app, |_| {}).await;
        node.drop(7);
        let page = check_path(&node.company);
        for (what, status, request) in [
            ("a banned address", 403, node.get(&client, 7, "/")),
            ("a header that hides others", 400, node.get(&client, 8, "/").header("Connection", "authorization")),
            ("a form without a token", 400, client.post(format!("http://{}{page}", node.site)).header("X-Forwarded-For", "198.51.100.8").body("x=1")),
        ] {
            let seen = send(request).await;
            assert_eq!((seen.status, seen.body.as_str()), (status, ""), "{mode:?}: {what}");
        }
    }
}

/// Who is in the tarpit finds the files that they came for as before. The first request for one has put them there.
#[tokio::test]
async fn a_trapped_visitor_reads_the_same_files() {
    let (app, client) = (serve_app().await, client());
    for mode in [DeploymentMode::Inline, DeploymentMode::Standalone] {
        let node = node(4, mode, app, |_| {}).await;
        for (at, path) in FILES.iter().enumerate() {
            let ask = || node.get(&client, 20 + at as u8, path);
            let (new, trapped) = (send(ask()).await, send(ask()).await);
            assert_eq!((trapped.status, shape(&trapped.body)), (new.status, shape(&new.body)), "{mode:?} {path}");
            assert!(trapped.body.len() > 40 && !trapped.body.contains("<html"), "{mode:?} {path}: {}", trapped.body);
        }
        node.tarpit(40);
        let readme = send(node.get(&client, 40, "/wp-content/plugins/woocommerce/readme.txt")).await.body;
        assert!(readme.starts_with("=== ") && readme.contains("Stable tag: "), "{mode:?}: {readme}");
    }
}

/// Days of the calendar in a text, as days since 1970.
fn days(text: &str) -> Vec<i64> {
    let number = |part: &str| part.parse::<i64>().ok();
    text.as_bytes().windows(10).filter_map(|w| std::str::from_utf8(w).ok()).filter_map(|day| {
        let (year, month, day) = (number(day.get(..4)?)?, number(day.get(5..7)?)?, number(day.get(8..)?).filter(|_| day.as_bytes()[4] == b'-' && day.as_bytes()[7] == b'-')?);
        if !(2000..2100).contains(&year) || !(1..=12).contains(&month) || !(1..=31).contains(&day) { return None; }
        // Days from civil, by Howard Hinnant.
        let year = if month <= 2 { year - 1 } else { year };
        let (era, of_era) = (year / 400, year % 400);
        let of_year = (153 * (month + if month > 2 { -3 } else { 9 }) + 2) / 5 + day - 1;
        Some(era * 146_097 + of_era * 365 + of_era / 4 - of_era / 100 + of_year - 719_468)
    }).collect()
}

#[tokio::test]
async fn nothing_was_written_tomorrow_and_a_log_goes_on() {
    let (app, client) = (serve_app().await, client());
    let today = (now_ms() / 86_400_000) as i64;
    assert_eq!(days("1 2000-03-01 2"), [11_017]);
    for node in &nodes(DeploymentMode::Inline, app, |_| {}).await {
        for (at, path) in DECOYS.iter().chain(&FILES).chain(&["/wp-content/debug.log", "/actuator/logfile"]).enumerate() {
            let body = send(node.get(&client, 60 + at as u8, path)).await.body;
            let days = days(&body);
            assert!(days.iter().all(|day| *day <= today + 1), "{path}: {body}");
            if path.contains("log") && !path.contains("debug.log") { assert!(days.iter().max().is_some_and(|last| today - last < 2), "{path} ended long ago: {body}"); }
        }
    }
}
