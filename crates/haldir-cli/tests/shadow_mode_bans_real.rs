//! Shadow mode with bans in force, through the real daemon in front of a real site.
#![cfg(unix)]

mod inline_site;

use inline_site::*;

const BANNED: &str = "198.51.100.7";
const VISITOR: &str = "203.0.113.5";
const EVERYBODY: &str = "allowlist_cidrs = [\"0.0.0.0/0\", \"::/0\"]";

/// Shadow mode bans nobody new, and the bans in force go on. An operator who turns it on to let a
/// visitor in has to learn that, and what does let everybody in. No ban may be lost by it.
#[test]
fn shadow_mode_names_the_bans_that_go_on_and_an_allowlist_for_everybody_suspends_them() {
    let site = Site::new("");
    let daemon = site.start();
    site.ban("198.51.100.0/24", BANNED);
    let doctor = || text(&site.cli(&["doctor"]));
    let named = |said: &str| said.contains("bans in force go on") && said.contains("0.0.0.0/0");
    assert!(!named(&site.log()) && !named(&doctor()), "{}\n{}", site.log(), doctor());

    site.configure("shadow_mode = true");
    site.reload(&daemon);
    assert!(site.serves(VISITOR) && !site.serves(BANNED), "{}", site.log());
    assert!(named(&site.log()), "{}", site.log());
    assert!(named(&doctor()), "{}", doctor());
    daemon.stop();
    let daemon = site.start();
    assert!(!site.serves(BANNED) && named(&site.log()), "{}", site.log());

    for policy in ["shadow_mode = true", "shadow_mode = false"] {
        site.configure(&format!("{policy}\n{EVERYBODY}"));
        site.reload(&daemon);
        assert!(site.serves(BANNED) && site.serves(VISITOR), "{}", site.log());
    }
    daemon.stop();
    let daemon = site.start();
    assert!(site.serves(BANNED), "after a restart: {}", site.log());

    site.configure("shadow_mode = false");
    site.reload(&daemon);
    assert!(!site.serves(BANNED) && site.serves(VISITOR), "the ban is lost: {}", site.log());
}

#[test]
fn shadow_mode_without_bans_says_nothing_about_them() {
    let site = Site::new("");
    site.configure("shadow_mode = true");
    let daemon = site.start();
    site.reload(&daemon);
    assert!(!site.log().contains("bans in force go on"), "{}", site.log());
}
