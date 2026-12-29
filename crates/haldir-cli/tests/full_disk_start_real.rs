//! A start with a full disk, on a real file system without room: the site has to come up, with its bans.
#![cfg(unix)]

mod inline_site;

use std::fs;
use std::time::Duration;

use inline_site::*;

const BANNED: &str = "198.51.100.7";
const VISITOR: &str = "203.0.113.5";

/// A site whose database is on a file system of 2 MiB.
fn site_on_a_small_disk() -> Site {
    let site = Site::new("");
    mount(&["-t", "tmpfs", "-o", "size=2m,mode=0700", "none", site.file("data").to_str().expect("path")]);
    site
}

#[test]
fn a_site_comes_up_with_its_bans_although_the_disk_is_full() {
    if !alone_with_own_mounts("a_site_comes_up_with_its_bans_although_the_disk_is_full") {
        return;
    }
    let site = site_on_a_small_disk();
    let daemon = site.start();
    site.ban("198.51.100.0/24", BANNED);
    daemon.stop();
    let fill = fill(&site.file("data"));
    // Something new that wants to save its canaries.
    let config = site.config("shadow_mode = false") + "[decoy_services]\nenabled = true\nredis_listen_addr = \"127.0.0.1:0\"\n";
    fs::write(site.file("haldir.toml"), config).expect("config");

    let daemon = site.start();
    assert!(site.serves(VISITOR), "{}", site.log());
    assert!(!site.serves(BANNED), "the ban is lost: {}", site.log());
    assert!(site.log().contains("cannot be written"), "{}", site.log());

    // It looks for room every 10 s. There is none yet.
    std::thread::sleep(Duration::from_secs(12));
    let out = site.cli(&["unban", "198.51.100.0/24"]);
    assert!(!out.status.success() && text(&out).contains("database is locked"), "{}", text(&out));
    assert!(site.serves(VISITOR) && !site.serves(BANNED), "{}", site.log());

    // With room again the commands of the operator can use the database, without a restart.
    fs::remove_file(fill).expect("make room");
    site.until("the operator can lift the ban", || site.cli(&["unban", "198.51.100.0/24"]).status.success());
    assert!(site.serves(BANNED));
    site.ban("192.0.2.0/24", "192.0.2.1");
    daemon.stop();
    let _daemon = site.start();
    assert!(site.serves(BANNED) && !site.serves("192.0.2.1"), "{}", site.log());
}

/// A power cut leaves the newest bans in the write-ahead log beside the database.
#[test]
fn bans_that_only_the_write_ahead_log_has_are_there_after_a_crash_with_a_full_disk() {
    if !alone_with_own_mounts("bans_that_only_the_write_ahead_log_has_are_there_after_a_crash_with_a_full_disk") {
        return;
    }
    let site = site_on_a_small_disk();
    let mut daemon = site.start();
    site.ban("198.51.100.0/24", BANNED);
    daemon.signal("-KILL");
    daemon.ended();
    assert!(fs::metadata(site.file("data/haldir.db-wal")).expect("write-ahead log").len() > 0);
    // As after a reboot: this file does not survive one everywhere, and SQLite makes it anew.
    fs::remove_file(site.file("data/haldir.db-shm")).expect("index of the log");
    fill(&site.file("data"));

    let _daemon = site.start();
    assert!(site.serves(VISITOR) && !site.serves(BANNED), "{}", site.log());
}

#[test]
fn a_read_only_disk_does_not_keep_the_site_down() {
    if !alone_with_own_mounts("a_read_only_disk_does_not_keep_the_site_down") {
        return;
    }
    let site = site_on_a_small_disk();
    let daemon = site.start();
    site.ban("198.51.100.0/24", BANNED);
    daemon.stop();
    mount(&["-o", "remount,ro", site.file("data").to_str().expect("path")]);

    let _daemon = site.start();
    assert!(site.serves(VISITOR) && !site.serves(BANNED), "{}", site.log());
}

#[test]
fn a_damaged_or_foreign_database_is_refused_on_a_full_disk_too() {
    if !alone_with_own_mounts("a_damaged_or_foreign_database_is_refused_on_a_full_disk_too") {
        return;
    }
    let site = site_on_a_small_disk();
    site.start().stop();
    let db = site.file("data/haldir.db");
    for damage in ["not a database at all, but long enough to have the header of one".repeat(100), String::new()] {
        fs::write(&db, damage).expect("damage");
        let fill = fill(&site.file("data"));
        let mut daemon = site.launch();
        assert_eq!(daemon.ended(), Some(1), "{}", site.log());
        assert!(site.log().contains("storage error"), "{}", site.log());
        fs::remove_file(fill).expect("room");
    }
}
