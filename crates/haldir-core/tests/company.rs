//! The invented company of a node: always the same on one node, and never the same on two.

use std::collections::BTreeSet;

use haldir_core::{Company, Moment, PassiveOnlySanitizer};

const NOW_MS: u64 = 1_798_626_485_000; // 2026-12-30T10:28:05Z

fn nodes() -> Vec<Company> {
    (0..64u8).map(|n| Company::of(&[n; 32])).collect()
}

#[test]
fn a_node_tells_the_same_story_every_time() {
    let (first, again) = (Company::of(&[7; 32]), Company::of(&[7; 32]));
    assert_eq!(format!("{first:?}"), format!("{again:?}"));
    assert_eq!(first.choose("greeting", ["a", "b", "c"]), again.choose("greeting", ["a", "b", "c"]));
    assert_eq!(first.hex("build", 12), again.hex("build", 12));
}

#[test]
fn two_nodes_have_hardly_anything_in_common() {
    let nodes = nodes();
    let distinct = |of: &dyn Fn(&Company) -> String| nodes.iter().map(of).collect::<BTreeSet<_>>().len();
    for (what, least, found) in [
        ("name", 60, distinct(&|c| c.name.clone())),
        ("account", 64, distinct(&|c| c.account.to_string())),
        ("database host", 60, distinct(&|c| c.fqdn(&c.db))),
        ("address of the database", 60, distinct(&|c| c.db.address.to_string())),
        ("first person", 60, distinct(&|c| c.people[0].full_name())),
        ("bucket", 60, distinct(&|c| c.bucket.clone())),
        ("service", 5, distinct(&|c| c.service.to_owned())),
        ("way to name hosts", 5, distinct(&|c| c.db.name.replace(|ch: char| ch.is_ascii_digit(), "").replace(c.name.get(..3).unwrap(), "?"))),
    ] {
        assert!(found >= least, "{what}: only {found} different ones on {} nodes", nodes.len());
    }
}

#[test]
fn nothing_points_at_a_real_company_or_a_public_address() {
    for company in nodes() {
        assert!((100_000_000_000..1_000_000_000_000).contains(&company.account), "{}", company.account);
        let hosts = [&company.app, &company.db, &company.cache, &company.vault, &company.cluster];
        let addresses: BTreeSet<_> = hosts.iter().map(|host| host.address).collect();
        let names: BTreeSet<_> = hosts.iter().map(|host| &host.name).collect();
        assert_eq!((addresses.len(), names.len()), (5, 5), "{company:?}");
        for host in hosts {
            assert!(host.address.is_private(), "{host:?}");
            assert!(host.name.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'), "{host:?}");
        }
        let last = company.zone.rsplit('.').next().unwrap();
        assert!(["internal", "lan", "corp", "intra"].contains(&last), "{}", company.zone);
        let logins: BTreeSet<_> = company.people.iter().map(|person| &person.login).collect();
        assert_eq!(logins.len(), company.people.len(), "{company:?}");
    }
}

#[test]
fn whatever_a_decoy_says_about_the_company_may_be_served() {
    for company in nodes() {
        let text = format!(
            "{company:?}\nDB_HOST={}\npostgres://{}@{}:5432/{}\nredis://{}:6379/0\n{}\n",
            company.db.address, company.db_user, company.fqdn(&company.db), company.database,
            company.cache.address, company.people.iter().map(|p| company.mail(p)).collect::<Vec<_>>().join(" "),
        );
        assert!(PassiveOnlySanitizer::sanitize(&text, "https://shop.example").is_ok(), "{text}");
    }
}

#[test]
fn choices_are_spread_evenly_and_numbers_stay_in_range() {
    let nodes: Vec<Company> = (0..=255u8).map(|n| Company::of(&[n; 32])).collect();
    for wanted in ["a", "b", "c", "d"] {
        let found = nodes.iter().filter(|c| c.choose("title", ["a", "b", "c", "d"]) == wanted).count();
        assert!((32..=96).contains(&found), "{wanted}: {found} of 256");
    }
    assert!(nodes.iter().all(|c| (3..9).contains(&c.number("replicas", 3, 9))));
    assert_eq!(nodes[0].number("nothing to choose", 5, 5), 5);
    assert_eq!(nodes[0].hex("long", 100).len(), 100);
}

#[test]
fn dates_follow_the_clock_and_lie_in_the_past() {
    let company = Company::of(&[9; 32]);
    let at = company.earlier("login", NOW_MS, 86_400);
    assert!(at.secs() < NOW_MS / 1_000 && at.secs() + 86_400 + 3_600 > NOW_MS / 1_000, "{}", at.iso());
    assert_eq!(at, company.earlier("login", NOW_MS + 60_000, 86_400), "a minute later it is still the same");
    assert!(company.earlier("login", NOW_MS + 7_200_000, 86_400) > at, "two hours later it has moved on");
}

#[test]
fn a_moment_is_written_as_each_program_writes_it() {
    let at = Moment::at(NOW_MS / 1_000);
    assert_eq!(at.iso(), "2026-12-30T10:28:05Z");
    assert_eq!(at.sql(), "2026-12-30 10:28:05");
    assert_eq!(at.php(), "30-Dec-2026 10:28:05");
    assert_eq!(at.syslog(), "Dec 30 10:28:05");
    assert_eq!(at.http(), "Wed, 30 Dec 2026 10:28:05 GMT");
    assert_eq!(Moment::at(0).http(), "Thu, 01 Jan 1970 00:00:00 GMT");
    assert_eq!(Moment::at(951_782_400).iso(), "2000-02-29T00:00:00Z");
    assert_eq!(Moment::at(1_609_459_199).syslog(), "Dec 31 23:59:59");
    assert_eq!(Moment::at(1_767_225_600).syslog(), "Jan  1 00:00:00");
}
