//! What whoever tries an exploit, or asks for a file that no site hands out, gets to read.

use std::collections::{BTreeSet, HashSet};

use haldir_core::{
    ALL_EXPLOIT_TRAP_KINDS, CanaryEngine, CanaryKind, Company, ExploitDecoyResponse, ExploitTrapKind, KeyRing, PassiveOnlySanitizer,
    ReaderKeys, Story, render_exploit_decoy,
};

/// 2027-03-01T09:17:42Z.
const NOW_MS: u64 = 1_803_892_662_000;
const ORIGIN: &str = "https://shop.example";
const NODES: u8 = 40;

/// Files with a format of their own.
const FILES: [&str; 34] = [
    "/.env", "/app/.env.production", "/.git/config", "/.git/HEAD", "/.git/logs/HEAD", "/.aws/credentials", "/.aws/config", "/storage/logs/laravel.log",
    "/wp-content/debug.log", "/wp-content/uploads/wc-logs/fatal-errors-2026-12-21.log", "/actuator/logfile", "/api/actuator/logfile", "/error.log",
    "/actuator/env", "/config.yaml", "/config.yml", "/secrets.yaml", "/docker-compose.yml", "/config/database.yml", "/application.yml", "/application.properties",
    "/config.toml", "/web.config", "/rails/info/properties", "/wp-content/plugins/woocommerce/readme.txt", "/.npmrc", "/.htpasswd", "/.ssh/id_rsa",
    "/id_ed25519", "/backup.sql", "/wp-config.php.bak", "/.docker/config.json", "/.svn/entries", "/shell.php",
];

struct Node { company: Company, engine: CanaryEngine, secret: [u8; 32] }

fn node(n: u8) -> Node {
    let secret = [n; 32];
    let (company, mut engine) = (Company::of(&secret), CanaryEngine::new(KeyRing::new(1, [n ^ 0x5A; 32], Vec::new()), Vec::new()));
    engine.set_aws_account(company.account);
    Node { company, engine, secret }
}

impl Node {
    fn keys(&self, visitor: u8) -> ReaderKeys { ReaderKeys::of(&self.engine, &self.secret, [203, 0, 113, visitor].into()) }

    fn at(&self, now_ms: u64, kind: ExploitTrapKind, uri: &str) -> ExploitDecoyResponse {
        render_exploit_decoy(kind, uri, &Story { company: &self.company, keys: &self.keys(1), now_ms, origin: ORIGIN })
    }

    fn file(&self, uri: &str) -> String {
        let decoy = self.at(NOW_MS, ExploitTrapKind::SecretFileProbe, uri);
        let text = decoy.body.as_str().to_owned();
        assert!(text.len() > 2 && text != "{}", "{uri} was refused by the sanitizer");
        text
    }
}

fn holds_a_key(text: &str, keys: &ReaderKeys) -> bool {
    let known = text.contains(&keys.bearer) || text.contains(&keys.api_key);
    known || (text.contains(&keys.aws_key_id) && text.contains(&keys.aws_secret))
}

#[test]
fn every_exploit_and_every_file_gets_an_answer_that_passes_the_sanitizer() {
    for n in 0..NODES {
        let node = node(n);
        for kind in ALL_EXPLOIT_TRAP_KINDS {
            let text = node.at(NOW_MS, kind, "/index.php?x=1").body.as_str().to_owned();
            assert!(text.len() > 40, "{kind:?} on node {n}: {text}");
            assert!(PassiveOnlySanitizer::sanitize(&text, ORIGIN).is_ok());
            assert!(kind == ExploitTrapKind::WebshellProbe || holds_a_key(&text, &node.keys(1)), "{kind:?} on node {n}: {text}");
        }
        for file in FILES { node.file(file); }
    }
}

#[test]
fn files_with_secrets_hold_the_keys_of_the_reader() {
    let without = ["/.git/HEAD", "/.git/logs/HEAD", "/.aws/config", "/config/database.yml", "/.htpasswd", "/.ssh/id_rsa", "/id_ed25519", "/.docker/config.json", "/.svn/entries", "/shell.php"];
    for n in 0..NODES {
        let node = node(n);
        for file in FILES.iter().filter(|file| !without.contains(file)) {
            let text = node.file(file);
            assert!(holds_a_key(&text, &node.keys(1)), "{file} on node {n}: {text}");
            assert!(!holds_a_key(&text, &node.keys(2)), "{file} on node {n} holds a key of somebody else");
        }
    }
}

/// `docker login` hides name and password in base64, and whoever uses them sends exactly that.
#[test]
fn the_login_of_docker_is_known_when_it_is_used() {
    let node = node(3);
    let text = node.file("/.docker/config.json");
    let auth = text.split("\"auth\":\"").nth(1).and_then(|rest| rest.split('"').next()).expect("auth");
    let path = haldir_core::normalize_path("/v2/").expect("path");
    let found = node.engine.scan_http_headers_and_uri(&path, None, &[("Authorization".to_owned(), format!("Basic {auth}"))]).expect("known");
    assert_eq!(found.kind, CanaryKind::BearerToken);
}

#[test]
fn formats_are_those_of_the_programs() {
    for n in 0..NODES {
        let node = node(n);
        let begins = |file: &str, start: &str| assert!(node.file(file).starts_with(start), "{file}: {}", node.file(file));
        begins("/.git/config", "[core]\n\trepositoryformatversion = 0\n");
        begins("/.git/HEAD", "ref: refs/heads/");
        begins("/.git/logs/HEAD", "0000000000000000000000000000000000000000 ");
        begins("/.ssh/id_rsa", "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAABlwAAAAdzc2gtcn\n");
        begins("/id_ed25519", "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW\n");
        begins("/wp-config.php.bak", "<?php\ndefine( 'DB_NAME', '");
        begins("/web.config", "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<configuration>");
        begins("/secrets.yaml", "apiVersion: v1\nkind: Secret\n");
        for file in ["/actuator/env", "/.docker/config.json"] { serde_json::from_str::<serde_json::Value>(&node.file(file)).expect(file); }
        assert!(node.file("/actuator/env").starts_with("{\"activeProfiles\":[\"prod\"],\"defaultProfiles\":[\"default\"],\"propertySources\":"), "in the order of Spring");
        let passwd = node.at(NOW_MS, ExploitTrapKind::PathTraversalLfi, "/view?file=..%2f..%2fetc%2fpasswd").body.as_str().to_owned();
        assert!(passwd.starts_with("root:x:0:0:root:/root:/bin/bash\n") && passwd.lines().all(|line| line.split(':').count() == 7), "{passwd}");
    }
}

/// The parts of a decoy, and different decoys, must not contradict each other.
#[test]
fn decoys_of_a_node_tell_one_story() {
    for n in 0..NODES {
        let node = node(n);
        let company = &node.company;
        let (db, password) = (company.fqdn(&company.db), node.file("/config/database.yml"));
        let password = password.lines().find_map(|line| line.trim().strip_prefix("password: ")).expect("password").to_owned();
        for file in ["/.env", "/application.properties", "/config.toml", "/wp-config.php.bak", "/secrets.yaml"] {
            assert!(node.file(file).contains(&password), "{file}");
        }
        for file in ["/.env", "/application.properties", "/config.toml", "/wp-config.php.bak", "/config.yaml"] { assert!(node.file(file).contains(&db), "{file}"); }
        assert!(node.file("/backup.sql").contains(&company.people[0].login) && node.file("/.htpasswd").contains(&company.people[0].login));
    }
}

#[test]
fn metadata_answers_like_the_service_and_its_credentials_are_valid() {
    let node = node(7);
    let ask = |now_ms: u64, path: &str| node.at(now_ms, ExploitTrapKind::SsrfCloudMetadata, &format!("/fetch?url=http://169.254.169.254/latest/{path}"));
    let role = ask(NOW_MS, "meta-data/iam/security-credentials/").body.as_str().to_owned();
    assert!(role.len() < 60 && !role.contains(['{', '\n']), "{role}");
    assert!(ask(NOW_MS, "meta-data/").body.as_str().starts_with("ami-id\nhostname\niam/\n"));
    let times = |now_ms: u64| {
        let answer = ask(now_ms, &format!("meta-data/iam/security-credentials/{role}"));
        assert_eq!(answer.content_type, "application/json");
        assert!(answer.body.as_str().starts_with("{\"Code\":\"Success\",\"LastUpdated\":\""), "in the order of the service");
        let json: serde_json::Value = serde_json::from_str(answer.body.as_str()).expect("JSON");
        let field = |name: &str| json[name].as_str().expect("time").to_owned();
        (field("LastUpdated"), field("Expiration"))
    };
    for (now_ms, updated, expires) in [
        (NOW_MS, "2027-03-01T09:00:00Z", "2027-03-01T15:00:00Z"),
        // The last second of 2026.
        (1_798_761_599_000, "2026-12-31T23:00:00Z", "2027-01-01T05:00:00Z"),
        // Across the end of a leap February.
        (1_835_479_800_000, "2028-02-29T23:00:00Z", "2028-03-01T05:00:00Z"),
        (0, "1970-01-01T00:00:00Z", "1970-01-01T06:00:00Z"),
    ] {
        assert_eq!(times(now_ms), (updated.to_owned(), expires.to_owned()), "at {now_ms}");
    }
    assert_eq!(times(NOW_MS), times(NOW_MS + 1_000));
    ask(u64::MAX, "");
}

/// A log that ends in the future, or last spring, was made up.
#[test]
fn logs_end_today_and_run_forwards() {
    for n in 0..NODES {
        let node = node(n);
        let text = node.file("/error.log");
        assert_eq!(text.lines().count(), 5, "{text}");
        let laravel = node.file("/storage/logs/laravel.log");
        let times: Vec<&str> = laravel.lines().filter_map(|line| line.strip_prefix('[')?.get(..19)).filter(|time| time.starts_with("20")).collect();
        assert_eq!(times.len(), 5, "{laravel}");
        assert!(times.is_sorted() && times[4] < "2027-03-01 09:17:42" && times[4] > "2027-03-01 08:47:42", "{times:?}");
        assert!(times[0] > "2027-02-28 00:00:00", "{times:?}");
        // The next day the same file has the entries of that day, and seconds later it has not changed.
        let later = |ms: u64| node.at(NOW_MS + ms, ExploitTrapKind::SecretFileProbe, "/storage/logs/laravel.log").body.as_str().to_owned();
        assert_eq!(later(1_000), laravel);
        assert!(["2027-03-02 08:", "2027-03-02 09:"].iter().any(|hour| later(86_400_000).contains(hour)), "{}", later(86_400_000));
    }
}

/// Every date that an answer writes down.
fn dates(text: &str) -> Vec<String> {
    let day = |at: usize| text.get(at..at + 10).filter(|day| day.bytes().enumerate().all(|(n, b)| if n == 4 || n == 7 { b == b'-' } else { b.is_ascii_digit() }));
    (0..text.len()).filter_map(|at| day(at).map(|_| text[at..].chars().take_while(|c| c.is_ascii_digit() || " -:TZ".contains(*c)).collect())).collect()
}

/// Whoever comes back after an hour finds the accounts as old as before. Dates that all moved on with the clock gave the node away.
#[test]
fn accounts_are_made_once_and_the_newest_last() {
    for n in 0..NODES {
        let node = node(n);
        let read = |ms: u64, kind, uri: &str| node.at(NOW_MS + ms, kind, uri).body.as_str().to_owned();
        for (kind, uri) in [(ExploitTrapKind::SecretFileProbe, "/backup.sql"), (ExploitTrapKind::StructuralSqli, "/list?id=1")] {
            let accounts = |ms: u64| {
                let text = read(ms, kind, uri);
                dates(text.split("-- Dump completed").next().expect("text"))
            };
            let first = accounts(0);
            for hours in [1, 24, 24 * 400] { assert_eq!(accounts(hours * 3_600_000), first, "{uri} after {hours} hours"); }
            let made: Vec<&String> = first.iter().take(node.company.people.len()).collect();
            assert!(made.is_sorted(), "a higher number for a newer account: {made:?}");
        }
        let cloned = |ms: u64| read(ms, ExploitTrapKind::SecretFileProbe, "/.git/logs/HEAD").lines().next().expect("line").to_owned();
        assert_eq!(cloned(0), cloned(3_600_000));
        assert_eq!(read(0, ExploitTrapKind::SecretFileProbe, "/rails/info/properties"), read(3_600_000, ExploitTrapKind::SecretFileProbe, "/rails/info/properties"));
    }
}

#[test]
fn a_plugin_has_another_version_on_another_site_and_the_one_before_is_older() {
    let version = |line: &str| -> Vec<u32> { line.trim_matches(['=', ' ']).split('.').map(|part| part.parse().expect("number")).collect() };
    let mut versions = HashSet::new();
    for n in 0..NODES {
        let node = node(n);
        for slug in ["woocommerce", "elementor", "wordfence", "contact-form-7", "wordpress-seo", "own-plugin", "x"] {
            let text = node.file(&format!("/wp-content/plugins/{slug}/readme.txt"));
            let changes: Vec<Vec<u32>> = text.lines().filter(|line| line.starts_with("= ") && line.ends_with(" =")).map(version).collect();
            assert!(changes.len() == 2 && changes[0] > changes[1], "{slug} on node {n}: {text}");
            assert!(text.contains(&format!("Stable tag: {}.{}.{}\n", changes[0][0], changes[0][1], changes[0][2])), "{text}");
            if slug == "woocommerce" { versions.insert(changes[0].clone()); }
        }
        assert!(node.file("/wp-content/plugins/contact-form-7/%72eadme.txt").starts_with("=== Contact Form 7 ===\n"));
    }
    assert!(versions.len() > 10, "{versions:?}");
}

/// Whoever compares two nodes finds no sentence that Haldir made up in both of them.
#[test]
fn no_file_is_the_same_on_two_nodes() {
    for file in FILES.iter().filter(|file| !["/.svn/entries", "/shell.php", "/.aws/config", "/.git/HEAD"].contains(file)) {
        let texts: BTreeSet<String> = (0..NODES).map(|n| node(n).file(file)).collect();
        assert_eq!(texts.len(), usize::from(NODES), "{file}");
    }
}

/// A machine without a battery for its clock starts in 1970.
#[test]
fn a_clock_that_is_wrong_stops_no_answer() {
    for n in 0..NODES {
        for now_ms in [0, 1_000, 90_000_000, 40 * 86_400_000, u64::MAX / 1_000, u64::MAX] {
            for uri in FILES { assert!(!node(n).at(now_ms, ExploitTrapKind::SecretFileProbe, uri).body.as_str().is_empty(), "{uri} at {now_ms}"); }
            for kind in ALL_EXPLOIT_TRAP_KINDS { assert!(!node(n).at(now_ms, kind, "/x?id=1").body.as_str().is_empty(), "{kind:?} at {now_ms}"); }
        }
    }
}
