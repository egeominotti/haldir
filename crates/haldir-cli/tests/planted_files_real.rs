#![deny(unsafe_code)]
//! The files that `haldir canary plant` writes, on several nodes.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use haldir_cli::{load_keyring_for_config, plant_canaries, run_init};
use haldir_core::{CanaryEngine, CanaryId, CanaryKind, Company, HaldirConfig, KeyRing, RegisteredCanary};
use haldir_storage::SqliteStore;
use tempfile::TempDir;

struct Node { dir: TempDir, cfg: HaldirConfig, cfg_path: PathBuf, company: Company, keyring: KeyRing }

impl Node {
    fn new() -> Self {
        let dir = TempDir::new().expect("tempdir");
        let cfg_path = dir.path().join("haldir.toml");
        run_init(&cfg_path, &dir.path().join("data"), false).expect("init");
        let cfg = HaldirConfig::from_toml(&std::fs::read_to_string(&cfg_path).expect("read")).expect("parse");
        let (keyring, node_secret) = load_keyring_for_config(&cfg).expect("keyring");
        Self { dir, cfg, cfg_path, company: Company::of(&node_secret), keyring }
    }

    /// The text of the three files.
    fn plant(&self, force: bool) -> [String; 3] {
        let out = plant_canaries(&self.cfg_path, &self.cfg, &self.dir.path().join("backup"), None, force).expect("plant");
        let files: Vec<String> = out.files_written.iter().map(|file| std::fs::read_to_string(file).expect("file")).collect();
        files.try_into().expect("three files")
    }

    fn store(&self) -> SqliteStore { SqliteStore::open(Path::new(&self.cfg.storage.sqlite_path)).expect("database") }

    fn saved(&self) -> Vec<RegisteredCanary> {
        let store = self.store();
        let saved = store.load_active_canaries().expect("canaries");
        store.close().expect("close");
        saved
    }

    /// The names that this node made up, longest first.
    fn names(&self) -> Vec<String> {
        let c = &self.company;
        let mut names = vec![c.fqdn(&c.db), c.fqdn(&c.cache), c.app.name.clone(), c.database.clone(), c.db_user.clone(), c.region.to_owned(), c.people[0].login.clone(), c.bucket.clone(), c.service.to_uppercase(), c.service.to_owned()];
        names.sort_by_key(|name| std::cmp::Reverse(name.len()));
        names
    }
}

fn aws_key(env: &str) -> &str {
    env.lines().find_map(|line| line.strip_prefix("AWS_ACCESS_KEY_ID=")).expect("an AWS key")
}

#[test]
fn planted_files_speak_of_the_company_of_the_node() {
    let nodes: Vec<Node> = (0..6).map(|_| Node::new()).collect();
    let mut lines: BTreeMap<String, usize> = BTreeMap::new();
    for node in &nodes {
        let [env, yml, key] = node.plant(false);
        let c = &node.company;
        for part in [format!("host: {}\n", c.fqdn(&c.db)), format!("database: {}\n", c.database), format!("username: {}\n", c.db_user), format!("@{}:6379", c.fqdn(&c.cache))] {
            assert!(yml.contains(&part), "{part} is not in {yml}");
        }
        assert!(env.contains(&format!("AWS_REGION={}\n", c.region)), "{env}");
        assert_eq!(key.trim_end().rsplit(' ').next(), Some(format!("{}@{}", c.people[0].login, c.app.name).as_str()));

        // The account in the key is the one that the other decoys name, so the key is known without a list.
        let mut engine = CanaryEngine::new(node.keyring.clone(), Vec::new());
        let sigv4 = format!("AWS4-HMAC-SHA256 Credential={}/20261230/{}/s3/aws4_request", aws_key(&env), c.region);
        assert!(engine.scan_http_headers_and_uri_iter("/", None, [("authorization", sigv4.as_str())]).is_none());
        engine.set_aws_account(c.account);
        let found = engine.scan_http_headers_and_uri_iter("/", None, [("authorization", sigv4.as_str())]).expect("a key of the account");
        assert!(node.saved().iter().any(|saved| saved.id == found.canary_id && saved.kind == CanaryKind::AwsAccessKey));

        let mut text = [env, yml, key].join("");
        for name in node.names() { text = text.replace(&name, "*"); }
        for line in text.lines().filter(|line| line.contains(['*', '#', '@'])) { *lines.entry(line.to_owned()).or_default() += 1; }
    }
    // What is left after the names is the form of the file, and nothing that somebody could look for.
    for old in ["prod-db-01", "redis-prod-01", "prod-app-01", "billing_prod", "billing_svc", "Production environment backup", "us-east-1"] {
        assert!(!lines.keys().any(|line| line.contains(old)), "{old} in {lines:?}");
    }
}

#[test]
fn files_that_were_planted_before_stay_valid() {
    let node = Node::new();
    // As versions up to 0.3.18 made the key: its id says nothing about an account.
    let mut old = CanaryEngine::new(node.keyring.clone(), Vec::new()).mint_aws_keypair(CanaryId([0x51; 8]));
    old.created_at_ms = 1;
    let store = node.store();
    store.save_canary(&old).expect("save");
    store.close().expect("close");

    let [first, ..] = node.plant(false);
    let [again, ..] = node.plant(true);
    assert_eq!(aws_key(&first), aws_key(&again), "the same directory has the same key");
    let mut engine = CanaryEngine::new(node.keyring.clone(), node.saved());
    engine.set_aws_account(node.company.account);
    for key in [old.token.as_str(), aws_key(&first)] {
        let sigv4 = format!("AWS4-HMAC-SHA256 Credential={key}/20261230/us-east-1/s3/aws4_request");
        assert!(engine.scan_http_headers_and_uri_iter("/", None, [("authorization", sigv4.as_str())]).is_some(), "{key}");
    }
}
