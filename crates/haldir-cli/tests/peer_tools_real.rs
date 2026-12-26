//! `haldir peer init-tls`, `pack`, `apply` and `revoke` on real files.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use haldir_cli::peer_apply::{PeerApplyOptions, run_peer_apply};
use haldir_cli::peer_bundle::{PeerEnrollBundle, PeerPackOptions, render_stealth_nftables, run_peer_pack};
use haldir_cli::peer_pki::{
    PeerInitTlsOptions, PeerIssueCertOptions, PeerNodeSpec, parse_node_spec, run_peer_init_tls,
    run_peer_issue_cert,
};
use haldir_cli::{PeerRevokeOptions, run_peer_revoke};
use haldir_core::HaldirConfig;
use sha2::{Digest, Sha256};
use tempfile::TempDir;

const CONFIG: &str = r#"# operator notes stay here
mode = "forward_auth"

[http]
listen_addr = "127.0.0.1:18080"
admin_listen_addr = "127.0.0.1:19090"
check_listen_addr = "127.0.0.1:19091"

[ssh]
enabled = false

[storage]
sqlite_path = "SQLITE"
"#;

fn spec(name: &str) -> PeerNodeSpec {
    PeerNodeSpec { name: name.to_owned(), sans: vec!["127.0.0.1".to_owned()] }
}

fn init_tls(out_dir: &Path, nodes: &[&str], force: bool) -> Result<(), String> {
    run_peer_init_tls(&PeerInitTlsOptions {
        out_dir: out_dir.to_owned(),
        nodes: nodes.iter().map(|n| spec(n)).collect(),
        days: 30,
        generate_secret: true,
        force,
    })
    .map(|_| ())
    .map_err(|err| err.to_string())
}

fn pack(pki: &Path, node: &str, listen: &str, out: &Path) -> Result<(), String> {
    run_peer_pack(&PeerPackOptions {
        pki_dir: pki.to_owned(),
        node_name: node.to_owned(),
        listen_addr: listen.to_owned(),
        peer_urls: vec!["https://203.0.113.20:9092".to_owned()],
        peer_allowed_cidrs: vec!["203.0.113.20/32".to_owned()],
        peer_ml_dsa_pks: Vec::new(),
        output: Some(out.to_owned()),
        as_token: false,
        force: false,
    })
    .map(|_| ())
    .map_err(|err| err.to_string())
}

/// A node directory holding `haldir.toml`, and the options that enrol it from `bundle`.
fn node(dir: &Path, config: &str) -> PathBuf {
    fs::create_dir_all(dir).expect("node dir");
    let path = dir.join("haldir.toml");
    let db = dir.join("data/haldir.db").display().to_string();
    fs::write(&path, config.replace("SQLITE", &db)).expect("write config");
    path
}

fn apply(config_path: &Path, bundle: &Path) -> Result<(), String> {
    run_peer_apply(&PeerApplyOptions {
        bundle_path: Some(bundle.to_owned()),
        token: None,
        config_path: config_path.to_owned(),
        pki_dir: None,
        nft_out: None,
        systemd_dropin_out: None,
    })
    .map(|_| ())
    .map_err(|err| err.to_string())
}

/// Every file below `dir` with the hash of its content.
fn files(dir: &Path) -> BTreeMap<PathBuf, String> {
    let mut out = BTreeMap::new();
    for entry in fs::read_dir(dir).expect("read dir") {
        let path = entry.expect("entry").path();
        if path.is_dir() {
            out.extend(files(&path));
        } else {
            let hash = Sha256::digest(fs::read(&path).expect("read file"));
            out.insert(path, hash.iter().map(|b| format!("{b:02x}")).collect());
        }
    }
    out
}

fn config(path: &Path) -> HaldirConfig {
    HaldirConfig::from_toml(&fs::read_to_string(path).expect("read config")).expect("valid config")
}

/// Keys and certificates were replaced before the new configuration was checked, so a refused
/// bundle left the node with another mesh's keys at its next restart.
#[test]
fn a_refused_bundle_changes_nothing_on_an_enrolled_node() {
    let dir = TempDir::new().expect("tempdir");
    for pki in ["pki-1", "pki-2"] {
        init_tls(&dir.path().join(pki), &["node-b"], false).expect("init-tls");
    }
    let good = dir.path().join("good.json");
    pack(&dir.path().join("pki-1"), "node-b", "127.0.0.1:19092", &good).expect("pack");
    let clashing = dir.path().join("clashing.json");
    pack(&dir.path().join("pki-2"), "node-b", "127.0.0.1:19091", &clashing).expect("pack");

    let home = dir.path().join("node");
    let cfg = node(&home, CONFIG);
    apply(&cfg, &good).expect("first enrolment");
    let enrolled = files(&home);
    assert!(enrolled.len() >= 5, "config, HMAC key, CA, node certificate and key: {:?}", enrolled.keys());

    let err = apply(&cfg, &clashing).expect_err("the peer listener cannot share the check port");
    assert!(err.contains("failed validation"), "{err}");
    assert_eq!(files(&home), enrolled);

    // Nor may a node that was never enrolled be left with half of it.
    let fresh = dir.path().join("fresh");
    let cfg = node(&fresh, CONFIG);
    apply(&cfg, &clashing).expect_err("refused");
    assert_eq!(files(&fresh).into_keys().collect::<Vec<_>>(), [cfg]);
}

#[cfg(unix)]
#[test]
fn a_target_that_cannot_be_written_is_found_before_the_keys_change() {
    let dir = TempDir::new().expect("tempdir");
    init_tls(&dir.path().join("pki"), &["node-b"], false).expect("init-tls");
    let bundle = dir.path().join("bundle.json");
    pack(&dir.path().join("pki"), "node-b", "127.0.0.1:19092", &bundle).expect("pack");
    let real = node(&dir.path().join("real"), CONFIG);
    let home = dir.path().join("node");
    fs::create_dir_all(&home).expect("mkdir");
    let link = home.join("haldir.toml");
    std::os::unix::fs::symlink(&real, &link).expect("symlink");

    let err = apply(&link, &bundle).expect_err("the config is a symlink");
    assert!(err.contains("symlink"), "{err}");
    assert_eq!(files(&home).len(), 1, "{:?}", files(&home).keys());
    assert_eq!(files(&dir.path().join("real")).len(), 1);
}

/// `--nft-out /etc/nftables.d` names a directory. That was only noticed at the last file, after the
/// keys and the configuration had been replaced.
#[test]
fn an_output_path_that_cannot_be_a_file_is_found_before_the_keys_change() {
    let dir = TempDir::new().expect("tempdir");
    for pki in ["pki-1", "pki-2"] {
        init_tls(&dir.path().join(pki), &["node-b"], false).expect("init-tls");
        pack(&dir.path().join(pki), "node-b", "127.0.0.1:19092", &dir.path().join(format!("{pki}.json"))).expect("pack");
    }
    let home = dir.path().join("node");
    let cfg = node(&home, CONFIG);
    apply(&cfg, &dir.path().join("pki-1.json")).expect("first enrolment");
    let enrolled = files(&home);

    let rules = dir.path().join("nftables.d");
    fs::create_dir(&rules).expect("mkdir");
    for nft_out in [rules, cfg.join("below-a-file.nft")] {
        let shown = nft_out.display().to_string();
        run_peer_apply(&PeerApplyOptions {
            bundle_path: Some(dir.path().join("pki-2.json")),
            token: None,
            config_path: cfg.clone(),
            pki_dir: None,
            nft_out: Some(nft_out),
            systemd_dropin_out: None,
        })
        .expect_err(&shown);
        assert_eq!(files(&home), enrolled, "{shown}");
    }
}

/// The daemon accepts comments and spaces around a table name; the patcher has to as well.
#[test]
fn a_config_with_commented_table_headers_can_be_enrolled() {
    let dir = TempDir::new().expect("tempdir");
    init_tls(&dir.path().join("pki"), &["node-b"], false).expect("init-tls");
    let bundle = dir.path().join("bundle.json");
    pack(&dir.path().join("pki"), "node-b", "127.0.0.1:19092", &bundle).expect("pack");
    let variants = [
        ("[http]", "[http] # data plane"),
        ("[http]", "[ http ]"),
        ("[http]", "[\"http\"]"),
        ("[ssh]", "[ssh] # honeypot [off]"),
    ];
    for (idx, (from, to)) in variants.into_iter().enumerate() {
        let path = node(&dir.path().join(format!("node-{idx}")), &CONFIG.replace(from, to));
        config(&path);
        apply(&path, &bundle).unwrap_or_else(|err| panic!("{to}: {err}"));
        let cfg = config(&path);
        assert_eq!(cfg.http.peer_listen_addr.as_deref(), Some("127.0.0.1:19092"), "{to}");
        assert_eq!(cfg.enforce.peer_urls, ["https://203.0.113.20:9092"], "{to}");
        let text = fs::read_to_string(&path).expect("read");
        assert!(text.contains(to) && text.contains("# operator notes stay here"), "{text}");
    }
}

/// `peer-ca.key` signs every certificate of the mesh, and `haldir-peer.key` is its shared secret:
/// a node with one of these names is given the other file instead of its own.
#[test]
fn the_file_names_of_the_mesh_ca_and_secret_are_not_node_names() {
    let dir = TempDir::new().expect("tempdir");
    let pki = dir.path().join("pki");
    init_tls(&pki, &["node-b"], false).expect("init-tls");
    let before = files(&pki);
    for name in ["peer-ca", "Peer-CA", "haldir-peer", " peer-ca "] {
        let out = dir.path().join("leak.json");
        let err = pack(&pki, name, "127.0.0.1:19092", &out).expect_err(name);
        assert!(err.contains("reserved"), "{name}: {err}");
        assert!(!out.exists(), "{name}");
        assert!(parse_node_spec(&format!("{name}=127.0.0.1")).is_err(), "{name}");

        let fresh = dir.path().join("fresh");
        init_tls(&fresh, &["node-a", name], false).expect_err(name);
        assert!(!fresh.exists(), "{name}: a partial PKI was left behind");
        init_tls(&pki, &[name], true).expect_err(name);
        run_peer_issue_cert(&PeerIssueCertOptions {
            ca_cert_path: pki.join("peer-ca.crt"),
            ca_key_path: pki.join("peer-ca.key"),
            name: name.to_owned(),
            sans: vec!["127.0.0.1".to_owned()],
            out_dir: pki.clone(),
            days: 30,
            force: true,
        })
        .expect_err(name);
        assert_eq!(files(&pki), before, "{name}");
    }

    // A bundle made by hand, or by an older version, is refused on the receiving side too.
    let good = dir.path().join("good.json");
    pack(&pki, "node-b", "127.0.0.1:19092", &good).expect("pack");
    let good: PeerEnrollBundle = serde_json::from_slice(&fs::read(&good).expect("read")).expect("bundle");
    let renamed = PeerEnrollBundle { node_name: "peer-ca".to_owned(), ..good.clone() };
    let with_ca = PeerEnrollBundle { node_cert_pem: good.ca_cert_pem.clone(), ..good };
    for (idx, bad) in [renamed, with_ca].into_iter().enumerate() {
        let bundle = dir.path().join(format!("bad-{idx}.json"));
        fs::write(&bundle, serde_json::to_vec(&bad).expect("json")).expect("write");
        let cfg = node(&dir.path().join(format!("victim-{idx}")), CONFIG);
        apply(&cfg, &bundle).expect_err("refused");
    }
}

const PEERS: &str = r#"
[http]
peer_listen_addr = "0.0.0.0:9092"
peer_allowed_cidrs = ["203.0.113.2/32"]

[enforce]
peer_secret_env = "HALDIR_PEER_SECRET"
peer_urls = [
  "https://203.0.113.2:9092/_haldir/ingest/peer-sync",
  "https://203.0.113.20:9092",
  "https://203.0.113.21:9092",
]
"#;

fn revoke(path: &Path, serial: Option<&str>, cidrs: &[&str], urls: &[&str]) -> Result<(), String> {
    run_peer_revoke(&PeerRevokeOptions {
        config_path: path.to_owned(),
        cert_path: None,
        serial: serial.map(str::to_owned),
        node_id: None,
        remove_cidrs: cidrs.iter().map(|s| (*s).to_owned()).collect(),
        remove_urls: urls.iter().map(|s| (*s).to_owned()).collect(),
    })
    .map(|_| ())
    .map_err(|err| err.to_string())
}

#[test]
fn removing_a_peer_url_leaves_the_peers_whose_address_begins_the_same() {
    let dir = TempDir::new().expect("tempdir");
    let path = dir.path().join("haldir.toml");
    let others = ["https://203.0.113.20:9092", "https://203.0.113.21:9092"];
    for url in [
        "https://203.0.113.2", "https://203.0.113.2/", "https://203.0.113.2:9092",
        "https://203.0.113.2:9092/_haldir/ingest/peer-sync",
    ] {
        fs::write(&path, PEERS).expect("write");
        revoke(&path, None, &[], &[url]).expect("revoke");
        assert_eq!(config(&path).enforce.peer_urls, others, "{url}");
    }
    for url in ["", "  ", "203.0.113.2", "https://", "ftp://203.0.113.2"] {
        fs::write(&path, PEERS).expect("write");
        revoke(&path, Some("0A0B"), &[], &[url]).expect_err(url);
        assert_eq!(fs::read_to_string(&path).expect("read"), PEERS, "{url:?}");
    }
    // A name or port cut short is another peer, or none.
    fs::write(&path, PEERS).expect("write");
    revoke(&path, None, &[], &["https://203.0.113.2:909"]).expect("nothing to remove");
    assert_eq!(config(&path).enforce.peer_urls.len(), 3);
}

/// An empty `peer_allowed_cidrs` means every source, so removing the last peer opened the listener.
#[test]
fn removing_the_last_peer_network_does_not_open_the_listener_to_everyone() {
    let dir = TempDir::new().expect("tempdir");
    let path = dir.path().join("haldir.toml");
    fs::write(&path, PEERS).expect("write");
    revoke(&path, Some("0A0B"), &["203.0.113.2/32"], &[]).expect("revoke");
    let http = config(&path).http;
    assert_eq!(http.peer_tls_revoked_serials, ["A0B"]);
    let allowed = |ip: &str| {
        let ip = ip.parse::<std::net::IpAddr>().expect("ip");
        http.peer_allowed_cidrs.iter().any(|net| net.contains(&ip))
    };
    assert!(!http.peer_allowed_cidrs.is_empty(), "an empty list lets everyone in");
    assert!(!allowed("203.0.113.2") && !allowed("8.8.8.8") && !allowed("2001:db8::1"));
    assert!(allowed("127.0.0.1") && allowed("::1"));

    // With other peers left, or no list to begin with, nothing is added.
    let two = PEERS.replace("[\"203.0.113.2/32\"]", "[\"203.0.113.2/32\", \"203.0.113.20/32\"]");
    let open = PEERS.replace("[\"203.0.113.2/32\"]", "[]");
    for (text, expected) in [(two, vec!["203.0.113.20/32"]), (open, vec![])] {
        fs::write(&path, text).expect("write");
        revoke(&path, None, &["203.0.113.2/32"], &[]).expect("revoke");
        let left: Vec<_> = config(&path).http.peer_allowed_cidrs.iter().map(ToString::to_string).collect();
        assert_eq!(left, expected);
    }
}

/// A network in IPv4-mapped form admits the IPv4 peers it names, so whatever takes a peer off the
/// list, or lets it through the firewall, has to read it that way too.
#[test]
fn a_network_in_ipv4_mapped_form_is_treated_as_the_ipv4_network_it_names() {
    let dir = TempDir::new().expect("tempdir");
    let path = dir.path().join("haldir.toml");
    for (listed, removed) in [
        ("::ffff:203.0.113.2/128", "203.0.113.2/32"), ("203.0.113.2/32", "::ffff:203.0.113.2/128"),
        ("::ffff:203.0.113.9/120", "203.0.113.0/24"),
    ] {
        let list = format!("[\"{listed}\", \"203.0.113.20/32\"]");
        fs::write(&path, PEERS.replace("[\"203.0.113.2/32\"]", &list)).expect("write");
        revoke(&path, None, &[removed], &[]).expect("revoke");
        let left: Vec<_> = config(&path).http.peer_allowed_cidrs.iter().map(ToString::to_string).collect();
        assert_eq!(left, ["203.0.113.20/32"], "{removed} removes {listed}");
    }

    init_tls(&dir.path().join("pki"), &["node-b"], false).expect("init-tls");
    let packed = dir.path().join("bundle.json");
    pack(&dir.path().join("pki"), "node-b", "127.0.0.1:19092", &packed).expect("pack");
    let bundle: PeerEnrollBundle = serde_json::from_slice(&fs::read(&packed).expect("read")).expect("bundle");
    let mapped = PeerEnrollBundle { peer_allowed_cidrs: vec!["::ffff:203.0.113.20/128".to_owned()], ..bundle };
    let rules = render_stealth_nftables(&mapped).expect("rules");
    assert!(rules.contains("ip saddr { 127.0.0.1/32, 203.0.113.20/32 } accept"), "{rules}");
    assert!(rules.contains("ip6 saddr { ::1/128 } accept"), "{rules}");
}
