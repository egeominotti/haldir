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

#[cfg(unix)]
fn haldir(args: &[&str]) -> std::process::Command {
    let mut cmd = std::process::Command::new(env!("CARGO_BIN_EXE_haldir"));
    cmd.args(args);
    cmd
}

#[cfg(unix)]
fn owner(path: &Path) -> u32 {
    use std::os::unix::fs::MetadataExt as _;
    fs::metadata(path).unwrap_or_else(|err| panic!("{}: {err}", path.display())).uid()
}

/// `sudo haldir peer apply` left new keys to root, and the daemon, which runs as another user, could
/// not start any more. Only root can give files away, so this test does nothing for anybody else.
#[cfg(unix)]
#[test]
fn the_service_user_can_read_the_keys_that_root_installs() {
    use std::os::unix::fs::{PermissionsExt as _, chown};
    const SERVICE: u32 = 65534;
    let dir = TempDir::new().expect("tempdir");
    if owner(dir.path()) != 0 {
        eprintln!("not root: nothing tested");
        return;
    }
    init_tls(&dir.path().join("pki"), &["node-b"], false).expect("init-tls");
    let bundle = dir.path().join("bundle.json");
    pack(&dir.path().join("pki"), "node-b", "127.0.0.1:19092", &bundle).expect("pack");
    let home = dir.path().join("node");
    let cfg = node(&home, CONFIG);
    let data = home.join("data");
    fs::create_dir(&data).expect("mkdir");
    chown(&data, Some(SERVICE), Some(SERVICE)).expect("chown");
    let keys = [data.join("haldir-peer.key"), home.join("peer-pki/node-b.key")];
    let cfg_arg = cfg.display().to_string();
    let enrol = format!(
        "umask 077; exec {} peer apply --bundle {} --config {cfg_arg}",
        env!("CARGO_BIN_EXE_haldir"),
        bundle.display()
    );
    for round in ["new keys", "keys that an older version left to root"] {
        let out = std::process::Command::new("sh").args(["-c", &enrol]).output().expect("apply");
        assert!(out.status.success(), "{round}: {}", String::from_utf8_lossy(&out.stderr));
        for key in &keys {
            assert_eq!(owner(key), SERVICE, "{round}: {}", key.display());
            assert_eq!(fs::metadata(key).expect("key").permissions().mode() & 0o777, 0o600, "{round}");
        }
        assert_eq!(owner(&cfg), 0, "the configuration keeps its owner");
        let pki_mode = fs::metadata(home.join("peer-pki")).expect("pki").permissions().mode() & 0o777;
        assert_eq!(pki_mode, 0o755, "the service has to get at its key and certificates");
        for key in &keys {
            chown(key, Some(0), Some(0)).expect("chown");
        }
    }
    let doctor = haldir(&["doctor", "--config", &cfg_arg]).output().expect("doctor");
    let text = String::from_utf8_lossy(&doctor.stdout).into_owned();
    let line = text.lines().find(|line| line.contains("svc_perms")).unwrap_or_else(|| panic!("{text}"));
    assert!(line.contains("haldir-peer.key") && line.contains("node-b.key"), "{line}");
    assert!(!doctor.status.success(), "{text}");
}

/// The new certificate was in place when the next file could not be written: with the old key it is
/// useless, and the node could not join the mesh after its next restart.
#[cfg(unix)]
#[test]
fn a_write_that_fails_in_the_middle_leaves_an_enrolled_node_as_it_was() {
    use std::os::unix::fs::PermissionsExt as _;
    let dir = TempDir::new().expect("tempdir");
    if owner(dir.path()) == 0 {
        eprintln!("root may write everywhere: nothing tested");
        return;
    }
    for pki in ["pki-1", "pki-2"] {
        init_tls(&dir.path().join(pki), &["node-b"], false).expect("init-tls");
        pack(&dir.path().join(pki), "node-b", "127.0.0.1:19092", &dir.path().join(format!("{pki}.json"))).expect("pack");
    }
    let home = dir.path().join("node");
    let cfg = node(&home, CONFIG);
    apply(&cfg, &dir.path().join("pki-1.json")).expect("first enrolment");
    let enrolled = files(&home);
    let data = home.join("data");
    fs::set_permissions(&data, fs::Permissions::from_mode(0o555)).expect("chmod");
    let result = apply(&cfg, &dir.path().join("pki-2.json"));
    fs::set_permissions(&data, fs::Permissions::from_mode(0o755)).expect("chmod");
    result.expect_err("the shared key cannot be written");
    assert_eq!(files(&home), enrolled);
}

#[test]
fn a_revoke_keeps_the_comments_of_the_operator() {
    let dir = TempDir::new().expect("tempdir");
    let path = dir.path().join("haldir.toml");
    let text = format!("# 203.0.113.2 is the payment provider, never block it\n{PEERS}# the end\n");
    fs::write(&path, &text).expect("write");
    revoke(&path, Some("0a1b2c"), &[], &[]).expect("revoke");
    let revoked = text.replace(
        "peer_allowed_cidrs = [\"203.0.113.2/32\"]\n",
        "peer_allowed_cidrs = [\"203.0.113.2/32\"]\npeer_tls_revoked_serials = [\"A1B2C\"]\n",
    );
    assert_eq!(fs::read_to_string(&path).expect("read"), revoked);
    assert_eq!(files(dir.path()).len(), 1, "no copy is needed when nothing is lost");

    // Once more changes nothing, and other lists change where they are.
    revoke(&path, Some("0a1b2c"), &[], &[]).expect("revoke");
    assert_eq!(fs::read_to_string(&path).expect("read"), revoked);
    revoke(&path, None, &["203.0.113.2/32"], &["https://203.0.113.2"]).expect("revoke");
    let text = fs::read_to_string(&path).expect("read");
    assert!(text.starts_with("# 203.0.113.2 is the payment") && text.ends_with("# the end\n"), "{text}");
    assert_eq!(config(&path).enforce.peer_urls, ["https://203.0.113.20:9092", "https://203.0.113.21:9092"]);

    // A file without the table that is changed gets that table only.
    fs::write(&path, "# note\n[enforce]\npeer_urls = [\"https://203.0.113.2\", \"https://203.0.113.3\"]\npeer_secret_env = \"S\"\n").expect("write");
    revoke(&path, None, &[], &["https://203.0.113.2"]).expect("revoke");
    assert_eq!(
        fs::read_to_string(&path).expect("read"),
        "# note\n[enforce]\npeer_urls = [\"https://203.0.113.3\"]\npeer_secret_env = \"S\"\n"
    );
}

/// Comments inside a list that is changed, or in a layout that cannot be edited in place, cannot be
/// kept. The revocation has to succeed all the same, and the old text must not be gone.
#[test]
fn a_revoke_that_cannot_keep_a_comment_keeps_a_copy() {
    let dir = TempDir::new().expect("tempdir");
    let commented = PEERS.replace("  \"https://203.0.113.20:9092\",", "  \"https://203.0.113.20:9092\", # the second shop");
    let dotted = "# note\nhttp.peer_listen_addr = \"0.0.0.0:9092\"\nenforce.peer_urls = [\"https://203.0.113.2\"]\nenforce.peer_secret_env = \"S\"\n";
    for (idx, text) in [commented.as_str(), dotted].into_iter().enumerate() {
        let home = dir.path().join(idx.to_string());
        fs::create_dir(&home).expect("mkdir");
        let path = home.join("haldir.toml");
        fs::write(&path, text).expect("write");
        let out = run_peer_revoke(&PeerRevokeOptions {
            config_path: path.clone(),
            cert_path: None,
            serial: Some("0a1b2c".to_owned()),
            node_id: None,
            remove_cidrs: Vec::new(),
            remove_urls: vec!["https://203.0.113.2".to_owned()],
        })
        .expect("revoke");
        let cfg = config(&path);
        assert_eq!(cfg.http.peer_tls_revoked_serials, ["A1B2C"]);
        assert!(!cfg.enforce.peer_urls.iter().any(|url| url.contains("203.0.113.2:") || url.ends_with(".2")));
        let copy = PathBuf::from(out.previous_copy.expect("a copy"));
        assert_eq!(fs::read_to_string(&copy).expect("copy"), text);
        assert_eq!(files(&home).len(), 2);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = |path: &Path| fs::metadata(path).expect("meta").permissions().mode() & 0o777;
            assert_eq!(mode(&copy), mode(&path), "the configuration may hold secrets");
        }
    }
}

/// `println!` ends the program with an error when nobody reads, although the work is done.
#[cfg(unix)]
#[test]
fn a_reader_that_is_gone_does_not_turn_a_done_revocation_into_an_error() {
    let dir = TempDir::new().expect("tempdir");
    let path = dir.path().join("haldir.toml");
    fs::write(&path, PEERS).expect("write");
    let (reader, writer) = std::io::pipe().expect("pipe");
    drop(reader);
    let cfg = path.display().to_string();
    let args = ["peer", "revoke", "--serial", "0a1b2c", "--remove-url", "https://203.0.113.2", "--config", &cfg];
    let out = haldir(&args).stdout(writer).output().expect("revoke");
    assert_eq!(config(&path).http.peer_tls_revoked_serials, ["A1B2C"]);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
}

#[cfg(unix)]
#[test]
fn a_reader_that_is_gone_does_not_turn_a_done_init_into_an_error() {
    let dir = TempDir::new().expect("tempdir");
    let path = dir.path().join("haldir.toml");
    let (reader, writer) = std::io::pipe().expect("pipe");
    drop(reader);
    let (cfg, data) = (path.display().to_string(), dir.path().join("data").display().to_string());
    let out = haldir(&["init", "--output", &cfg, "--data-dir", &data]).stdout(writer).output().expect("init");
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    config(&path);
}

/// `[enforce]` and the systemd drop-in need a new process. After a mere reload the node goes on
/// sending to the removed peer, or is not in the mesh.
#[cfg(unix)]
#[test]
fn the_hints_name_the_restart_where_a_reload_is_not_enough() {
    let dir = TempDir::new().expect("tempdir");
    let path = dir.path().join("haldir.toml");
    let cfg = path.display().to_string();
    for (args, restart) in [
        (vec!["--serial", "0a1b2c"], false),
        (vec!["--serial", "0a1b2c", "--remove-url", "https://203.0.113.2"], true),
    ] {
        fs::write(&path, PEERS).expect("write");
        let out = haldir(&["peer", "revoke", "--config", &cfg]).args(&args).output().expect("revoke");
        let text = String::from_utf8_lossy(&out.stdout).into_owned();
        assert!(text.contains(&format!("haldir reload --config {cfg}")), "{text}");
        assert_eq!(text.contains("systemctl restart haldir"), restart, "{text}");
    }

    init_tls(&dir.path().join("pki"), &["node-b"], false).expect("init-tls");
    let bundle = dir.path().join("bundle.json");
    pack(&dir.path().join("pki"), "node-b", "127.0.0.1:19092", &bundle).expect("pack");
    let cfg = node(&dir.path().join("node"), CONFIG).display().to_string();
    let bundle = bundle.display().to_string();
    let dropin = dir.path().join("30-peer.conf").display().to_string();
    for extra in [vec![], vec!["--systemd-dropin", dropin.as_str()]] {
        let out = haldir(&["peer", "apply", "--bundle", &bundle, "--config", &cfg]).args(&extra).output().expect("apply");
        let text = String::from_utf8_lossy(&out.stdout).into_owned();
        assert!(text.contains("systemctl daemon-reload && systemctl restart haldir"), "{text}");
        assert!(!text.contains("haldir reload"), "{text}");
    }
}

/// The daemon of the unit runs in `/`: a path relative to the directory of the operator would keep it from starting.
#[cfg(unix)]
#[test]
fn a_relative_config_path_leaves_only_absolute_paths_behind() {
    let dir = TempDir::new().expect("dir");
    let pki = dir.path().join("pki");
    init_tls(&pki, &["node-a", "node-b"], false).expect("init");
    let bundle = dir.path().join("a.json");
    pack(&pki, "node-a", "127.0.0.1:9443", &bundle).expect("pack");
    let home = dir.path().join("etc");
    fs::create_dir_all(&home).expect("dir");
    fs::write(home.join("haldir.toml"), "[storage]\nsqlite_path = \"haldir.db\"\n").expect("config");
    let out = haldir(&["peer", "apply", "--config", "haldir.toml", "--bundle"]).arg(&bundle).current_dir(&home).output().expect("run");
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let cfg = config(&home.join("haldir.toml"));
    for path in [&cfg.http.peer_tls_cert_path, &cfg.http.peer_tls_key_path, &cfg.http.peer_tls_client_ca_path, &cfg.enforce.peer_client_key_path] {
        let path = Path::new(path.as_deref().expect("set"));
        assert!(path.is_absolute() && path.is_file(), "{}", path.display());
    }
}
