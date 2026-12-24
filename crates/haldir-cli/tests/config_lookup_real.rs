//! `--config` lookup shared by every operator command, driven through the real binary.

use std::path::Path;
use std::process::{Command, Output};

use serde_json::Value;
use tempfile::TempDir;

const SYSTEM_CONFIG: &str = "/etc/haldir/haldir.toml";

fn haldir(cwd: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_haldir"))
        .current_dir(cwd)
        .args(args)
        .output()
        .expect("run haldir")
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

fn workspace() -> TempDir {
    let dir = TempDir::new().expect("tempdir");
    let out = haldir(dir.path(), &["init"]);
    assert!(out.status.success(), "haldir init: {}", stderr(&out));
    dir
}

/// Every operator command that reads a configuration, without `--config`.
const OPERATOR_COMMANDS: &[&[&str]] = &[
    &["bans", "list", "--json"],
    &["bans", "unban", "192.0.2.7", "--json"],
    &["bans", "ban-cidr", "198.51.100.0/24", "--json"],
    &["bans", "dead-letters", "--json"],
    &["bans", "requeue-dead-letters"],
    &["unban", "192.0.2.7", "--json"],
    &["check", "--uri", "/", "--json"],
    &["canary", "list", "--json"],
    &["canary", "generate", "--kind", "bearer"],
    &["canary", "revoke", "--id", "0000000000000000"],
    &["canary", "plant", "--dir", "decoys"],
    &["validate-config"],
    &["emit-bait"],
    &["emit-wp-plugin"],
    &["test-alert"],
    &["status", "--json"],
    &["report", "--format", "json"],
    &["report", "--fleet", "--format", "json"],
    &["peer", "status", "--json"],
    &["reload", "--pid", "999999999"],
];

#[test]
fn without_config_every_command_uses_the_working_directory_and_says_so_on_stderr() {
    let dir = workspace();
    for args in OPERATOR_COMMANDS {
        let out = haldir(dir.path(), args);
        let err = stderr(&out);
        assert_eq!(
            err.matches("using configuration `haldir.toml`").count(), 1,
            "{args:?} must name the file it picked once, got: {err}"
        );
        assert!(!err.contains("No such file"), "{args:?}: {err}");
        if args.contains(&"--json") || args.contains(&"json") {
            serde_json::from_slice::<Value>(&out.stdout)
                .unwrap_or_else(|e| panic!("{args:?} stdout is not JSON ({e}); stderr: {err}"));
        }
    }
    let doctor = haldir(dir.path(), &["doctor", "--json"]);
    assert!(stderr(&doctor).contains("using configuration `haldir.toml`"));
    serde_json::from_slice::<Value>(&doctor.stdout).expect("doctor JSON");
}

#[test]
fn explicit_config_is_obeyed_and_never_replaced() {
    let dir = workspace();
    let commands = OPERATOR_COMMANDS.iter().copied().chain([&["doctor", "--json"][..]]);
    for args in commands {
        let mut args = args.to_vec();
        args.extend(["--config", "missing.toml"]);
        let out = haldir(dir.path(), &args);
        let text = format!("{}{}", stderr(&out), String::from_utf8_lossy(&out.stdout));
        assert!(!out.status.success(), "{args:?} must fail when the named file is missing");
        assert!(text.contains("missing.toml"), "{args:?} must name the missing file: {text}");
        assert!(!text.contains("using configuration"), "{args:?}: {text}");
    }
    let ok = haldir(dir.path(), &["bans", "list", "--json", "--config", "haldir.toml"]);
    assert!(ok.status.success(), "{}", stderr(&ok));
    assert!(!stderr(&ok).contains("using configuration"), "an explicit choice needs no notice");
}

#[test]
fn a_broken_local_config_is_reported_instead_of_falling_through() {
    let dir = TempDir::new().expect("tempdir");
    std::fs::write(dir.path().join("haldir.toml"), "mode = 7\n").expect("write");
    let out = haldir(dir.path(), &["bans", "list"]);
    assert!(!out.status.success());
    assert!(stderr(&out).contains("using configuration `haldir.toml`"), "{}", stderr(&out));
}

#[test]
fn when_no_config_exists_the_error_names_both_places() {
    if Path::new(SYSTEM_CONFIG).exists() {
        eprintln!("skipped: this machine has {SYSTEM_CONFIG}");
        return;
    }
    let dir = TempDir::new().expect("tempdir");
    for args in OPERATOR_COMMANDS {
        let out = haldir(dir.path(), args);
        let err = stderr(&out);
        assert!(!out.status.success(), "{args:?} must fail without a configuration");
        assert!(
            err.contains("./haldir.toml") && err.contains(SYSTEM_CONFIG),
            "{args:?} must name both places: {err}"
        );
    }
    let left: Vec<_> = std::fs::read_dir(dir.path()).expect("read dir").collect();
    assert!(left.is_empty(), "a failed lookup must not create files: {left:?}");
}

#[test]
fn canary_generate_stores_into_the_database_next_to_the_config() {
    let dir = workspace();
    let cfg = dir.path().join("haldir.toml");
    let text = std::fs::read_to_string(&cfg).expect("read config");
    let relative = text
        .lines()
        .map(|l| if l.starts_with("sqlite_path") { "sqlite_path = \"haldir-data/haldir.db\"" } else { l })
        .collect::<Vec<_>>()
        .join("\n");
    std::fs::write(&cfg, relative).expect("write config");
    let elsewhere = TempDir::new().expect("tempdir");
    let cfg_arg = cfg.to_str().expect("utf-8 path");
    let made = haldir(elsewhere.path(), &["canary", "generate", "--kind", "bearer", "--config", cfg_arg]);
    assert!(made.status.success(), "{}", stderr(&made));
    let id = serde_json::from_slice::<Value>(&made.stdout).expect("json")["id_hex"]
        .as_str().expect("id_hex").to_owned();
    let listed = haldir(elsewhere.path(), &["canary", "list", "--json", "--config", cfg_arg]);
    assert!(String::from_utf8_lossy(&listed.stdout).contains(&id), "generate and list must share one database");
    assert_eq!(std::fs::read_dir(elsewhere.path()).expect("read dir").count(), 0, "no stray database");
}

#[test]
fn doctor_warns_when_an_accepted_peer_is_not_sent_bans() {
    let dir = workspace();
    let cfg = dir.path().join("haldir.toml");
    let text = std::fs::read_to_string(&cfg).expect("read config");
    assert!(text.contains("[http]\n") && text.contains("[enforce]\n"), "{text}");
    let text = text
        .replace("[http]\n", "[http]\npeer_listen_addr = \"127.0.0.1:0\"\npeer_allowed_cidrs = [\"127.0.0.1/32\", \"192.0.2.11/32\", \"192.0.2.12/32\"]\n")
        .replace("[enforce]\n", "[enforce]\npeer_secret_env = \"HALDIR_PEER_SECRET\"\npeer_urls = [\"https://192.0.2.11:9092/_haldir/ingest/peer-sync\"]\n");
    std::fs::write(&cfg, text).expect("write config");
    let out = haldir(dir.path(), &["doctor", "--json"]);
    let report: Value = serde_json::from_slice(&out.stdout).expect("doctor JSON");
    let checks = report["checks"].as_array().expect("checks");
    let push = checks.iter().find(|c| c["name"] == "peer_push")
        .unwrap_or_else(|| panic!("no peer_push row: {report}"));
    assert_eq!(push["status"], "warn");
    let detail = push["detail"].as_str().expect("detail");
    assert!(detail.contains("192.0.2.12") && !detail.contains("192.0.2.11"), "{detail}");
    assert!(!detail.contains("127.0.0.1"), "the node's own address is not a missing peer: {detail}");
}
