//! `firewall_backend = "nftables"` through the real binary. The `nft` it finds on `PATH` is a script
//! that keeps its input: no firewall is changed.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

use tempfile::TempDir;

/// Appends what it gets to the file `ruleset`.
const KEEP: &str = r#"cat >> "$(dirname "$0")/ruleset""#;

/// A configuration for this backend and a directory `bin` with the given `nft`, if any.
fn node(allowlist: &str, nft: Option<&str>) -> TempDir {
    let dir = TempDir::new().expect("tempdir");
    let config = format!(
        "allowlist_cidrs = [{allowlist}]\n\
         [http]\nlisten_addr = \"127.0.0.1:0\"\nadmin_listen_addr = \"127.0.0.1:0\"\n\
         [ssh]\nenabled = false\n[storage]\nsqlite_path = \"{0}/haldir.db\"\n\
         [observability]\naudit_jsonl_path = \"{0}/audit.jsonl\"\n\
         [enforce]\nfirewall_backend = \"nftables\"\nfirewall_dry_run = false\n",
        dir.path().display()
    );
    fs::write(dir.path().join("haldir.toml"), config).expect("config");
    fs::create_dir(dir.path().join("bin")).expect("bin");
    if let Some(script) = nft {
        let path = dir.path().join("bin/nft");
        fs::write(&path, format!("#!/bin/sh\n{script}\n")).expect("nft");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).expect("chmod");
    }
    dir
}

fn haldir(dir: &Path, args: &[&str]) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_haldir"));
    // `cat` and `dirname` are in these; `nft` is in sbin.
    command.current_dir(dir).env("PATH", format!("{}/bin:/usr/bin:/bin", dir.display())).args(args);
    command.args(["--config", "haldir.toml"]).env("HALDIR_CANARY_SECRET", "11".repeat(32));
    command
}

fn text(out: &Output) -> String {
    format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr))
}

struct Daemon(Child);

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn wait_for(path: &Path, needle: &str) -> String {
    let started = Instant::now();
    loop {
        let content = fs::read_to_string(path).unwrap_or_default();
        if content.contains(needle) {
            return content;
        }
        assert!(started.elapsed() < Duration::from_secs(20), "no `{needle}` in {}: {content}", path.display());
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[test]
fn the_daemon_creates_its_table_and_a_ban_reaches_it() {
    let dir = node("\"192.0.2.10/32\"", Some(KEEP));
    let ruleset = dir.path().join("bin/ruleset");
    let mut run = haldir(dir.path(), &["run"]);
    let _daemon = Daemon(run.stdout(Stdio::null()).stderr(Stdio::null()).spawn().expect("run"));
    wait_for(&dir.path().join("audit.jsonl"), "haldir runtime started");
    let created = fs::read_to_string(&ruleset).expect("the table is created before the daemon says it runs");
    assert_eq!(created, haldir_enforce::render_nft_bootstrap(&["192.0.2.10/32".parse().expect("cidr")]));

    // An allowlisted address is in the first prefix: it is enforced, but not by the OS firewall.
    let out = haldir(dir.path(), &["bans", "ban-cidr", "192.0.2.0/24"]).output().expect("ban");
    assert!(out.status.success(), "{}", text(&out));
    let warning = String::from_utf8_lossy(&out.stderr).into_owned();
    assert!(warning.contains("192.0.2.10/32") && warning.contains("OS firewall"), "{warning}");
    let out = haldir(dir.path(), &["bans", "ban-cidr", "198.51.100.0/24"]).output().expect("ban");
    assert!(out.status.success() && !text(&out).contains("warning"), "{}", text(&out));

    let all = wait_for(&ruleset, "delete element inet haldir blocked_net_v4 { 198.51.100.0/24 }");
    assert!(!all[created.len()..].contains("192.0.2."), "{all}");
}

#[test]
fn the_daemon_does_not_start_without_its_table_and_says_what_is_missing() {
    let refused = r#"echo "Error: Could not process rule: Operation not permitted" >&2; exit 1"#;
    for (nft, reason) in [(Some(refused), "Operation not permitted"), (None, "failed to spawn process")] {
        let dir = node("", nft);
        let mut daemon = Daemon(haldir(dir.path(), &["run"]).stdout(Stdio::null()).stderr(Stdio::piped()).spawn().expect("run"));
        let started = Instant::now();
        let status = loop {
            if let Some(status) = daemon.0.try_wait().expect("wait") {
                break status;
            }
            assert!(started.elapsed() < Duration::from_secs(20), "still running without a table");
            std::thread::sleep(Duration::from_millis(50));
        };
        assert!(!status.success());
        let mut err = String::new();
        std::io::Read::read_to_string(&mut daemon.0.stderr.take().expect("stderr"), &mut err).expect("read");
        for part in ["firewall_backend = \"nftables\"", reason, "CAP_NET_ADMIN", "40-nftables.conf"] {
            assert!(err.contains(part), "no `{part}` in: {err}");
        }
    }
}

#[test]
fn doctor_says_whether_the_table_is_there() {
    let check = |nft: Option<&str>| {
        let dir = node("", nft);
        let out = haldir(dir.path(), &["doctor", "--json"]).output().expect("doctor");
        let report: serde_json::Value = serde_json::from_slice(&out.stdout).expect("JSON");
        let checks = report["checks"].as_array().expect("checks").clone();
        let row = checks.into_iter().find(|check| check["name"] == "firewall").expect("firewall check");
        (row["status"].as_str().expect("status").to_owned(), row["detail"].as_str().expect("detail").to_owned())
    };
    let only_lists = r#"[ "$*" = "list chain inet haldir haldir_input" ] || exit 3"#;
    assert_eq!(check(Some(only_lists)).0, "ok");
    let (status, detail) = check(Some(r#"echo "Error: No such file or directory" >&2; exit 1"#));
    assert_eq!(status, "warn");
    assert!(detail.contains("No such file or directory") && detail.contains("CAP_NET_ADMIN"), "{detail}");
    assert_eq!(check(None).0, "warn");
}
