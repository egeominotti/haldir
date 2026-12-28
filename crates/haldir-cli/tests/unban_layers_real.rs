//! `haldir unban` through the real binary, the admin listener and the outbox worker of a running
//! daemon down to its drivers. The `nft` it finds on `PATH` is a script that keeps its input: no
//! firewall is changed.

use std::fs;
use std::io::{Read as _, Write as _};
use std::net::TcpListener;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::{Child, Command, Output, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use serde_json::Value;
use tempfile::TempDir;

/// Keeps what it gets in the file `ruleset`, unless there is a file `broken`. Takes its time if there
/// is a file `slow`.
const NFT: &str = r#"#!/bin/sh
dir=$(dirname "$0")
if [ -e "$dir/broken" ]; then echo "Error: Operation not permitted" >&2; exit 1; fi
if [ -e "$dir/slow" ]; then sleep 2; fi
cat >> "$dir/ruleset"
"#;

struct Node {
    dir: TempDir,
}

struct Daemon(Child);

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn free_addr() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    listener.local_addr().expect("addr").to_string()
}

fn text(out: &Output) -> String {
    format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr))
}

impl Node {
    fn new(enforce: &str) -> Self {
        let dir = TempDir::new().expect("tempdir");
        let config = format!(
            "[http]\nlisten_addr = \"127.0.0.1:0\"\nadmin_listen_addr = \"{1}\"\n\
             [ssh]\nenabled = false\n[storage]\nsqlite_path = \"{0}/haldir.db\"\n\
             [observability]\naudit_jsonl_path = \"{0}/audit.jsonl\"\n\
             [enforce]\nfirewall_backend = \"nftables\"\nfirewall_dry_run = false\n\
             outbox_initial_backoff_ms = 50\n{enforce}",
            dir.path().display(),
            free_addr(),
        );
        fs::write(dir.path().join("haldir.toml"), config).expect("config");
        fs::create_dir(dir.path().join("bin")).expect("bin");
        let nft = dir.path().join("bin/nft");
        fs::write(&nft, NFT).expect("nft");
        fs::set_permissions(&nft, fs::Permissions::from_mode(0o755)).expect("chmod");
        Self { dir }
    }

    fn file(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    fn haldir(&self, args: &[&str]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_haldir"));
        // `cat` and `dirname` are in these; `nft` is in sbin.
        let path = format!("{}:/usr/bin:/bin", self.file("bin").display());
        command.current_dir(self.dir.path()).env("PATH", path).args(args);
        command.args(["--config", "haldir.toml"]).env("HALDIR_CANARY_SECRET", "11".repeat(32));
        command.env("HALDIR_TEST_WEBHOOK_SECRET", "webhook-secret-of-this-test-0123456789");
        command
    }

    fn run(&self) -> Daemon {
        let _ = fs::remove_file(self.file("audit.jsonl"));
        let mut run = self.haldir(&["run"]);
        let daemon = Daemon(run.stdout(Stdio::null()).stderr(Stdio::null()).spawn().expect("run"));
        self.until("the daemon runs", || {
            fs::read_to_string(self.file("audit.jsonl")).unwrap_or_default().contains("haldir runtime started")
        });
        daemon
    }

    fn cli(&self, args: &[&str]) -> Output {
        self.haldir(args).output().expect("haldir")
    }

    /// The seconds for which the set has `target`, by the last command that named it.
    fn blocked_secs(&self, target: &str) -> Option<u64> {
        let ruleset = fs::read_to_string(self.file("bin/ruleset")).unwrap_or_default();
        let last = ruleset.lines().rfind(|line| line.contains(&format!("{{ {target} ")))?.to_owned();
        let secs = last.strip_prefix("add element")?.split_once(" timeout ")?.1.split_once('s')?.0;
        Some(secs.parse().expect("seconds"))
    }

    fn until(&self, what: &str, mut done: impl FnMut() -> bool) {
        let started = Instant::now();
        while !done() {
            let ruleset = fs::read_to_string(self.file("bin/ruleset")).unwrap_or_default();
            assert!(started.elapsed() < Duration::from_secs(20), "never: {what}\n{ruleset}");
            std::thread::sleep(Duration::from_millis(25));
        }
    }

    fn ban(&self, net: &str) {
        let out = self.cli(&["bans", "ban-cidr", net]);
        assert!(out.status.success(), "{}", text(&out));
    }
}

#[test]
fn an_unban_reaches_the_firewall_before_the_command_returns() {
    let node = Node::new("");
    let _daemon = node.run();
    // As the operator bans it, and as the operator lifts it.
    for (net, target) in [
        ("198.51.100.0/24", "198.51.100.0/24"),
        ("203.0.113.9/32", "203.0.113.9"),
        ("2001:db8:5::/48", "2001:db8:5::/48"),
        ("2001:db8:6::7/128", "2001:db8:6::7"),
        ("192.0.2.0/25", "::ffff:192.0.2.0/121"),
    ] {
        node.ban(net);
        node.until("banned", || node.blocked_secs(net).is_some());
        let out = node.cli(&["unban", target, "--json"]);
        assert!(out.status.success(), "{}", text(&out));
        assert_eq!(node.blocked_secs(net), None, "{net} is still in the firewall");
        let answer: Value = serde_json::from_slice(&out.stdout).expect("JSON");
        assert_eq!((&answer["status"], &answer["not_lifted"]), (&"unbanned".into(), &Value::Array(Vec::new())));
    }
    std::thread::sleep(Duration::from_millis(500));
    assert_eq!(node.blocked_secs("198.51.100.0/24"), None, "it came back");
}

#[test]
fn a_firewall_that_keeps_the_ban_is_named_and_asked_until_it_lifts_it() {
    let node = Node::new("");
    let _daemon = node.run();
    node.ban("198.51.100.0/24");
    node.until("banned", || node.blocked_secs("198.51.100.0/24").is_some());
    fs::write(node.file("bin/broken"), "").expect("break nft");

    let out = node.cli(&["unban", "198.51.100.0/24"]);
    let said = text(&out);
    assert!(!out.status.success(), "reported as done: {said}");
    assert!(said.contains("firewall_nftables") && said.contains("Operation not permitted"), "{said}");
    assert!(node.blocked_secs("198.51.100.0/24").is_some());

    fs::remove_file(node.file("bin/broken")).expect("repair nft");
    node.until("lifted", || node.blocked_secs("198.51.100.0/24").is_none());
}

/// The command waits for a slow firewall and then cleans the database it finds, which is the one of
/// the daemon. A ban issued while it waited is a new one: it must be saved and delivered.
#[test]
fn a_ban_issued_while_an_unban_waits_for_the_firewall_stays() {
    let node = Node::new("");
    let daemon = node.run();
    let net = "198.51.100.0/24";
    node.ban(net);
    node.until("banned", || node.blocked_secs(net).is_some());
    fs::write(node.file("bin/slow"), "").expect("slow nft");
    let unban = node.haldir(&["unban", net]).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().expect("unban");
    std::thread::sleep(Duration::from_secs(1));
    node.ban(net);
    let out = unban.wait_with_output().expect("unban");
    assert!(text(&out).contains("storage_removed=1,"), "{}", text(&out));
    assert!(text(&out).contains("still blocked by 198.51.100.0/24"), "{}", text(&out));
    fs::remove_file(node.file("bin/slow")).expect("fast nft");

    let listed = || text(&node.cli(&["bans", "list"]));
    assert!(listed().contains(net), "the new ban is not saved: {}", listed());
    node.until("banned again", || node.blocked_secs(net).is_some());
    drop(daemon);
    let _daemon = node.run();
    assert!(listed().contains(net), "a restart lifted the new ban: {}", listed());
}

/// `haldir unban` cannot reach a firewall without the daemon, so it must not say that it did.
#[test]
fn an_unban_while_the_daemon_is_stopped_is_carried_out_when_it_starts() {
    let node = Node::new("");
    let daemon = node.run();
    node.ban("198.51.100.0/24");
    node.until("banned", || node.blocked_secs("198.51.100.0/24").is_some());
    drop(daemon);

    let out = node.cli(&["unban", "198.51.100.0/24"]);
    let said = text(&out);
    assert!(!out.status.success(), "reported as done: {said}");
    assert!(said.contains("firewall_nftables") && said.contains("daemon is not running"), "{said}");

    let _daemon = node.run();
    node.until("lifted", || node.blocked_secs("198.51.100.0/24").is_none());
}

/// Every layer that goes on without the daemon is named, whether or not new bans would reach it.
#[test]
fn an_unban_while_the_daemon_is_stopped_names_what_goes_on_blocking() {
    let node = Node::new("ebpf_enabled = true\n");
    let config = fs::read_to_string(node.file("haldir.toml")).expect("config");
    let without_xdp = config.replace("ebpf_enabled = true\n", "");
    fs::write(node.file("haldir.toml"), &without_xdp).expect("config");
    drop(node.run());
    let own_program = format!("{config}ebpf_program_path = \"/x.o\"\nebpf_interface = \"eth0\"\n");
    let shadow = format!("shadow_mode = true\n{without_xdp}");
    for (config, named) in [
        (&config, "firewall_nftables,ebpf_xdp"),
        (&own_program, "firewall_nftables"),
        (&shadow, "firewall_nftables"),
    ] {
        fs::write(node.file("haldir.toml"), config).expect("config");
        let out = node.cli(&["unban", "198.51.100.0/24", "--json"]);
        assert!(!out.status.success(), "reported as done: {}", text(&out));
        let answer: Value = serde_json::from_slice(&out.stdout).expect("JSON");
        let not_lifted = answer["not_lifted"].as_array().expect("not_lifted");
        let drivers: Vec<_> = not_lifted.iter().filter_map(|n| n["driver"].as_str()).collect();
        assert_eq!(drivers.join(","), named);
    }
}

/// `pf` never lets an address of a table go by itself.
#[test]
fn an_ended_ban_leaves_the_pf_table() {
    let node = Node::new("");
    let config = fs::read_to_string(node.file("haldir.toml")).expect("config");
    fs::write(node.file("haldir.toml"), config.replace("\"nftables\"", "\"pf\"")).expect("config");
    let pfctl = node.file("bin/pfctl");
    fs::write(&pfctl, "#!/bin/sh\necho \"$@\" >> \"$(dirname \"$0\")/ruleset\"\n").expect("pfctl");
    fs::set_permissions(&pfctl, fs::Permissions::from_mode(0o755)).expect("chmod");
    let told = || fs::read_to_string(node.file("bin/ruleset")).unwrap_or_default();

    let daemon = node.run();
    for (net, ttl_secs) in [("198.51.100.0/24", "3"), ("192.0.2.0/24", "3600"), ("203.0.113.0/24", "3")] {
        let out = node.cli(&["bans", "ban-cidr", net, "--ttl-secs", ttl_secs]);
        assert!(out.status.success(), "{}", text(&out));
        node.until("banned", || told().contains(&format!("-T add {net}")));
    }
    node.ban("203.0.113.0/24");
    node.until("banned again", || told().matches("-T add 203.0.113.0/24").count() == 2);
    // The end of a ban is saved, so a stopped daemon does not miss it for good.
    drop(daemon);
    std::thread::sleep(Duration::from_secs(3));
    let _daemon = node.run();
    node.until("removed", || told().contains("-t haldir_blocked -T delete"));
    std::thread::sleep(Duration::from_millis(1_500));
    let deletes: Vec<String> =
        told().lines().filter(|line| line.contains("-T delete")).map(str::to_owned).collect();
    assert_eq!(deletes, ["-t haldir_blocked -T delete 198.51.100.0/24"]);
}

/// Counts the requests and accepts them all.
fn webhook() -> (String, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let url = format!("http://{}/hook", listener.local_addr().expect("addr"));
    let received = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&received);
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let mut stream = stream.expect("stream");
            stream.set_read_timeout(Some(Duration::from_millis(200))).expect("timeout");
            let mut request = Vec::new();
            let _ = stream.read_to_end(&mut request);
            if !request.is_empty() {
                count.fetch_add(1, Ordering::SeqCst);
                let _ = stream.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\nconnection: close\r\n\r\n");
            }
        }
    });
    (url, received)
}

/// A reboot empties the sets of the kernel, and the outbox has delivered the ban already. The
/// webhook has its message, so it gets no second one.
#[test]
fn bans_in_force_are_back_in_the_firewall_after_a_reboot() {
    let (url, received) = webhook();
    let node = Node::new(&format!(
        "webhook_url = \"{url}\"\nwebhook_secret_env = \"HALDIR_TEST_WEBHOOK_SECRET\"\n"
    ));
    let daemon = node.run();
    for net in ["198.51.100.0/24", "203.0.113.0/24"] {
        node.ban(net);
        node.until("banned", || node.blocked_secs(net).is_some());
    }
    let whole = node.blocked_secs("198.51.100.0/24").expect("banned");
    node.until("reported", || received.load(Ordering::SeqCst) == 2);
    let out = node.cli(&["unban", "203.0.113.0/24"]);
    assert!(out.status.success(), "{}", text(&out));
    std::thread::sleep(Duration::from_millis(1_100));
    drop(daemon);
    fs::remove_file(node.file("bin/ruleset")).expect("reboot");

    let _daemon = node.run();
    node.until("brought back", || node.blocked_secs("198.51.100.0/24").is_some());
    let left = node.blocked_secs("198.51.100.0/24").expect("banned");
    assert!(left < whole && left + 60 > whole, "{left}s of {whole}s left");
    std::thread::sleep(Duration::from_millis(500));
    let ruleset = fs::read_to_string(node.file("bin/ruleset")).expect("ruleset");
    let deletes = ruleset.lines().filter(|l| l.starts_with("delete") && l.contains("198.51.100.0/24")).count();
    assert_eq!(deletes, 1, "told more than once:\n{ruleset}");
    assert_eq!(node.blocked_secs("203.0.113.0/24"), None, "an unbanned network came back");
    assert_eq!(received.load(Ordering::SeqCst), 2, "the webhook got the ban again");
}

/// Shadow mode is how an installation begins, and a reload ends it. From then on the daemon has to do
/// for the firewall what one does that was started without it.
#[test]
fn the_firewall_is_looked_after_as_well_when_a_reload_has_ended_shadow_mode() {
    const WITH_TABLE: &str = r#"#!/bin/sh
dir=$(dirname "$0")
input=$([ "$1" = -f ] && cat)
case "$input" in *"add table"*) : > "$dir/table";; esac
[ -e "$dir/table" ] || { echo "Error: No such file or directory" >&2; exit 1; }
[ -z "$input" ] || printf '%s\n' "$input" >> "$dir/ruleset"
"#;
    let (earlier, later) = ("198.51.100.0/24", "203.0.113.0/24");
    let node = Node::new("");
    fs::write(node.file("bin/nft"), WITH_TABLE).expect("nft");
    let flush_ruleset = || {
        fs::remove_file(node.file("bin/table")).expect("a table");
        fs::remove_file(node.file("bin/ruleset")).expect("entries");
    };
    let enforcing = fs::read_to_string(node.file("haldir.toml")).expect("config");
    let shadow = format!("shadow_mode = true\n{enforcing}");
    let daemon = node.run();
    node.ban(earlier);
    node.until("banned", || node.blocked_secs(earlier).is_some());
    // The outbox saves a moment later that the ban is delivered. Otherwise it delivers it once more.
    std::thread::sleep(Duration::from_millis(500));
    drop(daemon);
    flush_ruleset();

    fs::write(node.file("haldir.toml"), &shadow).expect("config");
    let daemon = node.run();
    // The handler for the signal is there a moment after the line that `run` waits for.
    std::thread::sleep(Duration::from_millis(700));
    assert_eq!(node.blocked_secs(earlier), None, "shadow mode leaves the kernel alone");
    let reload = |config: &str, times: usize| {
        fs::write(node.file("haldir.toml"), config).expect("config");
        let pid = daemon.0.id().to_string();
        assert!(Command::new("kill").args(["-HUP", &pid]).status().expect("kill").success());
        node.until("reloaded", || {
            let log = fs::read_to_string(node.file("audit.jsonl")).unwrap_or_default();
            log.matches("hot-reloaded haldir configuration").count() == times
        });
    };
    reload(&enforcing, 1);
    node.until("brought back when shadow mode ended", || node.blocked_secs(earlier).is_some());

    node.ban(later);
    node.until("banned", || node.blocked_secs(later).is_some());
    flush_ruleset();
    node.until("brought back after the flush", || {
        node.file("bin/ruleset").exists() && node.blocked_secs(earlier).is_some() && node.blocked_secs(later).is_some()
    });

    // And back: without this the daemon would go on blocking in shadow mode.
    reload(&shadow, 2);
    flush_ruleset();
    std::thread::sleep(Duration::from_secs(12));
    assert!(!node.file("bin/table").exists(), "shadow mode leaves the kernel alone");
}
