//! The generated enforcing policy must not kill a service that is merely starting or doing its
//! normal work, and must still kill a worker that was taken over.
//!
//! These tests evaluate the generated YAML: all filters of a selector must match, and `NotIn`
//! rejects a process that holds any listed capability. A process counts as killed if any killing
//! selector matches it: nothing here relies on an earlier selector shielding it from a later one. They check our rules, not the kernel.

use std::path::{Path, PathBuf};

use haldir_cli::tetragon_detect::{DetectedRuntimeBinaries, detect_runtime_binaries_from};
use haldir_cli::tetragon_policy::{
    AntiRcePolicyOptions, TetragonPolicyMode, render_anti_rce_policy, render_detected_policy,
};
use tempfile::TempDir;

const FPM: &str = "/usr/sbin/php-fpm8.4";
const NODE: &str = "/usr/bin/node";
const CADDY: &str = "/usr/bin/caddy";
/// Capabilities of a root service with systemd defaults, of one started with a reduced bounding
/// set (as in Docker), and of a worker after the switch to its own user.
const ROOT: &[&str] = &["CAP_SYS_ADMIN", "CAP_SYS_PTRACE", "CAP_SETUID", "CAP_SETGID"];
const REDUCED_ROOT: &[&str] = &["CAP_SETUID", "CAP_SETGID", "CAP_NET_BIND_SERVICE"];
const WORKER: &[&str] = &[];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Verdict {
    NoMatch,
    Report,
    Kill,
}
use Verdict::{Kill, NoMatch, Report};

#[derive(Default)]
struct Selector {
    binaries: Vec<String>,
    not_caps: Vec<String>,
    args: Vec<(u32, String, Vec<String>)>,
    kill: bool,
}

fn calls(yaml: &str) -> Vec<&str> {
    yaml.lines().filter_map(|l| l.trim().strip_prefix("- call: ")).map(|c| c.trim_matches('"')).collect()
}

/// The selectors of one hook as Tetragon v1.8.0 was measured to apply them on Linux 6.12: the
/// hooks of a file share the binary lists by selector position, and the last hook's list counts.
fn selectors(yaml: &str, call: &str) -> Vec<Selector> {
    let mut own = written_selectors(yaml, call);
    for (at, sel) in own.iter_mut().enumerate() {
        for later in calls(yaml) {
            if let Some(shared) = written_selectors(yaml, later).into_iter().nth(at) {
                sel.binaries = shared.binaries;
            }
        }
    }
    own
}

fn written_selectors(yaml: &str, call: &str) -> Vec<Selector> {
    let mut out: Vec<Selector> = Vec::new();
    let (mut in_call, mut section, mut index) = (false, "", 0u32);
    for line in yaml.lines().map(str::trim_end) {
        let t = line.trim_start();
        if let Some(name) = t.strip_prefix("- call: ") {
            in_call = name.trim_matches('"') == call;
            section = "";
        } else if !in_call || t.starts_with('#') {
        } else if t == "- matchBinaries:" {
            out.push(Selector::default());
            section = "bin";
        } else if t == "matchCapabilities:" {
            section = "cap";
        } else if t == "matchArgs:" {
            section = "arg";
        } else if t == "- action: Sigkill" {
            out.last_mut().expect("selector").kill = true;
        } else if let (true, Some(i)) = (section == "arg", t.strip_prefix("- index: ")) {
            index = i.parse().expect("index");
        } else if let (true, Some(op)) = (section == "arg", t.strip_prefix("operator: ")) {
            let sel = out.last_mut().expect("selector");
            sel.args.push((index, op.trim_matches('"').to_owned(), Vec::new()));
        } else if let Some(value) = t.strip_prefix("- \"") {
            let value = value.trim_end_matches('"').to_owned();
            if let Some(sel) = out.last_mut() {
                match section {
                    "bin" => sel.binaries.push(value),
                    "cap" => sel.not_caps.push(value),
                    "arg" => sel.args.last_mut().expect("arg").2.push(value),
                    _ => {}
                }
            }
        }
    }
    out
}

/// Every hook has at most 5 selectors (Tetragon refuses more), the killing ones before the
/// reporting ones, and the binary list written for each is the one that will apply.
fn assert_layout(yaml: &str, what: &str) {
    let hooks = calls(yaml);
    assert!(hooks.len() >= 7, "{what}: only {} hooks", hooks.len());
    for call in hooks {
        let (written, applied) = (written_selectors(yaml, call), selectors(yaml, call));
        assert!((1..=5).contains(&written.len()), "{what}: {call} has {} selectors", written.len());
        for (at, (w, a)) in written.iter().zip(&applied).enumerate() {
            assert_eq!(w.binaries, a.binaries, "{what}: {call} selector {at} gets the list of another hook");
        }
        let kills: Vec<bool> =
            written.iter().filter(|s| s.args.iter().all(|(_, op, _)| op != "DAddr")).map(|s| s.kill).collect();
        assert!(kills.is_sorted_by(|a, b| a >= b), "{what}: {call} reports before it kills: {kills:?}");
    }
}

fn verdict(yaml: &str, call: &str, binary: &str, caps: &[&str], arg: &str) -> Verdict {
    let all = selectors(yaml, call);
    assert!(all.len() <= 5, "Tetragon accepts at most 5 selectors per hook, {call} has {}", all.len());
    let hits: Vec<&Selector> = all.iter().filter(|s| {
        s.binaries.iter().any(|b| b == binary)
            && !s.not_caps.iter().any(|c| caps.contains(&c.as_str()))
            && s.args.iter().all(|(index, op, values)| {
                *index != 0
                    || values.iter().any(|v| match op.as_str() {
                        "Postfix" => arg.ends_with(v.as_str()),
                        "Prefix" => arg.starts_with(v.as_str()),
                        "Equal" => arg == v,
                        "NotDAddr" => arg != "127.0.0.1",
                        "DAddr" => v == &format!("{arg}/32"),
                        other => panic!("operator {other}"),
                    })
            })
    }).collect();
    match hits.as_slice() {
        [] => NoMatch,
        hits if hits.iter().any(|s| s.kill) => Kill,
        _ => Report,
    }
}

fn opts(mode: TetragonPolicyMode, binaries: &[&str]) -> AntiRcePolicyOptions {
    AntiRcePolicyOptions {
        mode,
        backend_binaries: binaries.iter().map(|b| (*b).to_owned()).collect(),
        app_dirs: Vec::new(),
        deny_egress: true,
        auto_detect: false,
    }
}

fn enforce(binaries: &[&str]) -> String {
    render_anti_rce_policy(&opts(TetragonPolicyMode::Enforce, binaries)).expect("render")
}

#[test]
fn linux_persistence_writes_are_blocked_in_enforce_and_spared_on_readonly_open() {
    let yaml = enforce(&[FPM]);
    assert_layout(&yaml, "persistence-write");
    assert!(yaml.contains("- call: \"sys_openat\""));
    for path in [
        "/etc/ld.so.preload",
        "/etc/sudoers",
        "/etc/sudoers.d/",
        "/etc/cron.d/",
        "/etc/crontab",
        "/var/spool/cron/",
        "/etc/systemd/system/",
        "/root/.ssh/authorized_keys",
    ] {
        assert!(yaml.contains(path), "missing persistence write target {path}");
    }
    assert!(yaml.contains("operator: \"Mask\"") && yaml.contains("- \"67\""));
}

#[test]
fn php_fpm_master_survives_start_and_slowlog_even_with_reduced_capabilities() {
    let yaml = enforce(&[FPM]);
    for caps in [ROOT, REDUCED_ROOT] {
        assert_eq!(verdict(&yaml, "sys_memfd_create", FPM, caps, ""), NoMatch, "OPcache/JIT start");
        assert_eq!(verdict(&yaml, "sys_ptrace", FPM, caps, ""), NoMatch, "request_slowlog_timeout");
        assert_eq!(verdict(&yaml, "sys_setuid", FPM, caps, "33"), NoMatch, "drop to www-data");
        assert_eq!(verdict(&yaml, "sys_setuid", FPM, caps, "0"), NoMatch);
        assert_eq!(verdict(&yaml, "sys_execve", FPM, caps, FPM), NoMatch, "reload re-executes itself");
        assert_eq!(verdict(&yaml, "security_bprm_check", FPM, caps, FPM), NoMatch);
        for file in ["/etc/passwd", "/etc/group", "/proc/self/stat", "/proc/meminfo", "/etc/php/8.4/fpm/php.ini"] {
            assert_eq!(verdict(&yaml, "security_file_open", FPM, caps, file), NoMatch, "{file}");
        }
    }
}

#[test]
fn a_php_worker_that_was_taken_over_is_still_killed() {
    let yaml = enforce(&[FPM]);
    for (call, arg) in [
        ("security_bprm_check", "/usr/bin/dash"),
        ("security_bprm_check", "/usr/bin/curl"),
        ("security_bprm_check", "/tmp/x"),
        ("sys_execve", "/proc/self/fd/7"),
        ("sys_execveat", ""),
        ("sys_ptrace", ""),
        ("sys_setuid", "0"),
        ("security_file_open", "/etc/shadow"),
        ("tcp_connect", "203.0.113.9"),
    ] {
        assert_eq!(verdict(&yaml, call, FPM, WORKER, arg), Kill, "{call} {arg}");
    }
    assert_eq!(verdict(&yaml, "sys_memfd_create", FPM, WORKER, ""), Report);
    // Fileless execution is no part of any start: a root process in a container has no pass.
    assert_eq!(verdict(&yaml, "sys_execveat", FPM, REDUCED_ROOT, ""), Kill);
}

#[test]
fn node_shells_are_only_reported_unless_node_was_seen_running_without_a_launcher() {
    // `npm start` runs `sh -c <script>` from node, exactly what an exploit does.
    let unknown = enforce(&[FPM, NODE]);
    assert_eq!(verdict(&unknown, "security_bprm_check", NODE, WORKER, "/usr/bin/dash"), Report);
    assert_eq!(verdict(&unknown, "security_bprm_check", NODE, WORKER, "/usr/bin/curl"), Kill);
    assert_eq!(verdict(&unknown, "security_bprm_check", NODE, WORKER, "/tmp/x"), Kill);
    assert_eq!(verdict(&unknown, "security_bprm_check", FPM, WORKER, "/usr/bin/dash"), Kill);
    assert!(unknown.contains("# DETECT-ONLY"), "the file must say so");

    let detected = |report_only: &[&str]| DetectedRuntimeBinaries {
        binaries: vec![FPM.to_owned(), NODE.to_owned()],
        unprivileged_binaries: vec!["/usr/bin/python3.13".to_owned()],
        shell_report_only: report_only.iter().map(|s| (*s).to_owned()).collect(),
    };
    let base = AntiRcePolicyOptions { deny_egress: false, ..opts(TetragonPolicyMode::Enforce, &[]) };
    let direct = render_detected_policy(&base, &detected(&[])).expect("render");
    assert_eq!(verdict(&direct, "security_bprm_check", NODE, WORKER, "/usr/bin/dash"), Kill);
    // With a shared Python the killing rules take all 5 selectors: spared, but not reported.
    let npm = render_detected_policy(&base, &detected(&[NODE])).expect("render");
    assert_eq!(verdict(&npm, "security_bprm_check", NODE, WORKER, "/usr/bin/dash"), NoMatch);
    assert!(npm.contains("# NEITHER KILLED NOR REPORTED"), "the file must say so");
    let without_python = DetectedRuntimeBinaries { unprivileged_binaries: Vec::new(), ..detected(&[NODE]) };
    let npm = render_detected_policy(&base, &without_python).expect("render");
    assert_eq!(verdict(&npm, "security_bprm_check", NODE, WORKER, "/usr/bin/dash"), Report);
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NodeUse {
    Absent,
    Direct,
    Launcher,
}

/// Checks who is killed in one enforcing file. `py`: whether it covers a shared Python.
fn assert_outcomes(yaml: &str, what: &str, node: NodeUse, py: bool, app_dir: bool, deny_egress: bool) {
    const PY: &str = "/usr/bin/python3.13";
    const NGINX: &str = "/usr/sbin/nginx";
    let check = |call: &str, bin: &str, caps: &[&str], arg: &str, want: Verdict| {
        assert_eq!(verdict(yaml, call, bin, caps, arg), want, "{what}: {call} {bin} {caps:?} {arg}");
    };
    let mut servers = vec![FPM, CADDY, NGINX];
    if node != NodeUse::Absent {
        servers.push(NODE);
    }
    if py {
        servers.push(PY);
    }
    let no_room = node == NodeUse::Launcher && py;
    for bin in servers {
        let shell = match (bin == NODE && node == NodeUse::Launcher, no_room) {
            (false, _) => Kill,
            (true, false) => Report,
            (true, true) => NoMatch,
        };
        for sh in ["/usr/bin/dash", "/bin/sh", "/usr/bin/busybox"] {
            check("security_bprm_check", bin, WORKER, sh, shell);
        }
        for dropper in ["/usr/bin/curl", "/usr/bin/nc.openbsd", "/usr/bin/perl", "/tmp/x", "/dev/shm/x", "/memfd:x"] {
            check("security_bprm_check", bin, WORKER, dropper, Kill);
        }
        check("security_bprm_check", bin, WORKER, "/usr/bin/convert", NoMatch);
        check("sys_execve", bin, WORKER, "/proc/self/fd/7", Kill);
        check("sys_execveat", bin, WORKER, "", Kill);
        check("sys_memfd_create", bin, WORKER, "", Report);
        check("sys_ptrace", bin, WORKER, "", Kill);
        check("sys_setuid", bin, WORKER, "0", Kill);
        check("security_file_open", bin, WORKER, "/etc/shadow", Kill);
        // The Mask on the access type (writes only) is not evaluated here.
        let write = if app_dir { Kill } else { NoMatch };
        check("security_file_permission", bin, WORKER, "/srv/uploads/x.php", write);
        let egress = match (deny_egress, bin == CADDY || bin == NGINX) {
            (false, _) => NoMatch,
            // npm-style Node.js takes the last free position.
            (true, true) if node == NodeUse::Launcher || py => NoMatch,
            (true, true) => Report,
            (true, false) => Kill,
        };
        check("tcp_connect", bin, WORKER, "203.0.113.9", egress);
        check("tcp_connect", bin, WORKER, "127.0.0.1", NoMatch);
    }
    for (call, arg) in [("security_bprm_check", "/bin/sh"), ("security_bprm_check", "/tmp/x"), ("tcp_connect", "203.0.113.9")] {
        check(call, PY, ROOT, arg, NoMatch);
        check(call, "/usr/bin/sshd", WORKER, arg, NoMatch);
    }
    let says = |text: &str| yaml.contains(text);
    assert_eq!(says("NEITHER KILLED NOR REPORTED: shells"), no_room, "{what}: header");
    let proxies_reported = deny_egress && node != NodeUse::Launcher && !py;
    assert_eq!(says("NEITHER KILLED NOR REPORTED: outbound"), deny_egress && !proxies_reported, "{what}: header");
    assert_eq!(says("#   - shells run by"), node == NodeUse::Launcher && !no_room, "{what}: header");
    assert_eq!(says("#   - outbound connections of the proxies"), proxies_reported, "{what}: header");
}

#[test]
fn every_combination_kills_first_fits_in_a_hook_and_spares_only_what_it_must() {
    let py = "/usr/bin/python3.13";
    for bits in 0..8u8 {
        let (with_py, app_dir, deny_egress) = (bits & 1 != 0, bits & 2 != 0, bits & 4 != 0);
        let options = |mode, binaries: &[&str]| AntiRcePolicyOptions {
            app_dirs: if app_dir { vec!["/srv/uploads".to_owned()] } else { Vec::new() },
            deny_egress,
            ..opts(mode, binaries)
        };
        for node in [NodeUse::Absent, NodeUse::Direct, NodeUse::Launcher] {
            let what = format!("node {node:?}, python {with_py}, app dir {app_dir}, deny egress {deny_egress}");
            let mut binaries = vec![FPM, CADDY, "/usr/sbin/nginx"];
            if node != NodeUse::Absent {
                binaries.push(NODE);
            }
            let detected = DetectedRuntimeBinaries {
                binaries: binaries.iter().map(|b| (*b).to_owned()).collect(),
                unprivileged_binaries: if with_py { vec![py.to_owned()] } else { Vec::new() },
                shell_report_only: if node == NodeUse::Launcher { vec![NODE.to_owned()] } else { Vec::new() },
            };
            let rendered = render_detected_policy(&options(TetragonPolicyMode::Enforce, &[]), &detected);
            if node == NodeUse::Launcher && with_py && deny_egress {
                let err = rendered.expect_err("six binary lists do not fit").to_string();
                assert!(err.contains("--deny-egress"), "{err}");
                continue;
            }
            let yaml = rendered.expect("render");
            assert_layout(&yaml, &what);
            assert_outcomes(&yaml, &what, node, with_py, app_dir, deny_egress);
            let detect = render_detected_policy(&options(TetragonPolicyMode::Detect, &[]), &detected).expect("render");
            assert_layout(&detect, &what);
            assert!(!detect.contains("action: Sigkill"), "{what}");

            // The same binaries named by hand: nobody knows how node is started.
            if !with_py && node != NodeUse::Direct {
                let yaml = render_anti_rce_policy(&options(TetragonPolicyMode::Enforce, &binaries)).expect("render");
                assert_layout(&yaml, &what);
                assert_outcomes(&yaml, &what, node, false, app_dir, deny_egress);
            }
        }
        // The default list, with both paths of node, and lists that leave a selector empty.
        let yaml = render_anti_rce_policy(&options(TetragonPolicyMode::Enforce, &[])).expect("render");
        assert_layout(&yaml, "default binaries");
        assert_outcomes(&yaml, "default binaries", NodeUse::Launcher, false, app_dir, deny_egress);
        for only in [NODE, CADDY] {
            let yaml = render_anti_rce_policy(&options(TetragonPolicyMode::Enforce, &[only])).expect("render");
            assert_layout(&yaml, only);
            assert_eq!(verdict(&yaml, "security_bprm_check", only, WORKER, "/tmp/x"), Kill, "{only}");
        }
    }
}

#[test]
fn a_reverse_proxy_may_connect_out_under_deny_egress() {
    // Caddy talks to its ACME authority while it starts, nginx to its upstreams.
    let yaml = enforce(&[CADDY, "/usr/sbin/nginx", FPM]);
    for proxy in [CADDY, "/usr/sbin/nginx"] {
        assert_eq!(verdict(&yaml, "tcp_connect", proxy, WORKER, "203.0.113.9"), Report);
        assert_eq!(verdict(&yaml, "security_bprm_check", proxy, WORKER, "/usr/bin/dash"), Kill);
    }
    assert_eq!(verdict(&yaml, "tcp_connect", FPM, WORKER, "203.0.113.9"), Kill);
}

#[test]
fn python_servers_may_start_their_own_worker_processes() {
    // `uvicorn --workers N` and multiprocessing "spawn" execute the interpreter again.
    let py = "/usr/bin/python3.13";
    let detected = DetectedRuntimeBinaries {
        binaries: vec![FPM.to_owned()],
        unprivileged_binaries: vec![py.to_owned()],
        shell_report_only: Vec::new(),
    };
    let yaml = render_detected_policy(&opts(TetragonPolicyMode::Enforce, &[]), &detected).expect("render");
    assert_eq!(verdict(&yaml, "security_bprm_check", py, WORKER, py), NoMatch);
    assert_eq!(verdict(&yaml, "security_bprm_check", py, WORKER, "/usr/bin/dash"), Kill);
    assert_eq!(verdict(&yaml, "security_bprm_check", FPM, WORKER, py), Kill);
}

#[test]
fn detect_mode_reports_and_never_kills() {
    let yaml = render_anti_rce_policy(&opts(TetragonPolicyMode::Detect, &[])).expect("render");
    assert!(!yaml.contains("Sigkill\n"), "{yaml}");
    assert_eq!(verdict(&yaml, "security_bprm_check", NODE, WORKER, "/usr/bin/dash"), Report);
    assert_eq!(verdict(&yaml, "sys_ptrace", FPM, WORKER, ""), Report);
    assert_eq!(verdict(&yaml, "sys_ptrace", FPM, REDUCED_ROOT, ""), NoMatch);
}

#[test]
fn no_rule_claims_to_guard_a_container_runtime_socket() {
    // connect(2) on a UNIX socket does not run `security_file_open`.
    let yaml = enforce(&[FPM]);
    assert!(yaml.contains("# Not covered: connections to a container runtime socket"));
    let rules = &yaml[yaml.find("apiVersion:").expect("body")..];
    assert!(!rules.contains(".sock"), "{rules}");
}

#[test]
fn shipped_policy_file_is_what_the_generator_renders() {
    let shipped = std::fs::read_to_string(
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../deploy/tetragon/haldir-anti-rce-privesc.yaml"),
    )
    .expect("read shipped policy");
    let mut o = opts(TetragonPolicyMode::Detect, &[]);
    o.deny_egress = false;
    let rendered = render_anti_rce_policy(&o).expect("render");
    // The path of the JVM helper is resolved on the machine that renders the policy.
    let body = |s: &str| -> Vec<String> {
        let body = &s[s.find("apiVersion:").expect("body")..];
        body.lines().filter(|l| !l.contains("jspawnhelper")).map(str::to_owned).collect()
    };
    assert_eq!(body(&shipped), body(&rendered));
}

#[cfg(unix)]
fn proc_entry(proc_dir: &Path, pid: u32, exe: &Path, cmdline: &[u8]) {
    let dir = proc_dir.join(pid.to_string());
    std::fs::create_dir_all(&dir).expect("mkdir");
    std::os::unix::fs::symlink(exe, dir.join("exe")).expect("exe");
    std::fs::write(dir.join("cmdline"), cmdline).expect("cmdline");
}

#[cfg(unix)]
#[test]
fn auto_detect_trusts_node_only_when_it_runs_without_a_launcher() {
    let dir = TempDir::new().expect("tempdir");
    let root = std::fs::canonicalize(dir.path()).expect("canon").join("root");
    let node = root.join("usr/bin/node");
    std::fs::create_dir_all(node.parent().expect("parent")).expect("mkdir");
    std::fs::write(&node, b"elf").expect("node");
    let path = node.display().to_string();
    let scan = |cmdlines: &[&[u8]]| {
        let proc_dir = TempDir::new_in(dir.path()).expect("proc");
        for (i, cmdline) in cmdlines.iter().enumerate() {
            proc_entry(proc_dir.path(), 100 + i as u32, &node, cmdline);
        }
        let found = detect_runtime_binaries_from(proc_dir.path(), &root);
        assert_eq!(found.binaries, vec![path.clone()]);
        found.shell_report_only
    };
    let direct: &[u8] = b"/usr/bin/node\0/srv/npm/server.js\0";
    assert_eq!(scan(&[direct]), Vec::<String>::new());
    assert_eq!(scan(&[]), vec![path.clone()], "installed, but nobody knows how it is started");
    for launcher in [
        &b"npm start\0"[..],
        b"npm run start\0\0\0\0",
        b"node\0/usr/share/yarn/bin/yarn.js\0start\0",
        b"/usr/bin/node\0/usr/local/bin/pnpm\0start\0",
        b"PM2 v5.3.0: God Daemon (/root/.pm2)\0",
    ] {
        assert_eq!(scan(&[direct, launcher]), vec![path.clone()], "{:?}", String::from_utf8_lossy(launcher));
    }
}

#[test]
fn doctor_finds_installed_policies_of_older_versions() {
    let dir = TempDir::new().expect("tempdir");
    let write = |name: &str, text: &str| std::fs::write(dir.path().join(name), text).expect("write");
    write("60-haldir-anti-rce.yaml", "metadata:\n  name: \"haldir-anti-rce-enforce\"\nspec:\n");
    write("61-current.yaml", &enforce(&[FPM]));
    write("99-other.yaml", "metadata:\n  name: \"someone-else\"\n");
    let old = haldir_cli::doctor_tetragon::outdated_policies(dir.path());
    assert_eq!(old, vec![dir.path().join("60-haldir-anti-rce.yaml").display().to_string()]);
    assert!(haldir_cli::doctor_tetragon::outdated_policies(Path::new("/nonexistent")).is_empty());
}
