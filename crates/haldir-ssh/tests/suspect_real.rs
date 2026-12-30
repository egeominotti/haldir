//! The honeypot through the eyes of a visitor who has read its source and compares what a few nodes
//! tell him. Real servers on loopback and a real client.

mod machine;
mod suspect;

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use haldir_core::{
    CanaryEngine, CanaryKind, EnforcementAction, EnforcementCommand, HaldirConfig, KeyRing, reader_key_ids,
};
use haldir_ssh::register_ssh_env_canaries;
use russh::keys::ssh_key::LineEnding;
use russh::keys::{Algorithm, EcdsaCurve, HashAlg, PrivateKey, PublicKey};
use russh::{Preferred, client};
use suspect::{HostKey, Node, Visitor, iso, masked, month, now_secs, offered, secs};
use tokio::io::{AsyncBufReadExt, BufReader};

const NODES: u8 = 8;
const VISITOR: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 23);

/// What everybody types first.
const FIRST_COMMANDS: [&str; 33] = [
    "uname -a", "hostname", "hostname -f", "hostname -I", "id", "whoami", "pwd", "w", "who", "uptime", "last", "date",
    "cat /etc/hosts", "cat /etc/hostname", "cat /etc/passwd", "cat /proc/version", "cat /proc/uptime",
    "cat /proc/loadavg", "ls -la", "ls -la /", "ls -la /home", "ps aux", "ps -ef", "ss -tnp", "ss -tlnp", "netstat -antp",
    "ip a", "ip route", "sudo -l", "env", "cat ~/.bash_history", "cat ~/.bashrc", "tail -20 /var/log/auth.log",
];

/// And in the folder of the app.
const APP_COMMANDS: [&str; 4] = ["ls -la", "cat .env", "cat README.md", "cat config/database.yml"];

/// Lines, or parts of them, that a real Ubuntu 24.04 prints on every machine too.
const REAL: &[(&str, &str)] = &[
    ("total #", "first line of every ls -l"),
    ("drwx", "owner, size and date of a directory, with the name that every Linux has for it"),
    ("crw-rw-rw-", "a device"),
    ("/usr/sbin/nologin", "a system account of the package base-passwd"),
    ("root:x:#:#:root:/root:/bin/bash", "base-passwd"),
    ("sync:x:#:#:sync:/bin:/bin/sync", "base-passwd"),
    ("/usr/bin/false", "a system account without a shell"),
    ("#.#.#.# localhost", "/etc/hosts of the installer"),
    ("dev ", "ip route, with one of the names that udev gives to an interface"),
    ("scope global dynamic", "ip a"),
    ("ip#-", "/etc/hosts of the installer"),
    ("LOOPBACK,UP,LOWER_UP", "ip a"),
    ("link/loopback", "ip a"),
    ("scope host lo", "ip a"),
    ("scope host noprefixroute", "ip a"),
    ("valid_lft", "ip a"),
    ("mtu # qdisc", "ip a, apart from the name of the interface"),
    ("USER PID %CPU", "heading of ps"),
    ("UID PID PPID", "heading of ps"),
    ("[", "a thread of the kernel in ps"),
    ("/sbin/init", "process 1"),
    ("/usr/lib/systemd/", "started by systemd on every Ubuntu"),
    ("@dbus-daemon", "started by systemd on every Ubuntu"),
    ("/usr/sbin/cron", "started by systemd on every Ubuntu"),
    ("/usr/sbin/rsyslogd", "started by systemd on every Ubuntu"),
    ("/usr/lib/polkit-#/polkitd", "started by systemd on every Ubuntu"),
    ("/sbin/agetty", "the login on the console"),
    ("sshd: /usr/sbin/sshd -D [listener]", "sshd"),
    ("(sd-pam)", "session of a user"),
    ("USER TTY FROM", "heading of w"),
    ("up # days, #:#, # user, load average:", "uptime"),
    ("up # days, # min, # user, load average:", "uptime"),
    ("Recv-Q Send-Q", "heading of ss and netstat"),
    ("Active Internet connections", "heading of netstat"),
    ("%lo:#", "systemd-resolved"),
    ("#.#.#.#:# #.#.#.#:*", "sshd and the port of the app, whose number differs"),
    ("[::]:#", "sshd"),
    (":::# :::* LISTEN", "sshd"),
    ("ESTAB # # #.#.#.#:# #.#.#.#:#", "the connection of the visitor, whom root alone can see the process of"),
    ("ESTABLISHED -", "the same in netstat"),
    ("(ALL : ALL) ALL", "sudo -l"),
    ("env_reset, mail_badpass, secure_path=", "sudo -l"),
    ("reboot system boot #.#.#-#-generic", "last"),
    ("wtmp begins", "last"),
    ("SHELL=/bin/bash", "env"),
    ("PATH=/usr/local/sbin:", "env"),
    ("LANG=C.UTF-#", "env"),
    ("XDG_", "env"),
    ("SHLVL=#", "env"),
    ("DBUS_SESSION_BUS_ADDRESS=", "env"),
    ("_=/usr/bin/env", "env"),
    ("SSH_C", "env, with the address of the visitor himself"),
    ("Linux version #.#.#-#-generic (buildd@lcy#-amd#-#)", "/proc/version of the kernels of Ubuntu 24.04"),
    ("#.# #.#", "/proc/uptime and /proc/loadavg"),
    ("alias l", "a line of the .bashrc that every account gets"),
    ("PID TTY TIME CMD", "heading of ps"),
    ("pts/# #:#:# ", "the shell of the visitor and ps itself"),
    ("Name: cat", "/proc/self/status"),
    ("Umask:", "/proc/self/status"),
    ("State: R (running)", "/proc/self/status"),
    ("Tgid:", "/proc/self/status"),
    ("Pid:", "/proc/self/status"),
    ("Uid:", "/proc/self/status"),
    ("Gid:", "/proc/self/status"),
    ("Groups:", "/proc/self/status"),
    ("Threads:", "/proc/self/status"),
    ("Seccomp:", "/proc/self/status"),
    ("production:", "config/database.yml of every Rails app"),
    ("adapter: postgresql", "config/database.yml of every Rails app"),
    ("port: #", "config/database.yml of every Rails app"),
    ("pool: #", "config/database.yml of every Rails app"),
    ("dr-xr-xr-x # root root # ", "/proc"),
    ("uid=#(root) gid=#(root) groups=#(root)", "id of root"),
];

/// Root has the same name and the same home on every machine.
const REAL_FOR_ROOT: &[&str] = &[
    "root", "/root", "USER=root", "LOGNAME=root", "HOME=/root", "PWD=/root",
    "root # # # #:# ? #:#:# ps -ef",
    "root # # # #:# ? #:#:# sshd: root@notty",
    "root pts/# #-#-# #:# (#.#.#.#)",
    "root pts/# #.#.#.# #:# #.#s #.#s #.#s w",
    "tcp # # #.#.#.#:# #.#.#.#:# ESTABLISHED #/sshd",
];

fn is_real(user: &str, line: &str) -> bool {
    // Nothing but punctuation: a bracket, or the end of a block.
    !line.contains(|c: char| c.is_alphanumeric())
        || line.parse::<u64>().is_ok()
        || REAL.iter().any(|(part, _)| if *part == "[" { line.contains(" [") && line.ends_with(']') } else { line.contains(part) })
        || (user == "root" && (REAL_FOR_ROOT.contains(&line) || line.starts_with("-rw------- # root root #") && line.ends_with(".bash_history")))
        || line.split_whitespace().next().is_some_and(|word| word.len() < 2 && line.len() < 3)
        // The date, which is the same for all of them.
        || line.ends_with(" UTC #") && !line.contains("Linux")
}

/// Every command with its output.
async fn look_around(visitor: &mut Visitor) -> Vec<(String, String)> {
    let mut seen = Vec::new();
    for command in FIRST_COMMANDS {
        seen.push((command.to_owned(), visitor.run(command).await));
    }
    let app = visitor.app_folder().await;
    for command in APP_COMMANDS {
        seen.push((command.to_owned(), visitor.run(&format!("cd {app} && {command}")).await));
    }
    seen
}

/// Lines that more than half of the nodes print, although no real machine would.
#[tokio::test]
async fn no_line_of_a_node_stands_on_the_other_nodes() {
    for as_root in [false, true] {
        let mut on: BTreeMap<String, BTreeSet<u8>> = BTreeMap::new();
        let mut commands: BTreeMap<String, String> = BTreeMap::new();
        for number in 0..NODES {
            let node = Node::start(number, None);
            let login = if as_root { node.root_login() } else { node.service_login() };
            let mut visitor = node.login(VISITOR, login).await;
            let user = visitor.user.clone();
            let mut seen = look_around(&mut visitor).await;
            const TYPED: [&str; 5] = ["w", "who", "ps", "history", "cat /proc/self/status"];
            let screen = visitor.type_in(&TYPED).await;
            // `history` lists what he typed himself.
            let is_own = |line: &str| line.trim_start().split_once("  ").is_some_and(|(_, line)| TYPED.contains(&line));
            let screen = screen.lines().filter(|line| !is_own(line)).collect::<Vec<_>>().join("\n");
            seen.push(("a terminal".to_owned(), screen));
            for (command, output) in seen {
                assert!(!output.to_lowercase().contains("haldir"), "{command}: {output}");
                assert!(!output.contains("command not found"), "{command}: {output}");
                for line in output.lines().map(masked).filter(|line| !is_real(&user, line)) {
                    commands.entry(line.clone()).or_insert_with(|| command.clone());
                    on.entry(line).or_default().insert(number);
                }
            }
            node.stop().await;
        }
        let told: Vec<String> = on
            .iter()
            .filter(|(_, nodes)| nodes.len() > usize::from(NODES) / 2)
            .map(|(line, nodes)| format!("{} of {NODES}: `{}`: {line}", nodes.len(), commands[line]))
            .collect();
        assert!(told.is_empty(), "as root: {as_root}\n{}", told.join("\n"));
    }
}

/// The first day in `ls -l` whose line ends in `name`.
fn listed(listing: &str, name: &str) -> u64 {
    let line = listing.lines().find(|line| line.ends_with(&format!(" {name}"))).unwrap_or_else(|| panic!("no {name}: {listing}"));
    listed_at(line).unwrap_or_else(|| panic!("no date: {line}"))
}

/// `Dec 30 19:04` is within the last half year, `Nov  8  2025` is older.
fn listed_at(line: &str) -> Option<u64> {
    let words: Vec<&str> = line.split_whitespace().collect();
    let at = words.windows(3).find(|w| {
        w[0].len() == 3 && "JanFebMarAprMayJunJulAugSepOctNovDec".contains(w[0]) && w[1].parse::<u8>().is_ok()
    })?;
    let (month, day) = (month(at[0]), at[1].parse().ok()?);
    if !at[2].contains(':') {
        return Some(secs(at[2].parse().ok()?, month, day, "0:0"));
    }
    let now = now_secs();
    let year = 1970 + i64::try_from(now / 31_556_952).ok()?;
    [year + 1, year, year - 1].into_iter().map(|year| secs(year, month, day, at[2])).find(|at| *at <= now + 40 * 86_400)
}

/// `Tue May 26 13:00:45 UTC 2026`
fn dated(text: &str) -> u64 {
    let words: Vec<&str> = text.split_whitespace().collect();
    let [.., mon, day, clock, _utc, year] = words[..] else { panic!("no date: {text}") };
    secs(year.parse().expect("year"), month(mon), day.parse().expect("day"), clock)
}

/// All clocks of a machine tell one story, which began in the past.
#[tokio::test]
async fn the_dates_of_a_node_fit_together() {
    for number in 0..NODES {
        let node = Node::start(number, None);
        let mut v = node.login(VISITOR, node.service_login()).await;
        let now = now_secs();
        let near = |at: u64, to: u64, what: &str| assert!(at.abs_diff(to) <= 90, "node {number}: {what}: {at}, not {to}");

        near(dated(v.run("date").await.trim()), now, "date");
        let boot = iso(v.run("uptime -s").await.trim());
        assert!(boot < now, "node {number} boots tomorrow");
        let up: f64 = v.run("cat /proc/uptime").await.split(' ').next().and_then(|up| up.parse().ok()).expect("uptime");
        near(now - up as u64, boot, "/proc/uptime");
        let uptime = v.run("uptime").await;
        let days = uptime.split(" up ").nth(1).and_then(|rest| rest.split(" day").next()?.parse::<u64>().ok()).unwrap_or(0);
        assert_eq!(days, (now - boot) / 86_400, "{uptime}");
        assert_eq!(v.run("w").await.lines().next().map(masked), Some(masked(&uptime)));
        let load = v.run("cat /proc/loadavg").await;
        let load = load.split(' ').next().expect("load");
        assert!(uptime.contains(&format!("load average: {load},")), "{uptime} {load}");

        let version = v.run("uname -v").await;
        let built = dated(version.trim());
        assert!(built < boot, "node {number}: its kernel is younger than its boot");
        assert!(v.run("cat /proc/version").await.contains(version.trim()));
        assert!(v.run("uname -a").await.contains(version.trim()));

        // The app started after the machine, and `ps` and systemd agree on it.
        let app = v.app_folder().await;
        let all = v.run("ps aux").await;
        let own: Vec<&str> = all.lines().find(|line| line.contains(&app)).expect("app").split_whitespace().collect();
        let history = v.run("cat ~/.bash_history /root/.bash_history").await;
        let unit = history.lines().find_map(|line| line.split("systemctl status ").nth(1)).expect("the unit is in the history").trim();
        let status = v.run(&format!("systemctl status {unit}")).await;
        assert!(status.contains(&format!("Main PID: {} ", own[1])), "{status}\n{own:?}");
        let since = status.split("since ").nth(1).and_then(|rest| rest.split(';').next()).expect("since");
        let started = iso(&since[4..]);
        assert!(boot <= started && started <= now, "node {number}: the app started before the machine: {since}");

        // Nothing on the disk is younger than now or older than the installation.
        let installed = listed(&v.run("ls -l /etc").await, "hostname");
        for folder in ["/", "/etc", "/home", "/var/log", "~", "~/.ssh", &app, &format!("{app}/config")] {
            for line in v.run(&format!("ls -la {folder}")).await.lines() {
                if let Some(at) = listed_at(line) {
                    assert!(at <= now + 60, "node {number}: {folder}: in the future: {line}");
                    assert!(at + 86_400 >= installed, "node {number}: {folder}: older than the machine: {line}");
                }
            }
        }
        let log = v.run("cat /var/log/auth.log").await;
        let times: Vec<u64> = log.lines().map(|line| iso(&line[..19])).collect();
        // It begins anew every Sunday, so early on that day only his own login is in it.
        assert!(times.len() >= 3 && times.is_sorted(), "{log}");
        assert!(times.iter().all(|at| (installed..=now + 1).contains(at)), "{log}");
        let me = log.lines().rfind(|line| line.contains("Accepted ")).expect("a login");
        assert!(me.contains(&format!("for {} from {VISITOR} port ", v.user)), "his own login is the last one: {me}");
        near(iso(&me[..19]), now, "his own login");
        let last = v.run("last").await;
        assert!(!last.contains(&VISITOR.to_string()), "a session without a terminal is not in wtmp: {last}");
        assert!(v.type_in(&["last"]).await.contains("still logged in"));
        node.stop().await;
    }
}

/// Whoever logs in finds himself everywhere.
#[tokio::test]
async fn the_shell_follows_the_user() {
    let node = Node::start(1, None);
    let host = {
        let mut root = node.login(VISITOR, node.root_login()).await;
        let host = root.run("hostname").await.trim().to_owned();
        assert_eq!(root.run("whoami; echo ~; pwd; echo $HOME").await, "root\n/root\n/root\n/root\n");
        assert!(root.run("id").await.starts_with("uid=0(root) "));
        assert!(root.run("sudo -l").await.contains(&format!("User root may run the following commands on {host}:\n    (ALL")));
        assert!(root.run("cat /proc/self/status").await.contains("\nUid:\t0\t0\t0\t0\n"));
        assert!(root.type_in(&["pwd"]).await.contains(&format!("root@{host}:~# ")));
        host
    };
    let mut other = node.login(VISITOR, node.service_login()).await;
    let user = other.user.clone();
    assert_eq!(other.run("whoami; echo ~; pwd; echo $HOME").await, format!("{user}\n/home/{user}\n/home/{user}\n/home/{user}\n"));
    assert!(other.run("id").await.starts_with(&format!("uid=1000({user}) ")));
    assert!(other.run("sudo -l").await.contains(&format!("User {user} may run the following commands on {host}:\n")));
    assert!(other.run("grep 1000 /etc/passwd").await.starts_with(&format!("{user}:x:1000:1000:")));
    assert!(other.run("ls -ld ~").await.contains(&format!(" {user} {user} ")));
    let screen = other.type_in(&["w", "who", "tty_is_not_a_command", "ps", "history"]).await;
    assert!(screen.contains(&format!("{user}@{host}:~$ ")), "{screen}");
    assert!(screen.contains(&format!("({VISITOR})")), "who: {screen}");
    let typed: Vec<&str> = screen.lines().filter(|line| line.trim_start().starts_with(|c: char| c.is_ascii_digit())).collect();
    assert!(typed.last().is_some_and(|line| line.ends_with("  history")), "{screen}");
    // A shell that nobody types in keeps no history, and is in none.
    assert!(!typed.iter().any(|line| line.contains("sudo -l")), "{screen}");
    assert_eq!(other.run("history").await, "");
    node.stop().await;
}

/// Words that look like a secret.
fn secrets(text: &str) -> BTreeSet<String> {
    // The name of a bucket is long, but no secret.
    let lines = text.lines().filter(|line| !line.contains("_BUCKET="));
    let words = lines.flat_map(|line| line.split(|c: char| !(c.is_ascii_alphanumeric() || "-_+".contains(c))));
    // Every key file of OpenSSH begins with the same 48 bytes, which name its format.
    let is_secret = |word: &&str| word.len() >= 20 && word.contains(|c: char| c.is_ascii_digit()) && !word.starts_with("b3BlbnNzaC1rZXkt");
    words.filter(is_secret).map(str::to_owned).collect()
}

/// Whoever uses a key later is the one who took it, so nobody gets the key of another one.
#[tokio::test]
async fn every_visitor_takes_keys_of_his_own() {
    let node = Node::start(3, None);
    let mut taken = Vec::new();
    for visitor in [Ipv4Addr::new(198, 51, 100, 1), Ipv4Addr::new(198, 51, 100, 2), Ipv4Addr::new(198, 51, 100, 1)] {
        let mut v = node.login(visitor, node.service_login()).await;
        let app = v.app_folder().await;
        let files: Vec<String> = ["cat .env", "cat config/database.yml", "cat README.md", "cat ~/.ssh/*"].map(|cat| format!("cd {app}; {cat}")).into();
        let mut found = Vec::new();
        for file in &files {
            found.push(secrets(&v.run(file).await));
        }
        assert!(found.iter().all(|keys| !keys.is_empty()), "{files:?}: {found:?}");
        taken.push(found);
    }
    for (first, second) in taken[0].iter().zip(&taken[1]) {
        let same: Vec<_> = first.intersection(second).collect();
        assert!(same.is_empty(), "two visitors were given {same:?}");
    }
    assert_eq!(taken[0], taken[2], "one visitor always finds the same");
    // An AWS key id is no password.
    assert!(!taken[0][1].iter().any(|word| word.starts_with("AKIA")), "{:?}", taken[0][1]);
    assert!(taken[0][0].iter().any(|word| word.starts_with("AKIA")), "{:?}", taken[0][0]);

    // The events say who had the keys, and using one names its owner, wherever it is used.
    let first: IpAddr = "198.51.100.1".parse().expect("address");
    let given = reader_key_ids(&node.secret, first);
    let password = taken[0][1].iter().next().expect("a password").clone();
    let mut thief = node.login(Ipv4Addr::new(198, 51, 100, 99), node.service_login()).await;
    let _ = thief.run(&format!("psql postgres://app:{password}@10.0.0.1/x")).await;
    let events = node.store.load_events_async(None, 0, 100).await.expect("events").events;
    let of_first: Vec<_> = events.iter().filter(|event| event.record.actor.ip() == Some(first)).collect();
    assert!(!of_first.is_empty(), "whoever reads the files leaves an event");
    assert!(of_first.iter().all(|event| event.given_keys == given), "{of_first:?}");
    let used = events.iter().find(|event| event.record.canary_id.is_some_and(|id| given.contains(&id)));
    assert_eq!(used.and_then(|event| event.record.actor.ip()), Some("198.51.100.99".parse().expect("address")));
    node.stop().await;
}

const KEX_96: &str = "sntrup761x25519-sha512@openssh.com,curve25519-sha256,curve25519-sha256@libssh.org,\
ecdh-sha2-nistp256,ecdh-sha2-nistp384,ecdh-sha2-nistp521,ext-info-s,kex-strict-s-v00@openssh.com";
const KEX_99: &str = "sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com,mlkem768x25519-sha256,\
curve25519-sha256,curve25519-sha256@libssh.org,ecdh-sha2-nistp256,ecdh-sha2-nistp384,ecdh-sha2-nistp521,\
ext-info-s,kex-strict-s-v00@openssh.com";
const KEX_10: &str = "mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com,\
curve25519-sha256,curve25519-sha256@libssh.org,ecdh-sha2-nistp256,ecdh-sha2-nistp384,ecdh-sha2-nistp521,\
ext-info-s,kex-strict-s-v00@openssh.com";
const KEX_107: &str = "mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com,\
ecdh-sha2-nistp384,ecdh-sha2-nistp521,curve25519-sha256,curve25519-sha256@libssh.org,ecdh-sha2-nistp256,\
ext-info-s,kex-strict-s-v00@openssh.com";
const CTR_FIRST: &str = "chacha20-poly1305@openssh.com,aes128-ctr,aes192-ctr,aes256-ctr,aes128-gcm@openssh.com,aes256-gcm@openssh.com";
const GCM_FIRST: &str = "chacha20-poly1305@openssh.com,aes128-gcm@openssh.com,aes256-gcm@openssh.com,aes128-ctr,aes192-ctr,aes256-ctr";
const MACS: &str = "hmac-sha2-256-etm@openssh.com,hmac-sha2-512-etm@openssh.com,hmac-sha1-etm@openssh.com,hmac-sha2-256,hmac-sha2-512,hmac-sha1";
const HOST_KEYS: &str = "rsa-sha2-512,rsa-sha2-256,ecdsa-sha2-nistp256,ssh-ed25519";

/// What a node offers when the RSA key of its first start is made, which happens in the background.
async fn offered_with_rsa(node: &Node) -> BTreeMap<&'static str, Vec<String>> {
    let started = Instant::now();
    loop {
        let lists = offered(node.connect(VISITOR).await).await;
        if lists["host key"].len() == 4 || started.elapsed() > Duration::from_secs(60) {
            return lists;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// `myproposal.h` and `servconf.c` of each version, without what `russh` lacks (umac) and without the
/// groups of Diffie-Hellman, whose cost before a login is too high.
#[tokio::test]
async fn the_algorithms_are_those_of_the_version_in_the_banner() {
    for (banner, kex, ciphers) in [
        (None, KEX_96, CTR_FIRST),
        (Some("SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13"), KEX_96, CTR_FIRST),
        (Some("SSH-2.0-OpenSSH_9.8"), KEX_96, CTR_FIRST),
        (Some("SSH-2.0-OpenSSH_9.9p1 Ubuntu-3ubuntu3"), KEX_99, CTR_FIRST),
        (Some("SSH-2.0-OpenSSH_10.0p2 Debian-7"), KEX_10, GCM_FIRST),
        (Some("SSH-2.0-OpenSSH_10.7"), KEX_107, GCM_FIRST),
    ] {
        let node = Node::start(5, banner);
        let lists = offered_with_rsa(&node).await;
        let of = |name: &str| lists[name].join(",");
        assert_eq!(of("kex"), kex, "{banner:?}");
        assert_eq!(of("host key"), HOST_KEYS, "{banner:?}");
        assert_eq!((of("cipher"), of("cipher back")), (ciphers.to_owned(), ciphers.to_owned()), "{banner:?}");
        assert_eq!((of("mac"), of("mac back")), (MACS.to_owned(), MACS.to_owned()), "{banner:?}");
        assert_eq!((of("compression"), of("compression back")), ("none,zlib@openssh.com".to_owned(), "none,zlib@openssh.com".to_owned()), "{banner:?}");
        node.stop().await;
    }
}

/// The host key that a client sees who accepts only `algorithm`.
async fn host_key(node: &Node, algorithm: Algorithm) -> PublicKey {
    let preferred = Preferred { key: vec![algorithm].into(), ..Preferred::default() };
    let config = Arc::new(client::Config { preferred, ..client::Config::default() });
    let (seen, mut key) = tokio::sync::mpsc::channel(1);
    let _session = client::connect_stream(config, node.connect(VISITOR).await, HostKey(seen)).await.expect("ssh");
    key.recv().await.expect("a key")
}

/// A real server has three keys and keeps them. Whoever knows a node by its Ed25519 key finds it again.
#[tokio::test]
async fn a_node_keeps_its_host_keys() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = |name: &str| dir.path().join(format!("ssh_host_{name}_key"));
    let paths = ["ed25519", "ecdsa", "rsa"].map(path);
    let old = PrivateKey::random(&mut russh::keys::key::safe_rng(), Algorithm::Ed25519).expect("key");
    std::fs::write(&paths[0], old.to_openssh(LineEnding::LF).expect("pem")).expect("write");
    let read = || paths.clone().map(|path| std::fs::read(&path).unwrap_or_else(|err| panic!("{}: {err}", path.display())));

    let node = Node::start_in(dir, &paths[0], 4, None);
    assert_eq!(offered_with_rsa(&node).await["host key"].join(","), HOST_KEYS);
    let kept = read();
    for path in &paths {
        let mode = std::os::unix::fs::PermissionsExt::mode(&std::fs::metadata(path).expect("metadata").permissions());
        assert!(mode & 0o777 == 0o600 || *path == paths[0], "{}: {mode:o}", path.display());
    }
    let algorithms = [Algorithm::Ed25519, Algorithm::Ecdsa { curve: EcdsaCurve::NistP256 }, Algorithm::Rsa { hash: Some(HashAlg::Sha512) }];
    let mut seen = Vec::new();
    for (algorithm, file) in algorithms.iter().zip(&kept) {
        let key = host_key(&node, algorithm.clone()).await;
        let stored = PrivateKey::from_openssh(file).expect("a key of OpenSSH");
        assert_eq!(key.key_data(), stored.public_key().key_data(), "{algorithm}");
        seen.push(key);
    }
    assert_eq!(seen[0].key_data(), old.public_key().key_data());

    // The next start has all of them from the first connection on.
    let dir = node.stop().await;
    let node = Node::start_in(dir, &paths[0], 4, None);
    assert_eq!(offered(node.connect(VISITOR).await).await["host key"].join(","), HOST_KEYS);
    for (algorithm, before) in algorithms.iter().zip(&seen) {
        assert_eq!(host_key(&node, algorithm.clone()).await.key_data(), before.key_data(), "{algorithm}");
    }
    assert_eq!(read(), kept);
    node.stop().await;
}

/// Without the other keys a node is easier to recognise, but it still does its work.
#[tokio::test]
async fn a_node_starts_without_the_other_host_keys() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = |name: &str| dir.path().join(format!("ssh_host_{name}_key"));
    let (ed25519, ecdsa) = (path("ed25519"), path("ecdsa"));
    std::fs::write(&ecdsa, "not a key").expect("write");
    std::fs::create_dir(path("rsa")).expect("folder");
    let node = Node::start_in(dir, &ed25519, 4, None);
    assert_eq!(offered(node.connect(VISITOR).await).await["host key"], ["ssh-ed25519"]);
    assert_eq!(std::fs::read(&ecdsa).expect("read"), b"not a key", "somebody else's file");
    node.stop().await;
}

/// Before each visitor had keys of his own, all of a node took the same two. They still tell on him.
#[tokio::test]
async fn keys_taken_from_an_older_version_are_still_known() {
    let node = Node::start(6, None);
    let mut older = CanaryEngine::new(KeyRing::new(1, node.secret, vec![]), Vec::new());
    let planted = register_ssh_env_canaries(&mut older, &node.secret);
    for (visitor, token, kind) in [
        (Ipv4Addr::new(198, 51, 100, 7), planted.aws_canary.token, CanaryKind::AwsAccessKey),
        (Ipv4Addr::new(198, 51, 100, 8), planted.semantic_nonce, CanaryKind::SemanticNonce),
    ] {
        let mut thief = node.login(visitor, node.service_login()).await;
        let _ = thief.run(&format!("echo {token}")).await;
        let events = node.store.load_events_async(None, 0, 100).await.expect("events").events;
        let of_thief = events.iter().map(|event| &event.record).find(|event| event.actor.ip() == Some(IpAddr::V4(visitor)));
        assert_eq!(of_thief.and_then(|event| event.canary_kind), Some(kind));
    }
    node.stop().await;
}

/// Nobody who looks after a server still runs the first release of 2024.
#[test]
fn the_default_banner_is_that_of_a_patched_server() {
    let banner = HaldirConfig::default().ssh.banner;
    assert!(banner.starts_with("SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13."), "{banner}");
    for file in ["haldir.example.toml", "crates/haldir-cli/src/init_render.rs"] {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..").join(file);
        assert!(std::fs::read_to_string(path).expect(file).contains(&format!("banner = \"{banner}\"")), "{file}");
    }
}

/// Lines that a blocked visitor reads instead of a banner.
async fn tarpit_lines(node: &Node, count: usize) -> Vec<String> {
    let now_ms = now_secs() * 1_000;
    let action = EnforcementAction::DropIp { ip: IpAddr::V4(VISITOR), ttl_secs: 600 };
    node.ban_table.apply(&EnforcementCommand::new(action, None, 1, now_ms, 600), now_ms);
    let mut reader = BufReader::new(node.connect(VISITOR).await);
    let mut lines = Vec::new();
    while lines.len() < count {
        let mut line = String::new();
        assert!(reader.read_line(&mut line).await.expect("line") > 0, "closed after {} lines", lines.len());
        assert!(line.ends_with("\r\n") && line.len() <= 255, "RFC 4253 section 4.2: {line:?}");
        assert!(!line.starts_with("SSH-"), "{line:?}");
        lines.push(line.trim_end().to_owned());
    }
    lines
}

#[tokio::test]
async fn the_tarpit_says_nothing_that_two_nodes_have_in_common() {
    let (one, two) = (Node::start(1, None), Node::start(2, None));
    let (a, b) = (tarpit_lines(&one, 200).await, tarpit_lines(&two, 200).await);
    let pieces = |lines: &[String]| -> BTreeSet<String> {
        lines.iter().flat_map(|line| line.as_bytes().windows(6).map(|w| String::from_utf8_lossy(w).into_owned()).collect::<Vec<_>>()).collect()
    };
    let same: Vec<String> = pieces(&a).intersection(&pieces(&b)).cloned().collect();
    assert!(same.len() < 5, "{same:?}");
    // No counter, no fixed beginning and no fixed length.
    let starts: BTreeSet<&str> = a.iter().filter_map(|line| line.get(..2)).collect();
    let lengths: BTreeSet<usize> = a.iter().map(String::len).collect();
    assert!(starts.len() > 100 && lengths.len() > 10, "{} beginnings, {} lengths", starts.len(), lengths.len());
    one.stop().await;
    two.stop().await;
}
