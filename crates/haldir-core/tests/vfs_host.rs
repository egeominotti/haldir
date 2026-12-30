//! The machine behind the fake shell: what it says about times, names and users agrees with itself,
//! on every node and at every time.

use std::net::IpAddr;
use std::sync::Arc;

use haldir_core::{
    BuiltinResult, Company, Login, MAX_VFS_INODES, Moment, PassiveOnlySanitizer, ReaderKeys, ShellHost,
    VfsDelta, VirtualFs, Visit, detect_lateral_movement_command,
};

const HOUR: u64 = 3_600;
const DAY: u64 = 24 * HOUR;
/// 2026-12-30 18:28:05
const NOW: u64 = 1_798_655_285;

fn host(node: u8, user: &str, at: u64) -> Arc<ShellHost> {
    host_with(node, user, &["ubuntu", "root"], at)
}

fn host_with(node: u8, user: &str, accounts: &[&str], at: u64) -> Arc<ShellHost> {
    let key = |what: &str| format!("{what}-of-this-visitor");
    Arc::new(ShellHost::new(Visit {
        company: Arc::new(Company::of(&[node; 32])),
        keys: ReaderKeys { aws_key_id: key("id"), aws_secret: key("aws"), bearer: key("token"), api_key: key("password") },
        note: "note-of-this-visitor".to_owned(),
        user: user.to_owned(),
        accounts: accounts.iter().map(|name| (*name).to_owned()).collect(),
        address: IpAddr::from([203, 0, 113, 9]),
        port: 40_112,
        key: None,
        since_ms: at * 1_000,
    }))
}

/// What `find /` says to everybody but root.
const CLOSED: &str = "find: '/root': Permission denied\n";

struct Session {
    vfs: VirtualFs,
    cwd: String,
}

impl Session {
    fn on(host: &Arc<ShellHost>, at: u64) -> Self {
        let mut vfs = VirtualFs::of_host(Arc::clone(host), at * 1_000);
        vfs.set_time(at * 1_000, true);
        Self { vfs, cwd: host.home() }
    }

    fn run(&mut self, line: &str) -> String {
        match self.vfs.execute_builtin(&mut self.cwd, line) {
            BuiltinResult::Handled(out) => {
                let safe = PassiveOnlySanitizer::sanitize(&out.stdout, "").map(|_| ());
                assert_eq!(safe, Ok(()), "{line}:\n{}", out.stdout);
                out.stdout + &out.stderr
            }
            BuiltinResult::NeedsLlm => panic!("`{line}` is not answered here"),
        }
    }
}

/// Seconds of a time as `Moment::sql` and `Moment::iso` write it.
fn parse(text: &str) -> u64 {
    let number = |from: usize, to: usize| text[from..to].parse::<u64>().unwrap();
    let day = &text[..10];
    let mut days = (number(0, 4) - 1970) * 365 + (number(0, 4) - 1969) / 4 + (number(5, 7) - 1) * 28;
    while Moment::at(days * DAY).day().as_str() < day {
        days += 1;
    }
    assert_eq!(Moment::at(days * DAY).day(), day);
    days * DAY + number(11, 13) * HOUR + number(14, 16) * 60 + number(17, 19)
}

#[test]
fn every_clock_of_the_machine_shows_the_same_time() {
    for node in 0..40 {
        for at in [NOW, NOW + 37 * DAY, NOW + 400 * DAY, 1_735_689_599] {
            let mut sh = Session::on(&host(node, "ubuntu", at), at + 95);
            let now = at + 95;
            let up: f64 = sh.run("cat /proc/uptime").split(' ').next().unwrap().parse().unwrap();
            let boot = now - up as u64;
            assert!(up > 0.0 && (up as u64) < 91 * DAY, "{node}: up {up}");
            assert_eq!(sh.run("uptime -s"), format!("{}\n", Moment::at(boot).sql()));
            let uptime = sh.run("uptime");
            let days = up as u64 / DAY;
            let days = if days == 0 { String::new() } else { format!("{days} day") };
            assert!(uptime.starts_with(&format!(" {} up {days}", Moment::at(now).time())), "{uptime}");
            assert_eq!(sh.run("w").lines().next(), uptime.lines().next());
            let load = sh.run("cat /proc/loadavg");
            assert!(uptime.contains(&load.split(' ').take(3).collect::<Vec<_>>().join(", ")), "{uptime} {load}");
            assert_eq!(sh.run("date +%s"), format!("{now}\n"));
            assert_eq!(sh.run("date"), format!("{}\n", Moment::at(now).unix()));
            assert!(sh.run("who").contains(&Moment::at(at).sql()[..16]));

            // The kernel was built before it was started.
            let year = Moment::at(boot).day()[..4].to_owned();
            let version = sh.run("uname -v");
            let built = version.split_whitespace().last().unwrap();
            assert!(built <= year.as_str(), "{version} started in {year}");

            for line in sh.run("cat /var/log/auth.log").lines() {
                let time = parse(line);
                assert!(time <= at && time + 8 * DAY > at, "{node}: {line}");
            }
        }
    }
}

/// `ls -l` shows no year for what is younger than half a year, and nothing lies in the future.
#[test]
fn no_file_is_younger_than_the_moment_or_older_than_the_machine() {
    for node in 0..12 {
        for days in 0..30 {
            let at = NOW + days * 11 * HOUR;
            let mut sh = Session::on(&host(node, "ubuntu", at), at + 5);
            sh.run("touch /tmp/new");
            assert_eq!(sh.run("find / -mmin -0"), CLOSED, "a file of the future");
            let oldest = sh.run("find / -mtime +1200");
            assert_eq!(oldest, CLOSED, "older than Ubuntu 24.04: {oldest}");
            let since_login = sh.run("find /tmp /home /var/log/auth.log /etc -mmin -1");
            assert_eq!(since_login, "/tmp\n/tmp/new\n/var/log/auth.log\n");
            assert_eq!(sh.run("find /tmp/new -newer /etc/passwd"), "/tmp/new\n");
            let listed = sh.run("ls -l /tmp/new");
            assert!(listed.contains(&Moment::at(at).listed(Moment::at(at + 5))), "{listed}");
        }
    }
}

#[test]
fn a_date_is_listed_as_ls_does_it() {
    let now = Moment::at(NOW);
    assert_eq!(now.listed(now), "Dec 30 18:28");
    assert_eq!(now.before(200 * DAY).listed(now), "Jun 13  2026");
    assert_eq!(now.after(1).listed(now), "Dec 30  2026", "of the future");
    assert_eq!(now.unix(), "Wed Dec 30 18:28:05 UTC 2026");
}

/// The disk stays as it was from one day to the next; only what happened in between is new.
#[test]
fn a_file_does_not_change_its_date_from_day_to_day() {
    let listing = |at| Session::on(&host(5, "ubuntu", at), at).run("ls -l /etc /home");
    let days: Vec<String> = (0..10).map(|day| listing(NOW + day * DAY)).collect();
    let same = days.windows(2).filter(|pair| pair[0] == pair[1]).count();
    assert!(same >= 8, "{days:#?}");
}

#[test]
fn the_shell_is_that_of_the_user() {
    let host = host(3, "ubuntu", NOW);
    let mut sh = Session::on(&host, NOW);
    assert_eq!(sh.run("whoami"), "ubuntu\n");
    assert_eq!(sh.run("id"), "uid=1000(ubuntu) gid=1000(ubuntu) groups=1000(ubuntu),4(adm),27(sudo)\n");
    assert_eq!(sh.run("cd"), "");
    assert_eq!(sh.run("pwd"), "/home/ubuntu\n");
    assert!(sh.run("env").contains("\nHOME=/home/ubuntu\n"));
    assert_eq!(sh.run("sudo -n id"), "sudo: a password is required\n");

    let root = self::host(3, "root", NOW);
    let mut sh = Session::on(&root, NOW);
    assert_eq!(sh.run("id"), "uid=0(root) gid=0(root) groups=0(root)\n");
    assert_eq!(sh.run("cd"), "");
    assert_eq!(sh.run("pwd"), "/root\n");
    assert_eq!(sh.run("sudo whoami"), "root\n");
    assert!(sh.run("sudo -l").ends_with("(ALL : ALL) ALL\n"));
    sh.run("touch /root/mine");
    assert!(sh.run("ls -l /root/mine").contains(" root root "));
    assert!(sh.run("ls -l /home").contains(" ubuntu ubuntu "), "the app belongs to the service user");
}

/// What `ls -l` says about a file holds for every program.
#[test]
fn nobody_but_root_looks_into_what_belongs_to_root() {
    for node in 0..8 {
        let mut sh = Session::on(&host(node, "ubuntu", NOW), NOW);
        assert!(sh.run("ls -ld /root").starts_with("drwx------ "));
        // The sanitizer holds the whole path back, so it is in no list. Its name alone passes.
        assert!(sh.run("ls -l /etc").contains("\n-rw-r----- 1 root shadow "));
        assert!(!sh.run("find /etc").contains("shadow") && !sh.run("echo /etc/*").contains("shadow"));
        for (line, answer) in [
            ("ls /root", "ls: cannot open directory '/root': Permission denied\n"),
            ("ls -l /root/x", "ls: cannot access '/root/x': Permission denied\n"),
            ("cd /root", "cd: /root: Permission denied\n"),
            ("cat /root", "cat: /root: Permission denied\n"),
            ("cat /root/.bashrc", "cat: /root/.bashrc: Permission denied\n"),
            ("cat /root/*", "cat: /root/*: Permission denied\n"),
            ("cat /etc/shadow", "cat: /etc/shadow: Permission denied\n"),
            ("ls -l /etc/shadow", "ls: cannot access '/etc/shadow': Permission denied\n"),
            ("cat /etc/shado*", "cat: /etc/shadow: Permission denied\n"),
            ("head -1 /etc/shadow", "head: cannot open '/etc/shadow' for reading: Permission denied\n"),
            ("wc -l /etc/shadow", "wc: /etc/shadow: Permission denied\n"),
            ("grep root /etc/shadow", "grep: /etc/shadow: Permission denied\n"),
            ("grep -r '^root:.y' /etc /root", "grep: /root: Permission denied\n"),
            ("find /root", "/root\nfind: '/root': Permission denied\n"),
            ("find / -maxdepth 1 -name root", "/root\n"),
            ("find / -name root", "/root\nfind: '/root': Permission denied\n"),
            ("cp /etc/shadow /tmp/x", "cp: cannot open '/etc/shadow' for reading: Permission denied\n"),
            ("cp -r /root /tmp/x", "cp: cannot access '/root': Permission denied\n"),
            ("mv /etc/shadow /tmp/x", "mv: cannot move '/etc/shadow' to '/tmp/x': Permission denied\n"),
            ("rm -rf /root", "rm: cannot remove '/root': Permission denied\n"),
            ("rm /etc/shadow", "rm: cannot remove '/etc/shadow': Permission denied\n"),
            ("touch /root/x", "touch: cannot touch '/root/x': Permission denied\n"),
            ("mkdir -p /root/x", "mkdir: cannot create directory '/root/x': Permission denied\n"),
            ("echo x >> /etc/shadow", "bash: /etc/shadow: Permission denied\n"),
            ("ls /tmp", ""),
            ("pwd", "/home/ubuntu\n"),
        ] {
            assert_eq!(sh.run(line), answer, "{line}");
        }
        assert!(!sh.run("ls -R /").contains("/root:"));

        let mut root = Session::on(&host(node, "root", NOW), NOW);
        assert!(root.run("ls -la /root").contains(" .bash_history\n"));
        let shadow = root.run("cat /etc/shadow");
        let names = |text: &str| text.lines().map(|line| line.split(':').next().unwrap().to_owned()).collect::<Vec<_>>();
        assert_eq!(names(&shadow), names(&root.run("cat /etc/passwd")));
        assert!(shadow.lines().all(|line| line.split(':').count() == 9), "{shadow}");
        // `yescrypt`, as Ubuntu stores a password: 22 and 43 characters.
        let of_root: Vec<&str> = shadow.lines().next().unwrap().split(['$', ':']).collect();
        assert_eq!((of_root[2], of_root[3], of_root[4].len(), of_root[5].len()), ("y", "j9T", 22, 43), "{shadow}");
        let other = Session::on(&host(node + 1, "root", NOW), NOW).run("cat /etc/shadow");
        assert_ne!(other.lines().next(), shadow.lines().next());
    }
}

/// The log belongs to who writes it, and to those who may read logs.
#[test]
fn the_login_log_has_the_permissions_of_ubuntu() {
    let mut sh = Session::on(&host(1, "ubuntu", NOW), NOW);
    assert!(sh.run("ls -l /var/log/auth.log").starts_with("-rw-r----- 1 syslog adm "));
    assert!(sh.run("find /var/log/auth.log -ls").contains(" -rw-r-----   1 syslog   adm "));
    assert!(sh.run("tail -1 /var/log/auth.log").contains("ubuntu"));
    assert!(sh.run("cat /proc/self/status").contains("\nGroups:\t4 27 1000 \n"));
}

/// Somebody can let a visitor in as `backup`, which every Ubuntu has already.
#[test]
fn an_account_of_the_system_is_there_once() {
    let mut sh = Session::on(&host_with(1, "backup", &["backup", "ubuntu"], NOW), NOW);
    let passwd = sh.run("cat /etc/passwd");
    let mut names: Vec<&str> = passwd.lines().filter_map(|line| line.split(':').next()).collect();
    names.sort_unstable();
    assert!(names.windows(2).all(|pair| pair[0] != pair[1]), "{passwd}");
    assert!(passwd.contains("\nbackup:x:34:34:backup:/home/backup:/bin/bash\n") && passwd.contains("\nubuntu:x:1000:1000:"), "{passwd}");
    assert_eq!(sh.run("id"), "uid=34(backup) gid=34(backup) groups=34(backup),4(adm),27(sudo)\n");
    assert_eq!(sh.run("id ubuntu"), "uid=1000(ubuntu) gid=1000(ubuntu) groups=1000(ubuntu),4(adm),27(sudo)\n");
    assert_eq!(sh.run("id www-data"), "uid=33(www-data) gid=33(www-data) groups=33(www-data)\n");
    assert_eq!(sh.run("find /home -maxdepth 1 -user backup"), "/home/backup\n");
}

/// `sudo` lets the service user ask for one unit, which `ps` and `ss` show too.
#[test]
fn the_unit_of_the_app_is_the_process_of_the_app() {
    for node in 0..20 {
        let mut sh = Session::on(&host(node, "ubuntu", NOW), NOW);
        let sudo = sh.run("sudo -l");
        let unit = sudo.trim_end().rsplit(' ').next().unwrap();
        let status = sh.run(&format!("sudo systemctl status {unit}"));
        let pid = status.split("Main PID: ").nth(1).unwrap().split(' ').next().unwrap();
        let since = status.split("since ").nth(1).unwrap();
        let since = parse(&since[4..]);
        let process = sh.run("ps aux");
        let process = process.lines().find(|line| line.split_whitespace().nth(1) == Some(pid)).expect("in ps");
        let day = Moment::at(since).unix();
        let day = day[4..10].replace(' ', if day.as_bytes()[8] == b' ' { "0" } else { "" });
        assert!(process.contains(&day.replace("00", "0")) || since + DAY > NOW, "{day}: {process}");
        assert!(sh.run("ss -tlnp").contains(&format!("pid={pid},")));
        let program = process.split_whitespace().nth(10).unwrap();
        assert!(sh.run(&format!("ls -l {program}")).starts_with("-rwxr-xr-x 1 ubuntu ubuntu "));
        let other = sh.run("systemctl status nginx");
        assert_eq!(other, "Unit nginx.service could not be found.\n");
        assert!(sh.run(&format!("systemctl restart {unit}")).starts_with("Failed to restart "));
    }
}

/// What `ps` shows is what systemd knows, and what writes into the log.
#[test]
fn the_services_of_the_system_are_its_processes() {
    for node in 0..20 {
        let mut sh = Session::on(&host(node, "ubuntu", NOW), NOW);
        let processes = sh.run("ps aux");
        for (unit, program) in [
            ("ssh", "sshd: /usr/sbin/sshd -D [listener]"), ("sshd.service", "sshd: /usr/sbin/sshd -D [listener]"),
            ("cron", "/usr/sbin/cron -f"), ("dbus", "@dbus-daemon --system"), ("rsyslog", "/usr/sbin/rsyslogd"),
            ("systemd-logind", "/usr/lib/systemd/systemd-logind"), ("systemd-journald", "/usr/lib/systemd/systemd-journald"),
        ] {
            let status = sh.run(&format!("systemctl status {unit}"));
            let pid = status.split("Main PID: ").nth(1).and_then(|rest| rest.split(' ').next()).unwrap_or_else(|| panic!("{unit}: {status}"));
            let process = processes.lines().find(|line| line.split_whitespace().nth(1) == Some(pid)).expect("in ps");
            assert!(process.contains(program) && status.contains(program), "{unit}: {process}\n{status}");
            assert_eq!(sh.run(&format!("systemctl is-active {unit}")), "active\n");
        }
        let log = sh.run("cat /var/log/auth.log");
        assert!(log.contains("systemd-logind["), "{log}");
        let logind = processes.lines().find(|line| line.ends_with("systemd-logind")).and_then(|line| line.split_whitespace().nth(1)).unwrap();
        assert_eq!(log.matches("systemd-logind[").count(), log.matches(&format!("systemd-logind[{logind}]")).count());
    }
}

/// What a session changed is laid over the disk of the next one, which began later, belongs to
/// another user or to an updated Haldir.
#[test]
fn changes_of_an_earlier_session_fit_every_later_disk() {
    let mut old = VirtualFs::with_ubuntu_seed("secret", "note");
    let mut cwd = "/home/deploy".to_owned();
    for line in ["echo hello > /tmp/note", "mkdir /srv/app/new", "echo a > /srv/app/new/file", "rm /srv/app/.env", "rm -r /home/deploy/.ssh"] {
        assert!(matches!(old.execute_builtin(&mut cwd, line), BuiltinResult::Handled(out) if out.exit_code == 0), "{line}");
    }
    let mut deltas = old.export_overlay();
    // A folder where the disk has a file now, and a file where it has a folder.
    deltas.insert(0, VfsDelta::Mkdir { path: "/etc/passwd/x".to_owned() });
    deltas.insert(0, VfsDelta::WriteFile { path: "/etc".to_owned(), content: "x".to_owned() });
    for (node, user, at) in [(1, "ubuntu", NOW), (2, "root", NOW + 300 * DAY), (3, "ubuntu", 0)] {
        let mut sh = Session::on(&host(node, user, at), at);
        sh.vfs.restore_overlay(&deltas).expect("the rest is taken");
        assert_eq!(sh.run("cat /tmp/note /srv/app/new/file"), "hello\na\n");
        assert!(sh.run("cat /etc/passwd").contains("ubuntu:x:1000:"));
        let again = sh.vfs.export_overlay();
        let mut next = Session::on(&host(node, user, at + DAY), at + DAY);
        next.vfs.restore_overlay(&again).expect("a day later");
        assert_eq!(next.vfs.export_overlay(), again);
    }
    let mut strict = Session::on(&host(1, "ubuntu", NOW), NOW);
    assert!(strict.vfs.apply_deltas(&deltas).is_err(), "only a restored overlay is lenient");
}

/// The disk is small and the same size for all, so that a visitor can delete all of it and go on.
#[test]
fn the_whole_disk_can_be_deleted_within_the_limits() {
    for node in 0..60 {
        for user in ["ubuntu", "root"] {
            let mut sh = Session::on(&host(node, user, NOW), NOW);
            sh.run("rm -rf /bin /etc /home /lib /lib64 /opt /proc /root /run /sbin /srv /sys /tmp /usr /var /boot /dev /media /mnt");
            let used = sh.vfs.overlay_inode_count();
            assert!(used + 100 <= MAX_VFS_INODES, "node {node}: {used} of {MAX_VFS_INODES}");
        }
    }
}

/// Whatever the key file of a node is called: an event says that somebody has read it.
#[test]
fn reading_a_planted_file_is_noticed_on_every_node() {
    for node in 0..40 {
        let host = host(node, "ubuntu", NOW);
        let mut sh = Session::on(&host, NOW);
        let key = sh.run("ls ~/.ssh").lines().find(|name| !name.starts_with("config")).expect("a key").to_owned();
        for file in [&format!("~/.ssh/{key}"), key.as_str(), ".env", "config/database.yml"] {
            assert_eq!(detect_lateral_movement_command(&format!("cat {file}")), Some("credential_harvest"), "{file}");
        }
    }
}

#[test]
fn nothing_on_the_disk_is_held_back_by_the_sanitizer() {
    for node in 0..60 {
        for user in ["ubuntu", "root"] {
            let mut sh = Session::on(&host(node, user, NOW), NOW);
            for path in sh.run("find / -type f").lines().chain(["/etc/shadow"]) {
                if let Some(content) = sh.vfs.read_file(path) {
                    PassiveOnlySanitizer::sanitize(content, "").unwrap_or_else(|why| panic!("{node} {path}: {why}\n{content}"));
                }
            }
            for line in ["ps aux", "ps -ef", "ss -tulpan", "netstat -tulpan", "ip a", "ip r", "last", "sudo -l", "ls -laR /"] {
                sh.run(line);
            }
        }
    }
}

/// Neither the first second of the epoch nor the last one of `u64` stops the server.
#[test]
fn a_wrong_clock_does_not_stop_the_server() {
    for at in [0, 1, HOUR, u64::MAX / 1_000 - DAY] {
        for user in ["ubuntu", "root"] {
            let mut sh = Session::on(&host(9, user, at), at);
            for line in ["uptime", "w", "last", "ps aux", "ps -ef", "ls -laR /", "cat /var/log/auth.log", "ip a", "date"] {
                sh.run(line);
            }
        }
    }
}

/// Two processes never have one number, and a program has a higher one than the shell that started it.
#[test]
fn every_process_has_a_number_of_its_own() {
    for node in 0..60 {
        for hours in (0..900).step_by(29) {
            let at = NOW + hours * HOUR;
            let mut sh = Session::on(&host(node, "ubuntu", at), at + hours % 3 * 40);
            let listed = sh.run("ps -ef");
            let rows: Vec<Vec<&str>> = listed.lines().skip(1).map(|line| line.split_whitespace().collect()).collect();
            let mut pids: Vec<u64> = rows.iter().map(|row| row[1].parse().unwrap()).collect();
            let count = pids.len();
            pids.dedup();
            assert_eq!(pids.len(), count, "node {node} at {at}:\n{listed}");

            let status = sh.run("cat /proc/self/status");
            let number = |name: &str| status.lines().find_map(|line| line.strip_prefix(name)).unwrap().trim().parse::<u64>().unwrap();
            // Somebody else can be there, on another terminal.
            let own = rows.last().unwrap()[5];
            let shell = rows.iter().find(|row| row[5] == own && row.last() == Some(&"-bash")).unwrap();
            assert_eq!(number("PPid:").to_string(), shell[1], "{listed}");
            assert!(number("Pid:") > number("PPid:"), "{status}");
            let load = sh.run("cat /proc/loadavg");
            assert_eq!(load.trim().rsplit(' ').next().unwrap(), number("Pid:").to_string());
        }
    }
}

/// A command given to `ssh` has no shell above it, and no terminal.
#[test]
fn the_status_of_a_command_names_who_started_it() {
    let mut sh = Session::on(&host(3, "ubuntu", NOW), NOW);
    sh.vfs.set_time(NOW * 1_000, false);
    let listed = sh.run("ps -ef");
    let parent = listed.lines().find(|line| line.ends_with("ubuntu@notty")).unwrap().split_whitespace().nth(1).unwrap();
    assert!(sh.run("grep PPid /proc/self/status").ends_with(&format!("\t{parent}\n")), "{listed}");
}

/// Another login of the visitor of [`host`], some seconds before or after `NOW`.
fn login(since: i64, until: Option<i64>, has_terminal: bool) -> Login {
    let at = |secs: i64| NOW.saturating_add_signed(secs) * 1_000;
    let port = 41_000 + u16::try_from(since.rem_euclid(1_000)).unwrap();
    Login {
        user: "ubuntu".to_owned(), address: IpAddr::from([203, 0, 113, 9]), port, key: None,
        since_ms: at(since), until_ms: until.map(at), active_ms: at(since + 7), has_terminal,
    }
}

/// The visitor sees himself when he looks from a second window, and what he did a moment ago.
#[test]
fn the_other_sessions_of_a_visitor_are_on_the_machine_too() {
    // A node and a day on which nobody else is there.
    let mut sh = Session::on(&host(2, "ubuntu", NOW), NOW);
    assert_eq!(sh.run("who").lines().count(), 1);
    sh.vfs.set_other_logins(vec![login(-900, Some(-840), true), login(-300, None, true), login(-200, None, false), login(100, None, true)]);
    sh.vfs.set_time((NOW + 160) * 1_000, true);

    let who = sh.run("who");
    let clock = |secs: i64| Moment::at(NOW.saturating_add_signed(secs)).sql()[..16].to_owned();
    let row = |terminal, secs| format!("ubuntu   pts/{terminal}        {} (203.0.113.9)\n", clock(secs));
    assert_eq!(who, row(0, -300) + &row(1, 0) + &row(2, 100));
    let w = sh.run("w");
    assert!(w.contains(",  4 users,  load average"), "{w}");
    let rows: Vec<Vec<&str>> = w.lines().skip(2).map(|line| line.split_whitespace().collect()).collect();
    assert_eq!(rows.len(), 4, "{w}");
    assert_eq!((rows[0][1], rows[0][4], rows[0][7]), ("pts/0", "7:33", "-bash"), "{w}");
    assert_eq!((rows[2][1], rows[2][4], rows[2][7]), ("pts/1", "0.00s", "w"), "{w}");
    assert_eq!((rows[3][1], rows[3][4], rows[3][7]), ("pts/2", "53.00s", "-bash"), "{w}");
    assert!(sh.run("uptime").contains(",  4 users,  load"));
    assert!(sh.run("env").contains("\nSSH_TTY=/dev/pts/1\n"));

    let last = sh.run("last");
    let shown: Vec<&str> = last.lines().take(4).collect();
    for (line, (terminal, end)) in shown.iter().zip([(2, "still logged in"), (1, "still logged in"), (0, "still logged in"), (0, "(00:01)")]) {
        assert!(line.starts_with(&format!("ubuntu   pts/{terminal}  ")) && line.ends_with(end), "{last}");
    }

    let ps = sh.run("ps -ef");
    let count = |what: &str| ps.lines().filter(|line| line.ends_with(what)).count();
    assert_eq!((count("sshd: ubuntu [priv]"), count("sshd: ubuntu@notty"), count(" -bash"), count("sshd: ubuntu@pts/2")), (4, 1, 3, 1), "{ps}");
    assert_eq!(count("/usr/lib/systemd/systemd --user"), 1, "{ps}");
    let mut pids: Vec<&str> = ps.lines().map(|line| line.split_whitespace().nth(1).unwrap()).collect();
    pids.sort_unstable();
    assert!(pids.windows(2).all(|pair| pair[0] != pair[1]), "{ps}");
    let own = ps.lines().last().unwrap();
    assert!(own.contains(" pts/1 ") && own.ends_with("ps -ef"), "{ps}");
    assert_eq!(sh.run("ss -tn").matches("203.0.113.9:").count(), 4);

    let log = sh.run("cat /var/log/auth.log");
    assert_eq!(log.matches(" from 203.0.113.9 port ").count(), 5, "{log}");
    assert!(log.lines().any(|line| line.starts_with(&clock(-840).replace(' ', "T")) && line.ends_with("session closed for user ubuntu")), "{log}");
    assert_eq!(sh.run("find /var/log/auth.log -mmin -2"), "/var/log/auth.log\n");
}

/// Who is there keeps his terminal when somebody comes within the same second.
#[test]
fn the_first_one_has_the_first_terminal() {
    let mut sh = Session::on(&host(2, "ubuntu", NOW), NOW);
    let mut next = login(0, None, true);
    next.since_ms += 400;
    next.port = 1_030;
    next.until_ms = Some(NOW * 1_000 + 800);
    sh.vfs.set_other_logins(vec![next]);
    sh.vfs.set_time(NOW * 1_000 + 900, true);
    assert!(sh.run("w").contains("pts/0    203.0.113.9      18:28    0.00s  0.03s  0.00s w\n"));
    let last = sh.run("last");
    assert!(last.starts_with("ubuntu   pts/1 ") && last.lines().nth(1).unwrap().starts_with("ubuntu   pts/0 "), "{last}");
    // Nor does it change when the first one of two leaves.
    let mut first = login(-3, Some(0), true);
    first.until_ms = first.until_ms.map(|ms| ms + 700);
    sh.vfs.set_other_logins(vec![first]);
    sh.vfs.set_time(NOW * 1_000 + 900, true);
    assert!(sh.run("who").starts_with("ubuntu   pts/1 "));
}

/// What a visitor has read he reads again at the next login, with more below it.
#[test]
fn a_line_of_the_log_never_changes() {
    for node in 0..40 {
        let read = |at: u64| {
            let mut sh = Session::on(&host(node, "ubuntu", at), at + 5);
            (sh.run("cat /var/log/auth.log"), sh.run("last"), sh.run("uptime -s"))
        };
        // Wednesday evening, and the days until the file begins anew.
        let (mut log, mut last, mut boot) = read(NOW);
        let mut login = NOW;
        for hours in [1, 5, 14, 23, 28] {
            let (next_log, next_last, next_boot) = read(NOW + hours * HOUR);
            // All but the login itself, which is over the next time.
            let old = |log: &str| log.lines().filter(|line| parse(line) < login).map(str::to_owned).collect::<Vec<_>>();
            if boot == next_boot {
                assert_eq!(old(&log), old(&next_log), "node {node}, {hours} hours later");
                for line in last.lines().filter(|line| line.ends_with(')')) {
                    assert!(next_last.lines().any(|next| next == line), "node {node}, {hours} hours later: {line}\n{next_last}");
                }
            }
            (log, last, boot, login) = (next_log, next_last, next_boot, NOW + hours * HOUR);
        }
        // The cron job of every hour since Sunday, but not while the machine was off.
        assert!(log.matches("CRON[").count() > 100, "node {node}:\n{log}");
        let micros: Vec<&str> = log.lines().map(|line| line.split(['.', '+']).nth(1).unwrap()).collect();
        assert!(micros.iter().all(|part| part.len() == 6));
        let stamps: Vec<&str> = log.lines().map(|line| line.split(' ').next().unwrap()).collect();
        assert!(stamps.windows(2).all(|pair| pair[0] < pair[1]), "node {node}:\n{log}");
    }
}

/// Two people who are there at the same time have two terminals, and nobody comes at the same
/// minute every time.
#[test]
fn everybody_has_a_terminal_of_his_own() {
    let mut met = 0;
    for node in 0..60 {
        let mut sh = Session::on(&host(node, "ubuntu", NOW), NOW + 5);
        let last = sh.run("last");
        let day = |line: &str| line.get(43..49).unwrap().to_owned();
        let clock = |text: &str| text[..2].parse::<u64>().unwrap() * 60 + text[3..5].parse::<u64>().unwrap();
        let rows: Vec<(String, String, u64, u64)> = last
            .lines()
            .filter(|line| line.contains(" - ") && line.ends_with(')'))
            .map(|line| {
                let start = clock(&line[50..55]);
                let long = line.rsplit_once('(').unwrap().1;
                (line[9..14].to_owned(), day(line), start, start + clock(long))
            })
            .collect();
        for (at, a) in rows.iter().enumerate() {
            for b in &rows[at + 1..] {
                if a.1 == b.1 && a.2 < b.3 && b.2 < a.3 {
                    met += 1;
                    assert_ne!(a.0, b.0, "node {node}:\n{last}");
                }
            }
        }
        let mut starts: Vec<u64> = rows.iter().map(|row| row.2).collect();
        let count = starts.len();
        starts.sort_unstable();
        starts.dedup();
        assert!(starts.len() * 10 >= count * 8, "node {node}:\n{last}");
    }
    assert!(met > 0, "no two sessions at once on any node");
}

/// A file has the time of its last change, not that of the login, also for a later session.
#[test]
fn a_changed_file_has_the_time_of_the_change() {
    let mut sh = Session::on(&host(1, "ubuntu", NOW), NOW);
    let at = |sh: &mut Session, minutes: u64, line: &str| {
        sh.vfs.set_time((NOW + minutes * 60) * 1_000, true);
        sh.run(line)
    };
    let listed = |minutes: u64| format!(" {} ", Moment::at(NOW + minutes * 60).listed(Moment::at(NOW + 9_000)));
    at(&mut sh, 10, "mkdir /tmp/work");
    at(&mut sh, 20, "echo a > /tmp/work/a");
    at(&mut sh, 21, "echo a > /tmp/work/b");
    at(&mut sh, 30, "echo b >> /tmp/work/a");
    at(&mut sh, 40, "touch /tmp/work/b ~/.bashrc");
    at(&mut sh, 50, "echo c > /tmp/work/c");
    at(&mut sh, 60, "mv /tmp/work/c /tmp/c");
    at(&mut sh, 70, "rm /etc/hostname");
    let check = |sh: &mut Session| {
        for (path, minutes) in [("/tmp/work/a", 30), ("/tmp/work/b", 40), ("/home/ubuntu/.bashrc", 40), ("/tmp/c", 50), ("/tmp/work", 60), ("/etc", 70)] {
            let line = sh.run(&format!("ls -ld {path}"));
            assert!(line.contains(&listed(minutes)), "{path}: {line}, not {}", listed(minutes));
        }
        // To write into a file does not change its folder.
        assert!(!sh.run("ls -ld /home/ubuntu").contains(&listed(40)));
    };
    at(&mut sh, 80, "pwd");
    check(&mut sh);
    assert_eq!(sh.run("find /tmp/work/a -mmin +49 -mmin -51"), "/tmp/work/a\n");

    let stored = serde_json::to_string(&sh.vfs.export_overlay()).unwrap();
    let mut later = Session::on(&host(1, "ubuntu", NOW + 7_000), NOW + 7_000);
    later.vfs.restore_overlay(&serde_json::from_str::<Vec<VfsDelta>>(&stored).unwrap()).unwrap();
    later.vfs.set_time((NOW + 7_010) * 1_000, true);
    check(&mut later);

    // An older version has not stored any times.
    let mut deltas = sh.vfs.export_overlay();
    deltas.retain(|delta| !matches!(delta, VfsDelta::Times { .. }));
    let mut later = Session::on(&host(1, "ubuntu", NOW + 7_000), NOW + 7_000);
    later.vfs.restore_overlay(&deltas).unwrap();
    assert!(later.run("ls -l /tmp/c").contains(&format!(" {} ", Moment::at(NOW + 7_000).listed(Moment::at(NOW + 7_000)))));
}

/// `systemctl` lists what `ps` shows, and knows each unit of its list.
#[test]
fn systemctl_lists_the_units_that_run() {
    for node in 0..8 {
        let mut sh = Session::on(&host(node, "ubuntu", NOW), NOW);
        let list = sh.run("systemctl list-units --type=service --state=running");
        assert!(list.starts_with("  UNIT  "), "{list}");
        let units: Vec<&str> = list.lines().skip(1).take_while(|line| !line.is_empty()).map(|line| line.split_whitespace().next().unwrap()).collect();
        assert!(units.windows(2).all(|pair| pair[0] < pair[1]), "{list}");
        assert!(list.ends_with(&format!("\n\n{} loaded units listed.\n", units.len())), "{list}");
        let ps = sh.run("ps aux");
        for unit in &units {
            assert_eq!(sh.run(&format!("systemctl is-active {unit}")), "active\n", "{unit}");
            let status = sh.run(&format!("systemctl status {unit}"));
            let command = status.lines().last().unwrap().split_once(' ').unwrap().1.trim_start_matches([' ', '\u{2514}', '\u{2500}']);
            let command = command.split_once(' ').unwrap().1.trim_matches('"').trim();
            assert!(ps.contains(command), "{unit}: {command}\n{ps}");
        }
        let app = sh.run("sudo -l").trim_end().rsplit(' ').next().unwrap().to_owned();
        assert!(units.contains(&format!("{app}.service").as_str()), "{list}");

        // Everything, with sockets, folders and sessions.
        let all = sh.run("systemctl");
        assert_eq!(all, sh.run("systemctl list-units"));
        for part in ["ssh.socket ", "-.mount ", "multi-user.target ", "session-", "user@1000.service ", "To show all installed unit files use"] {
            assert!(all.contains(part), "{part}: {all}");
        }
        let count = all.lines().skip(1).take_while(|line| !line.is_empty()).count();
        assert!(all.contains(&format!("\n{count} loaded units listed. Pass --all")), "{all}");
        assert_eq!(sh.run("systemctl --failed"), "  UNIT LOAD ACTIVE SUB DESCRIPTION\n\n0 loaded units listed.\n");
        assert_eq!(sh.run("systemctl is-system-running"), "running\n");
    }
}

#[test]
fn date_knows_the_usual_letters() {
    let mut sh = Session::on(&host(1, "ubuntu", NOW), NOW);
    for (format, shown) in [
        ("%A, %d %B %Y", "Wednesday, 30 December 2026"), ("%e|%j|%u|%w|%C", "30|364|3|3|20"), ("%I:%M %p", "06:28 PM"),
        ("%l|%k|%P", " 6|18|pm"), ("%c", "Wed Dec 30 18:28:05 2026"), ("%x %X", "12/30/26 18:28:05"), ("%D %r", "12/30/26 06:28:05 PM"),
        ("a%nb%tc", "a\nb\tc"), ("%s", "1798655285"),
    ] {
        assert_eq!(sh.run(&format!("date '+{format}'")), format!("{shown}\n"), "{format}");
    }
    for (at, number) in [(1_830_297_600, "001"), (1_835_395_200, "060"), (1_835_481_600, "061"), (1_861_833_600, "366")] {
        assert_eq!(Session::on(&host(1, "ubuntu", at), at).run("date +%j"), format!("{number}\n"));
    }
    let night = NOW / DAY * DAY + 60;
    let mut sh = Session::on(&host(1, "ubuntu", night), night);
    assert_eq!(sh.run("date '+%I %l %k %p'"), "12 12  0 AM\n");
    sh.vfs.set_time(night * 1_000 + 250, true);
    let nanos = sh.run("date +%N");
    assert!(nanos.len() == 10 && nanos.starts_with("250"), "{nanos}");
}

/// `df` and `free` say in other words what stands in `/proc`.
#[test]
fn the_sizes_of_the_machine_are_those_in_proc() {
    for node in 0..40 {
        let mut sh = Session::on(&host(node, "ubuntu", NOW), NOW);
        let memory = sh.run("cat /proc/meminfo");
        let kib = |name: &str| memory.lines().find_map(|line| line.strip_prefix(name)).unwrap().split_whitespace().next().unwrap().parse::<u64>().unwrap();
        let numbers = |text: &str| text.split_whitespace().filter_map(|word| word.parse::<u64>().ok()).collect::<Vec<_>>();
        let free = sh.run("free");
        assert!(free.starts_with("               total        used        free      shared  buff/cache   available\nMem:    "), "{free}");
        let [total, used, unused, _shared, cache, available] = numbers(free.lines().nth(1).unwrap())[..] else { panic!("{free}") };
        assert_eq!((total, unused, available), (kib("MemTotal:"), kib("MemFree:"), kib("MemAvailable:")));
        assert_eq!((used, cache), (total - available, kib("Buffers:") + kib("Cached:")));
        assert_eq!(free.lines().nth(2).unwrap(), "Swap:              0           0           0");
        assert_eq!(numbers(sh.run("free -m").lines().nth(1).unwrap())[0], total / 1_024);
        assert!(sh.run("free -h").lines().nth(1).unwrap().contains("Gi "));

        let mounts = sh.run("cat /proc/mounts");
        let table = sh.run("df");
        let rows: Vec<Vec<&str>> = table.lines().skip(1).map(|line| line.split_whitespace().collect()).collect();
        assert!(rows.iter().any(|row| row[5] == "/" && row[0].starts_with("/dev/")), "{table}");
        for row in &rows {
            let mount = mounts.lines().find(|line| line.split(' ').nth(1) == Some(row[5])).unwrap();
            assert_eq!(mount.split(' ').next().unwrap(), row[0]);
            let [size, used, left] = [1, 2, 3].map(|at| row[at].parse::<u64>().unwrap());
            assert!(used + left <= size && left > 0, "{table}");
            // Without a size it is half of the memory.
            if row[5] == "/dev/shm" {
                assert_eq!(size, total / 2, "{table}");
            }
            if let Some((_, rest)) = mount.split_once(",size=") {
                assert_eq!(rest.split('k').next().unwrap(), row[1]);
            }
        }
        let human = sh.run("df -h");
        assert!(human.starts_with("Filesystem      Size  Used Avail Use% Mounted on\n"), "{human}");
        assert_eq!(human.lines().count(), rows.len() + 1);
        let root = human.lines().find(|line| line.ends_with(" /")).unwrap();
        assert_eq!(sh.run("df -h /home"), format!("Filesystem      Size  Used Avail Use% Mounted on\n{root}\n"));
        // The home of the visitor takes less than what is used.
        assert!(root.split_whitespace().nth(1).unwrap().ends_with('G'), "{human}");
    }
}
