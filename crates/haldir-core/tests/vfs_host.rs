//! The machine behind the fake shell: what it says about times, names and users agrees with itself,
//! on every node and at every time.

use std::net::IpAddr;
use std::sync::Arc;

use haldir_core::{
    BuiltinResult, Company, MAX_VFS_INODES, Moment, PassiveOnlySanitizer, ReaderKeys, ShellHost,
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
