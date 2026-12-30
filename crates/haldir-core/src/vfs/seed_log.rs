//! What earlier sessions have left on the fake machine: the login log and the history of the shell.

use std::fmt::Write as _;
use std::net::Ipv4Addr;

use super::host::{DAY, ShellHost};
use crate::Moment;

/// An earlier login of somebody who works on the machine.
pub(super) struct Session {
    pub(super) start: Moment,
    pub(super) minutes: u64,
    pub(super) from: Ipv4Addr,
}

impl ShellHost {
    /// The last logins before this one, newest first. All of them use the account of the app.
    pub(super) fn earlier_sessions(&self) -> Vec<Session> {
        let mut sessions: Vec<Session> = ["login a", "login b", "login c", "login d"]
            .iter()
            .map(|what| {
                let every = self.company.number(&format!("{what} every"), 3, 12);
                let minutes = self.company.number(&format!("{what} for"), 3, 95);
                let last = self.last_time(what, every);
                // One that would still go on is not there yet.
                let is_over = last.after(minutes * 60 + 180) < self.login;
                let start = if is_over { last } else { last.before(every * DAY) };
                let [a, b, c, _] = self.company.app.address.octets();
                let from = Ipv4Addr::new(a, b, c, self.company.choose(what, [201, 202, 214, 230]));
                Session { start, minutes, from }
            })
            .collect();
        sessions.sort_by_key(|session| std::cmp::Reverse(session.start));
        sessions
    }

    /// Of the person who used a session: type and fingerprint of the key.
    fn key_of(&self, session: &Session) -> String {
        let digest = blake3::hash(format!("{}{}", self.company.name, session.from).as_bytes());
        let text = base64::Engine::encode(&base64::engine::general_purpose::STANDARD_NO_PAD, digest.as_bytes());
        format!("ED25519 SHA256:{text}")
    }
}

/// `/var/log/auth.log` as rsyslog of Ubuntu 24.04 writes it. It begins anew every Sunday.
pub(super) fn auth_log(host: &ShellHost) -> String {
    let c = &host.company;
    let (login, unit, folder) = (host.login, &host.app.unit, &host.app.folder);
    // 1970-01-04 was a Sunday.
    let begin = Moment::at((login.secs() / DAY).saturating_sub(3) / 7 * 7 * DAY + 3 * DAY);
    let mut lines: Vec<(Moment, String)> = Vec::new();
    let (sshd, logind) = (host.sshd_pid(), host.service_pid("/usr/lib/systemd/systemd-logind"));
    lines.push((host.boot.after(12), format!("sshd[{sshd}]: Server listening on 0.0.0.0 port 22.")));
    lines.push((host.boot.after(12), format!("sshd[{sshd}]: Server listening on :: port 22.")));
    // The hourly job of cron, at minute 17.
    for hour in 0..=6 {
        let at = Moment::at(login.secs() / 3_600 * 3_600 + 17 * 60 + 1).before(hour * 3_600);
        let cron = format!("CRON[{}]: pam_unix(cron:session): session", host.pid_at(at));
        lines.push((at, format!("{cron} opened for user root(uid=0) by root(uid=0)")));
        lines.push((at, format!("{cron} closed for user root")));
    }
    let owner = host.owner();
    let mut opened = |at: Moment, user: &str, how: &str| {
        let uid = host.uid_of(user).unwrap_or(0);
        let pid = host.pid_at(at);
        lines.push((at, format!("sshd[{pid}]: Accepted {how}")));
        lines.push((at, format!("sshd[{pid}]: pam_unix(sshd:session): session opened for user {user}(uid={uid}) by {user}(uid=0)")));
        lines.push((at, format!("systemd-logind[{logind}]: New session {} of user {user}.", session_number(host, at))));
    };
    let sessions = host.earlier_sessions();
    for session in &sessions {
        let port = c.number(&session.start.iso(), 40_000, 65_000);
        let how = format!("publickey for {owner} from {} port {port} ssh2: {}", session.from, host.key_of(session));
        opened(session.start, owner, &how);
    }
    let (user, from, port) = (&host.user, host.address, host.port);
    match &host.key {
        Some(key) => opened(login, user, &format!("publickey for {user} from {from} port {port} ssh2: {key}")),
        None => opened(login, user, &format!("password for {user} from {from} port {port} ssh2")),
    }
    for session in &sessions {
        let end = session.start.after(session.minutes * 60);
        let used = session.start.after((session.minutes * 30).min(140));
        let sudo = format!("sudo: {owner:>8} : TTY=pts/0 ; PWD={folder} ; USER=root ; COMMAND=/usr/bin/systemctl status {unit}");
        lines.push((used, sudo));
        let pid = host.pid_at(session.start);
        lines.push((end, format!("sshd[{pid}]: pam_unix(sshd:session): session closed for user {owner}")));
    }
    lines.retain(|(at, _)| (begin..=login).contains(at));
    // Stable, so that lines of the same second stay in their order.
    lines.sort_by_key(|(at, _)| *at);
    let mut text = String::with_capacity(lines.len() * 128);
    for (number, (at, line)) in lines.iter().enumerate() {
        let micros = number as u64 * 17_239 + c.number(&at.iso(), 0, 90_000);
        let _ = writeln!(text, "{}T{}.{micros:06}+00:00 {} {line}", at.day(), at.time(), c.app.name);
    }
    text
}

/// systemd counts the sessions since the boot, those of cron too.
pub(super) fn session_number(host: &ShellHost, at: Moment) -> u64 {
    at.secs().saturating_sub(host.boot.secs()) / 3_600 + 2
}

pub(super) fn bash_history(host: &ShellHost, user: &str) -> String {
    let (c, app) = (&host.company, &host.app);
    let (folder, unit) = (&app.folder, &app.unit);
    let (db, cache) = (&c.db.name, c.fqdn(&c.cache));
    let sudo = if user == "root" { "" } else { "sudo " };
    let mut lines = vec![
        format!("cd {folder}"),
        c.choose("history 1", ["ls -la", "ll", "ls", "git status", "git log --oneline | head"]).to_owned(),
        format!("{sudo}systemctl status {unit}"),
    ];
    let mut more = vec![
        format!("ssh {db}"),
        format!("{sudo}journalctl -u {unit} -n {}", c.choose("journal lines", [50, 100, 200, 300])),
        format!("psql -h {} -U {} {}", c.fqdn(&c.db), c.db_user, c.database),
        format!("redis-cli -h {cache} ping"),
        format!("vi config/database.yml && {sudo}systemctl restart {unit}"),
        format!("tail -n {} /var/log/auth.log", c.number("tail lines", 20, 90)),
        format!("curl -sI localhost:{} | head -1", app.port),
        format!("scp {}:/tmp/{}.sql.gz /tmp/", db, c.database),
        format!("du -sh {folder}"),
        format!("{sudo}apt list --upgradable | wc -l"),
        format!("ps aux | grep {}", app.program),
        format!("ss -tlnp | grep {}", app.port),
        format!("ping -c 3 {}", c.cache.name),
        format!("dig +short {}", c.fqdn(&c.vault)),
        format!("less {folder}/README.md"),
        format!("ls -la {folder}/config"),
        format!("{sudo}systemctl daemon-reload"),
        format!("ssh {}", c.cluster.name),
        format!("grep {} /etc/hosts", c.vault.name),
        "git pull --ff-only".to_owned(),
        "git diff HEAD~1 --stat".to_owned(),
    ];
    for turn in 0..6 {
        let at = c.number(&format!("history line {turn}"), 0, more.len() as u64) as usize;
        lines.push(more.swap_remove(at.min(more.len() - 1)));
    }
    lines.push(c.choose("history last", ["exit", "df -h", "free -m", "uptime", "logout"]).to_owned());
    lines.join("\n") + "\n"
}
