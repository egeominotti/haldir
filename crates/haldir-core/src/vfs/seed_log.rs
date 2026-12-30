//! What earlier sessions have left on the fake machine: the login log and the history of the shell.

use std::fmt::Write as _;

use super::host::{HOUR, ShellHost};
use super::logins::{Session, week_of};
use crate::Moment;

/// `/var/log/auth.log` as rsyslog of Ubuntu 24.04 writes it until `now`, and the time of its last
/// line. A line that was there stays as it was, whoever looks and whenever.
pub(super) fn auth_log(host: &ShellHost, sessions: &[Session], now: Moment) -> (String, Moment) {
    let c = &host.company;
    let begin = week_of(now);
    let mut lines: Vec<(Moment, String)> = Vec::new();
    let (sshd, logind) = (host.sshd_pid(), host.service_pid("/usr/lib/systemd/systemd-logind"));
    lines.push((host.boot.after(12), format!("sshd[{sshd}]: Server listening on 0.0.0.0 port 22.")));
    lines.push((host.boot.after(12), format!("sshd[{sshd}]: Server listening on :: port 22.")));
    // The hourly job of cron, at minute 17, but not while the machine started again.
    for hour in begin.secs() / HOUR..=now.secs() / HOUR {
        let at = Moment::at(hour * HOUR + 17 * 60 + 1);
        if !(host.boot.before(60)..host.boot.after(60)).contains(&at) {
            let cron = format!("CRON[{}]: pam_unix(cron:session): session", host.numbered(at, 2));
            lines.push((at, format!("{cron} opened for user root(uid=0) by root(uid=0)")));
            lines.push((at, format!("{cron} closed for user root")));
        }
    }
    for Session { user, from, port, key, start, end, terminal, pid, number, .. } in sessions {
        let uid = host.uid_of(user).unwrap_or(0);
        let (method, key) = key.as_ref().map_or(("password", String::new()), |key| ("publickey", format!(": {key}")));
        lines.push((*start, format!("sshd[{pid}]: Accepted {method} for {user} from {from} port {port} ssh2{key}")));
        lines.push((*start, format!("sshd[{pid}]: pam_unix(sshd:session): session opened for user {user}(uid={uid}) by {user}(uid=0)")));
        lines.push((*start, format!("systemd-logind[{logind}]: New session {number} of user {user}.")));
        // Of the visitor it is not kept what he did.
        if *from != host.address && let Some(terminal) = terminal {
            let used = start.after(c.number(&format!("sudo {}", start.secs()), 20, 170));
            let (folder, unit) = (&host.app.folder, &host.app.unit);
            let sudo = format!("sudo: {user:>8} : TTY=pts/{terminal} ; PWD={folder} ; USER=root ; COMMAND=/usr/bin/systemctl status {unit}");
            lines.push((used, sudo));
        }
        if let Some(end) = end {
            lines.push((*end, format!("sshd[{pid}]: pam_unix(sshd:session): session closed for user {user}")));
        }
    }
    lines.retain(|(at, _)| (begin..=now).contains(at));
    // Stable, so that lines of the same second stay in their order.
    lines.sort_by_key(|(at, _)| *at);
    let mut text = String::with_capacity(lines.len() * 128);
    let (mut second, mut place) = (begin, 0);
    for (at, line) in &lines {
        place = if *at == second { place + 1 } else { 0 };
        second = *at;
        let micros = (place * 17_239 + c.number(&at.iso(), 0, 90_000)).min(999_999);
        let _ = writeln!(text, "{}T{}.{micros:06}+00:00 {} {line}", at.day(), at.time(), c.app.name);
    }
    (text, second)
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
