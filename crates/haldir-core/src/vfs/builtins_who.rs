//! Commands about users and times: `whoami`, `id`, `w`, `who`, `uptime`, `last`, `date`.

use std::fmt::Write as _;

use super::host::{DAY, HOUR, ShellHost};
use super::parser::{err_output, ok_output};
use super::{ShellOutput, VirtualFs};
use crate::Moment;

/// `Thu Dec 19 09:44`
fn day_and_minute(at: Moment) -> String {
    at.unix().get(..16).unwrap_or("").to_owned()
}

/// `09:44`
pub(super) fn minute(at: Moment) -> String {
    at.time().get(..5).unwrap_or("").to_owned()
}

impl VirtualFs {
    pub(super) fn cmd_id(&self, args: &[String]) -> ShellOutput {
        let host = &self.host;
        let mut letters = String::new();
        let mut name = host.user.as_str();
        for arg in args {
            match (arg.strip_prefix("--"), arg.strip_prefix('-')) {
                (Some("user"), _) => letters.push('u'),
                (Some("group"), _) => letters.push('g'),
                (Some("groups"), _) => letters.push('G'),
                (Some("name"), _) => letters.push('n'),
                (None, Some(short)) => letters.push_str(short),
                (Some(_), _) => {}
                (None, None) => name = arg,
            }
        }
        let Some(id) = host.uid_of(name) else {
            return err_output(&format!("id: '{name}': no such user\n"));
        };
        let has = |letter| letters.contains(letter);
        let groups = host.groups_of(name);
        let (group, group_name) = groups.first().cloned().unwrap_or_default();
        let list = |show: fn(&(usize, String)) -> String, separator| groups.iter().map(show).collect::<Vec<_>>().join(separator);
        ok_output(&match (has('u'), has('g'), has('G'), has('n')) {
            (true, _, _, true) => format!("{name}\n"),
            (true, ..) => format!("{id}\n"),
            (_, true, _, true) => format!("{group_name}\n"),
            (_, true, ..) => format!("{group}\n"),
            (_, _, true, true) => list(|(_, name)| name.clone(), " ") + "\n",
            (_, _, true, false) => list(|(id, _)| id.to_string(), " ") + "\n",
            _ => format!("uid={id}({name}) gid={group}({group_name}) groups={}\n", list(|(id, name)| format!("{id}({name})"), ",")),
        })
    }

    /// First line of `w`, and all of `uptime`.
    fn uptime_line(&self) -> String {
        let up = self.now.secs().saturating_sub(self.host.boot.secs());
        let (days, hours, minutes) = (up / DAY, up / HOUR % 24, up / 60 % 60);
        let days = match days {
            0 => String::new(),
            1 => "1 day, ".to_owned(),
            _ => format!("{days} days, "),
        };
        let hours = if hours > 0 { format!("{hours:>2}:{minutes:02}, ") } else { format!("{minutes} min, ") };
        let [one, five, fifteen] = self.host.load(self.now).map(|load| format!("{}.{:02}", load / 100, load % 100));
        format!(" {} up {days}{hours} 1 user,  load average: {one}, {five}, {fifteen}\n", self.now.time())
    }

    pub(super) fn cmd_uptime(&self, args: &[String]) -> ShellOutput {
        let up = self.now.secs().saturating_sub(self.host.boot.secs());
        match args.first().map(String::as_str) {
            None => ok_output(&self.uptime_line()),
            Some("-s" | "--since") => ok_output(&format!("{}\n", self.host.boot.sql())),
            Some("-p" | "--pretty") => {
                let parts = [(up / (7 * DAY), "week"), (up / DAY % 7, "day"), (up / HOUR % 24, "hour"), (up / 60 % 60, "minute")];
                let parts: Vec<String> = parts
                    .iter()
                    .filter(|(count, _)| *count > 0)
                    .map(|(count, unit)| format!("{count} {unit}{}", if *count == 1 { "" } else { "s" }))
                    .collect();
                ok_output(&format!("up {}\n", parts.join(", ")))
            }
            Some(other) => err_output(&format!("uptime: unrecognized option '{other}'\n")),
        }
    }

    /// This session is the only one. `w` asks systemd, which knows a session without a terminal too.
    pub(super) fn cmd_w(&self, args: &[String]) -> ShellOutput {
        let host = &self.host;
        let mut out = String::new();
        if !args.iter().any(|arg| matches!(arg.as_str(), "-h" | "--no-header")) {
            out = self.uptime_line() + "USER     TTY      FROM             LOGIN@   IDLE   JCPU   PCPU  WHAT\n";
        }
        let address = host.address.to_string();
        let (user, from) = (short(&host.user, 8), short(&address, 16));
        let since = minute(host.login);
        let _ = if self.has_terminal {
            writeln!(out, "{user:<8} pts/0    {from:<16} {since}    0.00s  0.03s  0.00s w")
        } else {
            writeln!(out, "{user:<8}          {from:<16} {since}           0.00s  0.02s sshd: {} [priv]", host.user)
        };
        ok_output(&out)
    }

    /// Reads `utmp`, which has only the sessions with a terminal.
    pub(super) fn cmd_who(&self, args: &[String]) -> ShellOutput {
        let host = &self.host;
        if args.iter().any(|arg| matches!(arg.as_str(), "-b" | "--boot")) {
            let boot = host.boot;
            return ok_output(&format!("         system boot  {} {}\n", boot.day(), minute(boot)));
        }
        if !self.has_terminal {
            return ok_output("");
        }
        let at = host.login;
        ok_output(&format!("{:<8} pts/0        {} {} ({})\n", host.user, at.day(), minute(at), host.address))
    }

    pub(super) fn cmd_last(&self) -> ShellOutput {
        let host = &self.host;
        let sessions = host.earlier_sessions();
        let mut lines = Vec::new();
        if self.has_terminal {
            let line = format!("{}   still logged in", last_line(&host.user, "pts/0", &host.address.to_string(), host.login));
            lines.push((host.login, line));
        }
        for session in &sessions {
            let end = session.start.after(session.minutes * 60);
            let line = last_line(host.owner(), "pts/0", &session.from.to_string(), session.start);
            let length = format!("({:02}:{:02})", session.minutes / 60, session.minutes % 60);
            lines.push((session.start, format!("{line} - {}  {length}", minute(end))));
        }
        // The file begins anew with the month.
        let begin = sessions.last().map_or(host.login, |session| session.start);
        if host.boot >= begin {
            let line = format!("{}   still running", last_line("reboot", "system boot", &host.kernel.release(), host.boot));
            lines.push((host.boot, line));
        }
        lines.sort_by_key(|(at, _)| std::cmp::Reverse(*at));
        let mut out: String = lines.iter().map(|(_, line)| format!("{line}\n")).collect();
        let [day, year] = [begin.unix().get(..19), begin.unix().get(24..)].map(|part| part.unwrap_or("").to_owned());
        let _ = write!(out, "\nwtmp begins {day} {year}\n");
        ok_output(&out)
    }

    /// `None` for what only a real `date` can do, such as reading a date.
    pub(super) fn cmd_date(&self, args: &[String]) -> Option<ShellOutput> {
        let now = self.now;
        let args: Vec<&str> = args.iter().map(String::as_str).filter(|arg| !matches!(*arg, "-u" | "--utc")).collect();
        let format = match args.as_slice() {
            [] => return Some(ok_output(&format!("{}\n", now.unix()))),
            ["-R" | "--rfc-email"] => "%a, %d %b %Y %H:%M:%S %z",
            ["-I"] => "%F",
            ["-Is" | "-Iseconds"] => "%FT%T%:z",
            [format] => format.strip_prefix('+')?,
            _ => return None,
        };
        let (day, time, unix) = (now.day(), now.time(), now.unix());
        let part = |text: &str, from: usize, to: usize| text.get(from..to).unwrap_or("").to_owned();
        let mut out = String::new();
        let mut rest = format;
        while let Some((before, after)) = rest.split_once('%') {
            out.push_str(before);
            let mut taken = 1;
            out.push_str(&match after.chars().next()? {
                'Y' => part(&day, 0, 4),
                'y' => part(&day, 2, 4),
                'm' => part(&day, 5, 7),
                'd' => part(&day, 8, 10),
                'F' => day.clone(),
                'T' => time.clone(),
                'R' => part(&time, 0, 5),
                'H' => part(&time, 0, 2),
                'M' => part(&time, 3, 5),
                'S' => part(&time, 6, 8),
                'a' => part(&unix, 0, 3),
                'b' | 'h' => part(&unix, 4, 7),
                's' => now.secs().to_string(),
                'Z' => "UTC".to_owned(),
                'z' => "+0000".to_owned(),
                ':' if after.starts_with(":z") => {
                    taken = 2;
                    "+00:00".to_owned()
                }
                '%' => "%".to_owned(),
                _ => return None,
            });
            rest = after.get(taken..)?;
        }
        Some(ok_output(&format!("{out}{rest}\n")))
    }
}

fn last_line(user: &str, terminal: &str, from: &str, at: Moment) -> String {
    format!("{:<8} {terminal:<12} {:<16} {}", short(user, 8), short(from, 16), day_and_minute(at))
}

/// What fits in a column. All that is cut here is ASCII.
fn short(text: &str, width: usize) -> &str {
    text.get(..width).unwrap_or(text)
}

impl ShellHost {
    /// `sshd` for this login, its unprivileged half, and the shell.
    pub(super) fn session_pids(&self) -> [u64; 3] {
        let first = self.pid_at(self.login);
        [first, first + 58, first + 59]
    }

    pub(super) fn shell_pid(&self) -> u64 {
        self.session_pids()[2]
    }
}
