//! What goes on while a visitor is there: the time, the files that follow it, and his other sessions.

use super::logins::{Login, Session};
use super::overlay::BaseEntry;
use super::seed_log::auth_log;
use super::seed_proc::{loadavg, own_status, uptime};
use super::VirtualFs;
use crate::Moment;

pub(super) const LOGIN_LOG: &str = "/var/log/auth.log";

impl VirtualFs {
    /// Moves the clock of the machine on. The time of the login stays.
    pub fn set_time(&mut self, now_ms: u64, has_terminal: bool) {
        self.now = Moment::at(now_ms / 1_000).max(self.host.login);
        self.now_ms = now_ms;
        self.overlay.now = self.now;
        self.has_terminal = has_terminal;
        self.sessions = self.host.sessions(&self.others, self.now, has_terminal);
        let (host, now) = (&self.host, self.now);
        let (log, written) = auth_log(host, &self.sessions, now);
        let (pid, parent) = self.next_pid();
        let files = [
            ("/proc/uptime", uptime(host, now)),
            ("/proc/loadavg", loadavg(host, now, pid)),
            ("/proc/self/status", own_status(host, pid, parent)),
            (LOGIN_LOG, log),
        ];
        self.log_written = written;
        self.base.extend(files.map(|(path, content)| (path.to_owned(), BaseEntry::File(content))));
    }

    /// Frees what [`set_time`](Self::set_time) writes anew for the next line. The log takes some 40 KiB,
    /// and a session waits for its next line most of the time.
    pub fn rest(&mut self) {
        self.base.remove(LOGIN_LOG);
        self.sessions = Vec::new();
        self.others = Vec::new();
    }

    /// The other connections of the visitor. They count from the next [`set_time`](Self::set_time) on.
    pub fn set_other_logins(&mut self, others: Vec<Login>) {
        self.others = others;
    }

    /// Those who are logged in.
    pub(super) fn present(&self) -> impl Iterator<Item = &Session> {
        self.sessions.iter().filter(|session| session.end.is_none())
    }

    fn own_session(&self) -> Option<&Session> {
        self.sessions.iter().find(|session| session.is_own)
    }

    /// The number of a command that starts now, and of what starts it: the shell in a terminal, or
    /// `sshd`. It is higher than all that run.
    pub(super) fn next_pid(&self) -> (u64, u64) {
        let newest = self.sessions.last().map_or(0, |session| session.pids()[1]);
        let [sshd, shell] = self.own_session().map_or([1, 1], Session::pids);
        (self.host.numbered(self.now, 0).max(newest) + 9, if self.has_terminal { shell } else { sshd })
    }

    /// Its terminal as `ps` writes it.
    pub(super) fn own_terminal(&self) -> String {
        self.own_session().and_then(Session::terminal_name).unwrap_or_else(|| "?".to_owned())
    }

    /// Variables of the session in `cwd`.
    pub fn environment(&self, cwd: &str) -> String {
        self.host.environment(cwd, self.own_session().and_then(Session::terminal_name))
    }
}
