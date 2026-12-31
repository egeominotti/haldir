//! Who is and was on the machine: those who work with it, and the visitor with each of his
//! connections. `w`, `who`, `last`, `ps`, `ss` and the login log all read this one list.

use std::net::{IpAddr, Ipv4Addr};

use super::host::{DAY, HOUR, ShellHost};
use crate::Moment;

/// Another connection of the visitor, open or closed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Login {
    pub user: String,
    pub address: IpAddr,
    pub port: u16,
    /// See [`Visit::key`](super::Visit::key).
    pub key: Option<String>,
    pub since_ms: u64,
    pub until_ms: Option<u64>,
    /// When the last line was typed.
    pub active_ms: u64,
    pub has_terminal: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Session {
    pub(super) user: String,
    pub(super) from: IpAddr,
    pub(super) port: u16,
    pub(super) key: Option<String>,
    pub(super) start: Moment,
    /// The same in milliseconds, to know who was there when somebody came. `u64::MAX`: still there.
    ms: (u64, u64),
    /// `None` while it goes on.
    pub(super) end: Option<Moment>,
    pub(super) active: Moment,
    /// The number after `pts/`.
    pub(super) terminal: Option<usize>,
    /// The one in which the commands run.
    pub(super) is_own: bool,
    /// As `systemd-logind` counts them.
    pub(super) number: u64,
    /// Of the `sshd` that belongs to root. The others follow from it.
    pub(super) pid: u64,
    /// Number and start of `systemd --user`. All sessions of a user that overlap share one.
    pub(super) manager: (u64, Moment),
}

impl Session {
    /// The half of `sshd` that belongs to the user, and the shell.
    pub(super) const fn pids(&self) -> [u64; 2] {
        [self.pid + 57, self.pid + 60]
    }

    pub(super) fn terminal_name(&self) -> Option<String> {
        self.terminal.map(|number| format!("pts/{number}"))
    }
}

/// The day on which the login log begins anew, a Sunday as 1970-01-04.
pub(super) fn week_of(now: Moment) -> Moment {
    if now.secs() < 3 * DAY {
        return Moment::at(0);
    }
    Moment::at((now.secs() / DAY - 3) / 7 * 7 * DAY + 3 * DAY)
}

/// The first day of the month, on which the file behind `last` begins anew.
pub(super) fn month_of(now: Moment) -> Moment {
    let day = now.day().get(8..).and_then(|day| day.parse().ok()).unwrap_or(1);
    Moment::at((now.secs() / DAY + 1).saturating_sub(day) * DAY)
}

impl ShellHost {
    /// This login, as another connection of the same visitor sees it.
    pub fn as_login(&self) -> Login {
        Login {
            user: self.user.clone(), address: self.address, port: self.port, key: self.key.clone(),
            since_ms: self.since_ms, until_ms: None, active_ms: self.since_ms, has_terminal: false,
        }
    }

    /// The number of a process that starts at `at`. Those of the sessions, of the app and of cron
    /// take turns, so that no two processes ever have the same, and all come after the services.
    pub(super) fn numbered(&self, at: Moment, turn: u64) -> u64 {
        (self.pid_at(at) + 12).next_multiple_of(3) + turn
    }

    /// The people who work here log in every few days, all of them with the account of the app.
    fn colleagues(&self, from: Moment, now: Moment) -> Vec<Session> {
        let c = &self.company;
        let first = from.max(self.installed.after(DAY)).secs() / DAY;
        let mut sessions = Vec::new();
        for who in ["login a", "login b", "login c", "login d"] {
            let every = c.number(&format!("{who} every"), 3, 12);
            let phase = c.number(&format!("{who} day"), 0, every);
            let [a, b, net, _] = c.app.address.octets();
            let address = Ipv4Addr::new(a, b, net, c.choose(who, [201, 202, 214, 230]));
            for day in (first..=now.secs() / DAY).filter(|day| (day + phase).is_multiple_of(every)) {
                let part = |what: &str, low, high| c.number(&format!("{who} {what} {day}"), low, high);
                let start = Moment::at(day * DAY + part("at", 7 * HOUR, 18 * HOUR));
                let end = start.after(part("for", 180, 5_700));
                // Nobody was there while the machine started again.
                if start > now || (start < self.boot.after(60) && end.after(60) > self.boot) {
                    continue;
                }
                sessions.push(Session {
                    user: self.owner().to_owned(),
                    from: IpAddr::V4(address),
                    port: u16::try_from(part("port", 40_000, 60_999)).unwrap_or(40_000),
                    key: Some(self.key_of(address)),
                    start,
                    ms: (start.secs().saturating_mul(1_000), end.secs().saturating_mul(1_000)),
                    end: Some(end).filter(|end| *end <= now),
                    active: start.after(part("last line", 0, end.secs() - start.secs())).min(now),
                    terminal: Some(0),
                    is_own: false, number: 0, pid: 0, manager: (0, start),
                });
            }
        }
        sessions
    }

    /// Of the person who works at `address`: type and fingerprint of the key.
    fn key_of(&self, address: Ipv4Addr) -> String {
        let digest = blake3::hash(format!("{}{address}", self.company.name).as_bytes());
        let text = base64::Engine::encode(&base64::engine::general_purpose::STANDARD_NO_PAD, digest.as_bytes());
        format!("ED25519 SHA256:{text}")
    }

    /// All sessions until `now` that a file or a command can show, the oldest first.
    pub(super) fn sessions(&self, others: &[Login], now: Moment, has_terminal: bool) -> Vec<Session> {
        // Everybody comes once within 13 days, so that there always is a last one.
        let shown = week_of(now).min(month_of(now)).before(13 * DAY);
        let mut all = self.colleagues(shown.min(self.boot).max(now.before(180 * DAY)), now);
        let secs = |ms: u64| Moment::at(ms / 1_000);
        for login in others.iter().filter(|login| (self.boot..=now).contains(&secs(login.since_ms))) {
            let start = secs(login.since_ms);
            let until_ms = login.until_ms.map(|ms| ms.max(login.since_ms));
            all.push(Session {
                user: login.user.clone(), from: login.address, port: login.port, key: login.key.clone(),
                start, ms: (login.since_ms, until_ms.unwrap_or(u64::MAX)), end: until_ms.map(secs).filter(|end| *end <= now).map(|end| end.max(start)), active: secs(login.active_ms).clamp(start, now.max(start)),
                terminal: login.has_terminal.then_some(0),
                is_own: false, number: 0, pid: 0, manager: (0, start),
            });
        }
        all.push(Session {
            user: self.user.clone(), from: self.address, port: self.port, key: self.key.clone(),
            start: self.login, ms: (self.since_ms, u64::MAX), end: None, active: now, terminal: has_terminal.then_some(0),
            is_own: true, number: 0, pid: 0, manager: (0, self.login),
        });
        all.sort_by_key(|session| (session.ms.0, session.port));

        let mut next = 0;
        let mut count = 2;
        for at in 0..all.len() {
            let (before, rest) = all.split_at_mut(at);
            let Some(session) = rest.first_mut() else { break };
            if before.last().is_some_and(|last| last.start < self.boot && self.boot <= session.start) {
                (next, count) = (0, 2);
            }
            let (start, came) = (session.start, session.ms.0);
            let there = || before.iter().filter(|other| other.ms.1 > came);
            if session.terminal.is_some() {
                session.terminal = (0..=before.len()).find(|number| there().all(|other| other.terminal != Some(*number)));
            }
            session.pid = self.numbered(start, 0).max(next);
            session.manager = there().find(|other| other.user == session.user).map_or((session.pid + 12, start), |other| other.manager);
            // It counts the hourly jobs of cron too.
            session.number = start.secs().saturating_sub(self.boot.secs()) / HOUR + count;
            next = session.pid + 63;
            count += 1;
        }
        all.retain(|session| session.start >= shown);
        all
    }
}
