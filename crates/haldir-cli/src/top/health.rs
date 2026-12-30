//! The first line: is all well, and if not, what has to be done.

use super::timefmt::format_clock_hms;

/// Requests let through unchecked are normal in small numbers. Above one in a thousand they are not.
const UNCHECKED_SHARE: u64 = 1_000;
const MIN_UNCHECKED: u64 = 10;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    /// Something is broken until the operator acts.
    Act,
    /// Something is missing or worth a look.
    Look,
    Good,
}

/// One line of the head: what is the matter, and what to do about it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Notice {
    pub level: Level,
    pub title: String,
    pub advice: String,
}

fn notice(level: Level, title: impl Into<String>, advice: impl Into<String>) -> Notice {
    Notice { level, title: title.into(), advice: advice.into() }
}

/// Whether the saved events can be read.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum Database {
    #[default]
    Open,
    /// Nobody named one.
    Unknown,
    NotOpened(String),
    /// It was open, and the last read failed.
    Failed(String),
}

/// Everything the first line depends on.
#[derive(Debug, Clone, Default)]
pub struct Vitals {
    pub connecting: bool,
    pub online: bool,
    pub why_offline: Option<String>,
    pub last_answer_ms: Option<u64>,
    pub source: String,
    /// `None` if no configuration was found, so nobody knows.
    pub watching_only: Option<bool>,
    /// Bans of addresses and networks in force. They go on when `watching_only` begins.
    pub bans: usize,
    pub revoked_keys: usize,
    pub database: Database,
    /// Messages for the firewall or a service that were given up, and why the last one failed.
    pub undelivered: u64,
    pub last_failure: Option<String>,
    pub restart_required: bool,
    pub unsaved: u64,
    pub unchecked: u64,
    pub requests: u64,
    /// Why the list of bans is not the one of the daemon.
    pub bans_note: Option<String>,
    pub unreadable: usize,
    pub startup_notes: Vec<String>,
}

/// What to say, the most urgent first. Never empty.
pub fn assess(v: &Vitals) -> Vec<Notice> {
    if v.connecting {
        return vec![notice(Level::Look, "CONNECTING", format!("asking {}", v.source))];
    }
    let mut out = Vec::new();
    if !v.online {
        out.push(silent(v));
    }
    if v.undelivered > 0 {
        let why = v.last_failure.as_ref().map(|why| format!(" The last one failed with: {why}")).unwrap_or_default();
        out.push(notice(
            Level::Act,
            format!("{} NOT DELIVERED", count(v.undelivered, "MESSAGE", "MESSAGES")),
            format!("Your firewall or a service did not take them, so it may not block. Press x to send them again.{why}"),
        ));
    }
    out.extend(database(&v.database));
    if v.restart_required {
        out.push(notice(
            Level::Look,
            "RESTART NEEDED",
            "Part of the new configuration takes effect only after a restart of Haldir.",
        ));
    }
    if v.unsaved > 0 {
        out.push(notice(
            Level::Look,
            format!("{} NOT SAVED", count(v.unsaved, "EVENT", "EVENTS")),
            "Their bans end with the next restart. Check the free space on the disk and the log.",
        ));
    }
    if v.unchecked >= MIN_UNCHECKED && v.unchecked.saturating_mul(UNCHECKED_SHARE) >= v.requests {
        out.push(notice(
            Level::Look,
            format!("{} NOT CHECKED", count(v.unchecked, "REQUEST", "REQUESTS")),
            "Haldir let them through since it started: it could not decide in time, or could not read them. The log says which.",
        ));
    }
    if let (true, Some(why)) = (v.online, &v.bans_note) {
        out.push(notice(Level::Look, "BANS FROM THE DATABASE", why.clone()));
    }
    if v.unreadable > 0 {
        out.push(notice(
            Level::Look,
            format!("{} NOT READABLE", count(v.unreadable as u64, "EVENT", "EVENTS")),
            "They are damaged, or a newer version saved them.",
        ));
    }
    out.extend(v.startup_notes.iter().map(|note| notice(Level::Look, "NOTE", note.clone())));
    if v.watching_only == Some(true) {
        out.push(notice(
            Level::Look,
            "WATCHING ONLY",
            format!("{} Set shadow_mode = false in haldir.toml to block.", still_blocked(v)),
        ));
    }
    if out.is_empty() {
        let advice = match v.watching_only {
            Some(false) => "blocking is on · nothing needs you",
            _ => "nothing needs you",
        };
        out.push(notice(Level::Good, "ALL WELL", advice));
    }
    out.sort_by_key(|notice| notice.level);
    out
}

fn still_blocked(v: &Vitals) -> String {
    let parts = [(v.bans, "ban", "bans"), (v.revoked_keys, "revoked key", "revoked keys")];
    let parts: Vec<String> =
        parts.into_iter().filter(|(n, ..)| *n > 0).map(|(n, one, more)| count(n as u64, one, more)).collect();
    if parts.is_empty() {
        return "Nobody is blocked.".to_owned();
    }
    let verb = if v.bans + v.revoked_keys == 1 { "goes" } else { "go" };
    format!("Nobody new is blocked, but {} {verb} on until the end (press b).", parts.join(" and "))
}

fn silent(v: &Vitals) -> Notice {
    let title = match v.last_answer_ms {
        Some(at) => format!("HALDIR DOES NOT ANSWER since {} UTC", format_clock_hms(at)),
        None => "HALDIR DOES NOT ANSWER".to_owned(),
    };
    let why = v.why_offline.clone().unwrap_or_else(|| format!("nothing answers at {}", v.source));
    notice(
        Level::Act,
        title,
        format!("{why}. What you see below may be old. If Haldir is stopped, start it: haldir run --config haldir.toml"),
    )
}

fn database(state: &Database) -> Option<Notice> {
    let (title, why) = match state {
        Database::Open => return None,
        Database::Unknown => ("NO DATABASE", "Name it with --config or --sqlite-path".to_owned()),
        Database::NotOpened(why) => ("DATABASE NOT OPENED", why.clone()),
        Database::Failed(why) => ("DATABASE NOT READABLE", why.clone()),
    };
    let advice = match state {
        Database::NotOpened(why) | Database::Failed(why) if is_permission(why) => {
            format!("{why}. Run haldir top as the user of the service, for example with sudo.")
        }
        _ => format!("{why}. Until then you see the bans but not who did what."),
    };
    Some(notice(Level::Look, title, advice))
}

fn is_permission(why: &str) -> bool {
    let why = why.to_ascii_lowercase();
    ["permission denied", "readonly", "unable to open"].iter().any(|sign| why.contains(sign))
}

pub(crate) fn count(n: u64, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}
