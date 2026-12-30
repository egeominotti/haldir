//! What MariaDB counts: the answers to `mysqladmin status` and to `SHOW STATUS`. They tell the same numbers, and each node
//! has its own.

use crate::mysql_reply::Session;
use crate::persist::DecoyState;

pub(crate) struct Counters {
    up: u64,
    questions: u64,
    slow: u64,
    open: u64,
    opened: u64,
}

impl Counters {
    pub(crate) fn of(state: &DecoyState) -> Self {
        let up = state.uptime_secs("mysql");
        let number = |what, low, high| state.company.number(what, low, high);
        let open = number("maria open tables", 28, 190);
        Self {
            up, open,
            questions: number("maria first questions", 40, 160) + up * number("maria questions", 30, 6_000) / 1_000,
            slow: up / number("maria slow", 20_000, 300_000),
            opened: open + number("maria opened", 6, 60) + up / number("maria opens", 5_000, 90_000),
        }
    }

    /// The list of the processes shows one connection, so this counts one too.
    pub(crate) fn line(&self) -> String {
        let Self { up, questions, slow, open, opened } = self;
        let each = questions * 1_000 / (*up).max(1);
        format!("Uptime: {up}  Threads: 1  Questions: {questions}  Slow queries: {slow}  Opens: {opened}  Open tables: {open}  Queries per second avg: {}.{:03}", each / 1_000, each % 1_000)
    }

    /// Name and value, of the whole server or as far as they are about one session.
    pub(crate) fn list(&self, state: &DecoyState, session: &Session, global: bool) -> Vec<(&'static str, u64)> {
        let number = |what, low, high| state.company.number(what, low, high);
        let cached = number("maria cached threads", 1, 9);
        let of = |global_count: u64, own: u64| if global { global_count } else { own };
        vec![
            ("Aborted_connects", self.up / number("maria aborted", 3_000, 60_000)), ("Com_select", of(self.questions * number("maria selects", 40, 85) / 100, session.commands.saturating_sub(1))),
            ("Connections", u64::from(session.connection) + 1), ("Max_used_connections", cached + number("maria most connections", 1, 40)), ("Open_tables", self.open), ("Opened_tables", of(self.opened, 0)),
            ("Queries", self.questions), ("Questions", of(self.questions, session.commands)), ("Slow_queries", of(self.slow, 0)), ("Threads_cached", cached), ("Threads_connected", 1),
            ("Threads_created", cached + 1 + self.up / number("maria new threads", 9_000, 90_000)), ("Threads_running", 1), ("Uptime", self.up), ("Uptime_since_flush_status", self.up),
        ]
    }
}
