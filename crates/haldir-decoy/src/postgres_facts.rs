//! The versions of PostgreSQL that a node can be, read from servers of these packages.

use std::net::Ipv4Addr;

use haldir_core::Company;

use crate::sql_parse::{Fault, Clause};
use crate::sql_table::Kind;

pub(crate) struct Release {
    pub(crate) version: &'static str,
    number: &'static str,
    compiler: &'static str,
    /// Which of the line numbers is that of this version.
    place: usize,
}

const RELEASES: [Release; 4] = [
    Release { version: "12.22 (Debian 12.22-1.pgdg120+1)", number: "120022", compiler: "gcc (Debian 12.2.0-14) 12.2.0", place: 0 },
    Release { version: "13.16 (Debian 13.16-1.pgdg120+1)", number: "130016", compiler: "gcc (Debian 12.2.0-14) 12.2.0", place: 1 },
    Release { version: "13.20 (Debian 13.20-1.pgdg120+1)", number: "130020", compiler: "gcc (Debian 12.2.0-14) 12.2.0", place: 2 },
    Release { version: "13.23 (Debian 13.23-1.pgdg13+1)", number: "130023", compiler: "gcc (Debian 14.2.0-19) 14.2.0", place: 3 },
];

pub(crate) fn release(company: &Company) -> &'static Release {
    RELEASES.get(company.number("postgres version", 0, 4) as usize).unwrap_or(&RELEASES[0])
}

/// How long a copy lets a question hold up the changes from the original, in milliseconds.
pub(crate) fn patience(company: &Company) -> u64 {
    100 * company.number("postgres patience", 2, 10)
}

/// The user with which this server reads the changes of the original.
pub(crate) fn copier(company: &Company) -> &'static str {
    company.choose("pg copier", ["replicator", "repl", "replication", "standby"])
}

impl Release {
    pub(crate) fn is_12(&self) -> bool {
        self.place == 0
    }

    pub(crate) fn text(&self) -> String {
        format!("PostgreSQL {} on x86_64-pc-linux-gnu, compiled by {}, 64-bit", self.version, self.compiler)
    }

    pub(crate) fn catalog(&self) -> &'static str {
        if self.is_12() { include_str!("facts/postgres_catalog_12.txt") } else { include_str!("facts/postgres_catalog_13.txt") }
    }

    /// Name, value, value without unit, and unit.
    pub(crate) fn settings(&self, company: &Company) -> impl Iterator<Item = (&'static str, String, String, Option<&'static str>)> {
        let all = if self.is_12() { include_str!("facts/postgres_12.txt") } else { include_str!("facts/postgres_13.txt") };
        let wait = patience(company);
        all.lines().map(move |line| {
            let (name, rest) = line.split_once(' ').unwrap_or((line, ""));
            match rest {
                "@application@" => return (name, String::new(), String::new(), None),
                "@version@" => return (name, self.version.to_owned(), self.version.to_owned(), None),
                "@number@" => return (name, self.number.to_owned(), self.number.to_owned(), None),
                "@origin@" => {
                    // The original stands next to this copy.
                    let origin = format!("host={} port=5432 user={}", Ipv4Addr::from(u32::from(company.db.address) ^ 1), copier(company));
                    return (name, origin.clone(), origin, None);
                }
                "@delay@" => return (name, format!("{wait}ms"), wait.to_string(), Some("ms")),
                _ => {}
            }
            let mut parts = rest.split('\t');
            let value = parts.next().unwrap_or_default();
            (name, value.to_owned(), parts.next().unwrap_or(value).to_owned(), parts.next())
        })
    }
}

/// An error or a warning, with all that a client is told.
#[derive(Debug, Clone, Default, PartialEq)]
pub(crate) struct Error {
    pub(crate) fatal: bool,
    pub(crate) code: &'static str,
    pub(crate) text: String,
    pub(crate) detail: &'static str,
    pub(crate) hint: &'static str,
    /// The place in the question in bytes.
    pub(crate) at: Option<usize>,
    /// The name of a line in `facts/postgres_places.txt`.
    pub(crate) place: &'static str,
}

pub(crate) const WAL_HINT: &str = "WAL control functions cannot be executed during recovery.";

impl Error {
    pub(crate) fn new(code: &'static str, place: &'static str, text: impl Into<String>) -> Self {
        Self { code, place, text: text.into(), ..Self::default() }
    }

    pub(crate) fn fatal(code: &'static str, place: &'static str, text: impl Into<String>) -> Self {
        Self { fatal: true, ..Self::new(code, place, text) }
    }

    /// What a question ends with that only the real program could answer: the original wants to remove rows
    /// that the question may still need.
    pub(crate) fn too_hard() -> Self {
        Self { detail: "User query might have needed to see row versions that must be removed.", ..Self::new("40001", "conflict", "canceling statement due to conflict with recovery") }
    }

    pub(crate) fn of(fault: Fault, question: &str) -> Self {
        let at = |at: usize| Some(at);
        match fault {
            Fault::TooHard => Self::too_hard(),
            Fault::Syntax(Some(place)) if place < question.len() => {
                let near = crate::sql_words::words(question, false).into_iter().find(|word| word.at >= place);
                let (from, to) = near.map_or((place, question.len()), |word| (word.at, word.end));
                let word: String = question.get(from..to).unwrap_or_default().chars().take(400).collect();
                let what = if word.starts_with('\'') && to == question.len() && !word.get(1..).is_some_and(|rest| rest.ends_with('\'')) { "unterminated quoted string" } else { "syntax error" };
                Self { at: at(from), ..Self::new("42601", "near", format!("{what} at or near \"{word}\"")) }
            }
            Fault::Syntax(_) => Self { at: at(question.len()), ..Self::new("42601", "end", "syntax error at end of input") },
            Fault::NoTables => Self { at: question.find('*'), ..Self::new("42601", "stars", "SELECT * with no tables specified is not valid") },
            Fault::NoTable(None, name, place) => Self { at: at(place), ..Self::new("42P01", "relation", format!("relation \"{name}\" does not exist")) },
            Fault::NoTable(Some(schema), name, place) => Self { at: at(place), ..Self::new("42P01", "qualified", format!("relation \"{schema}.{name}\" does not exist")) },
            Fault::NoColumn(name, place, _) if name.starts_with('$') => Self { at: at(place), ..Self::new("42P02", "parameter", format!("there is no parameter {name}")) },
            Fault::NoColumn(name, place, Clause::Select | Clause::Where | Clause::Order) => Self { at: at(place), ..Self::new("42703", "column", format!("column \"{name}\" does not exist")) },
            Fault::NoFunction(name, place, kinds) => {
                // A text that stands in the question itself has no type yet.
                let kinds: Vec<&str> = kinds.into_iter().map(|kind| if kind == Kind::Text { "unknown" } else { kind.in_postgres() }).collect();
                let hint = "No function matches the given name and argument types. You might need to add explicit type casts.";
                Self { at: at(place), hint, ..Self::new("42883", "function", format!("function {name}({}) does not exist", kinds.join(", "))) }
            }
            Fault::NoVariable(name) => Self::new("42704", "show", format!("unrecognized configuration parameter \"{name}\"")),
            Fault::NoNumber(kind, text) => {
                let place = match kind { Kind::Int => "integer", Kind::Money => "numeric", Kind::Flag => "boolean", Kind::Oid => "oid", _ => "bigint" };
                let at = question.find(&format!("'{text}'"));
                Self { at, ..Self::new("22P02", place, format!("invalid input syntax for type {}: \"{text}\"", kind.in_postgres())) }
            }
            Fault::IntoFile => Self::new("25006", "read_only", "cannot execute SELECT INTO in a read-only transaction"),
            Fault::Own(code, text) => {
                let (code, place) = code.split_once(' ').unwrap_or(("XX000", "conflict"));
                let hint = if place.starts_with("wal_") { WAL_HINT } else { "" };
                Self { hint, ..Self::new(code, place, text) }
            }
        }
    }

    /// The fields as they go over the wire.
    pub(crate) fn fields(&self, release: &Release, question: &str, warning: bool) -> Vec<u8> {
        let severity = if warning { "WARNING" } else if self.fatal { "FATAL" } else { "ERROR" };
        let mut out = format!("S{severity}\0V{severity}\0C{}\0M{}\0", self.code, self.text);
        for (tag, text) in [('D', self.detail), ('H', self.hint)] {
            if !text.is_empty() { out += &format!("{tag}{text}\0"); }
        }
        // Clients count characters from 1.
        if let Some(at) = self.at { out += &format!("P{}\0", 1 + question.get(..at).map_or(at, |before| before.chars().count())); }
        let line = include_str!("facts/postgres_places.txt").lines().find_map(|line| line.strip_prefix(self.place)?.strip_prefix(' '));
        if let Some((file, rest)) = line.and_then(|line| line.split_once(' ')) {
            let mut parts = rest.split(' ');
            let routine = parts.next().unwrap_or_default();
            out += &format!("F{file}\0L{}\0R{routine}\0", parts.nth(release.place).unwrap_or_default());
        }
        out.push('\0');
        out.into_bytes()
    }
}
