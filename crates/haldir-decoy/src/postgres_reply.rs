//! What the fake PostgreSQL answers. It is a copy that only reads, so whoever wants to write is told so.

use std::cell::Cell as Shared;
use std::net::IpAddr;
use std::time::Duration;

use haldir_core::ReaderKeys;

use crate::persist::{DecoyState, now_unix_ms};
use crate::postgres_catalog::Pg;
use crate::postgres_facts::{Error, Release, patience, release};
use crate::postgres_wire::{head, push, push_row, setting};
use crate::sql_budget::Budget;
use crate::sql_data::Data;
use crate::sql_parse::{Fault, Parser, Select};
use crate::sql_run::{Output, Shown, run};
use crate::sql_table::{Kind, text};
use crate::sql_words::{Sort, Word, words};

const MAX_QUESTIONS: usize = 12;
const MAX_SETTINGS: usize = 16;
/// Settings that the server tells the client when they change.
const REPORTED: [&str; 6] = ["application_name", "client_encoding", "DateStyle", "IntervalStyle", "standard_conforming_strings", "TimeZone"];

/// One visitor who has logged in.
pub(crate) struct Session {
    pub(crate) user: String,
    pub(crate) password: String,
    pub(crate) database: String,
    pub(crate) address: IpAddr,
    pub(crate) port: u16,
    pub(crate) pid: u32,
    pub(crate) began: u64,
    /// What the visitor has set, in small letters.
    pub(crate) settings: Vec<(String, String)>,
    /// `I` outside of a transaction, `T` in one and `E` in one that has failed.
    pub(crate) block: u8,
}

pub(crate) enum Done {
    Rows(Output, &'static str),
    /// A command that says no more than its name, with settings that changed.
    Tag(String, Vec<(&'static str, String)>),
    /// `COPY ... TO STDOUT`
    Copy(Output),
    Nothing,
}

/// What a question led to: the warnings on the way and how it ended.
pub(crate) struct Answer {
    pub(crate) warnings: Vec<Error>,
    pub(crate) end: Result<Done, Error>,
    pub(crate) wait: Duration,
}

fn tag(name: impl Into<String>) -> Result<Done, Error> {
    Ok(Done::Tag(name.into(), Vec::new()))
}

/// One column and one row.
fn single(name: &str, value: String) -> Output {
    Output { columns: vec![Shown { name: name.to_owned(), source: None, kind: Kind::Text }], rows: vec![vec![Some(value)]], ..Output::default() }
}

impl Session {
    pub(crate) fn setting(&self, name: &str) -> Option<&str> {
        self.settings.iter().find(|(known, _)| known.eq_ignore_ascii_case(name)).map(|(_, value)| value.as_str())
    }

    /// Answers all questions of a simple query.
    pub(crate) fn simple(&mut self, state: &DecoyState, keys: &ReaderKeys, sent: &str, budget: &Budget) -> (Vec<u8>, Duration) {
        let release = release(&state.company);
        let (mut out, mut waited) = (Vec::new(), Duration::ZERO);
        let all = words(sent, false);
        let parts: Vec<&[Word]> = all.split(|word| word.is(";")).filter(|part| !part.is_empty()).collect();
        if parts.is_empty() { push(&mut out, b'I', b""); }
        // The whole text is read before anything is done.
        let odd = parts.iter().find_map(|part| part.first().filter(|first| first.kind != Sort::Word || !is_command(&first.text)));
        if let Some(word) = odd {
            self.fail(&mut out, release, &Error::of(Fault::Syntax(Some(word.at)), sent), sent);
            push(&mut out, b'Z', &[self.block]);
            return (out, waited);
        }
        for part in parts.iter().take(MAX_QUESTIONS) {
            let answer = self.answer(state, keys, sent, part, budget);
            waited = waited.saturating_add(answer.wait);
            for warning in &answer.warnings { push(&mut out, b'N', &warning.fields(release, sent, true)); }
            let end = answer.end.and_then(|done| self.write(&mut out, &done, &[], true, budget).ok_or_else(Error::too_hard));
            if let Err(error) = end {
                self.fail(&mut out, release, &error, sent);
                break;
            }
        }
        push(&mut out, b'Z', &[self.block]);
        (out, waited)
    }

    pub(crate) fn fail(&mut self, out: &mut Vec<u8>, release: &Release, error: &Error, sent: &str) {
        push(out, b'E', &error.fields(release, sent, false));
        if self.block == b'T' { self.block = b'E'; }
    }

    /// Writes what a question led to. `None` if a value has no form that the client asked for.
    pub(crate) fn write(&self, out: &mut Vec<u8>, done: &Done, formats: &[u16], with_head: bool, budget: &Budget) -> Option<()> {
        if let Done::Rows(output, _) | Done::Copy(output) = done { output.keys.iter().for_each(|keys| budget.show(*keys)); }
        match done {
            Done::Nothing => push(out, b'I', b""),
            Done::Tag(name, settings) => {
                for (name, value) in settings { setting(out, name, value); }
                push(out, b'C', format!("{name}\0").as_bytes());
            }
            Done::Rows(output, name) => {
                let before = out.len();
                if with_head { push(out, b'T', &head(output, formats)); }
                if output.rows.iter().try_for_each(|cells| push_row(out, output, cells, formats)).is_none() {
                    out.truncate(before);
                    return None;
                }
                let count = if *name == "SELECT" { format!("SELECT {}\0", output.rows.len()) } else { format!("{name}\0") };
                push(out, b'C', count.as_bytes());
            }
            Done::Copy(output) => {
                let mut body = vec![0];
                body.extend_from_slice(&(output.columns.len() as u16).to_be_bytes());
                body.resize(3 + 2 * output.columns.len(), 0);
                push(out, b'H', &body);
                for cells in &output.rows {
                    let line: Vec<String> = cells.iter().map(|cell| cell.as_ref().map_or("\\N".to_owned(), |text| text.replace('\\', "\\\\").replace('\t', "\\t").replace('\n', "\\n"))).collect();
                    push(out, b'd', format!("{}\n", line.join("\t")).as_bytes());
                }
                push(out, b'c', b"");
                push(out, b'C', format!("COPY {}\0", output.rows.len()).as_bytes());
            }
        }
        Some(())
    }

    pub(crate) fn answer(&mut self, state: &DecoyState, keys: &ReaderKeys, sent: &str, part: &[Word], budget: &Budget) -> Answer {
        let company = &state.company;
        let mut answer = Answer { warnings: Vec::new(), end: Ok(Done::Nothing), wait: Duration::ZERO };
        let Some(first) = part.first() else { return answer };
        let command = first.text.to_ascii_uppercase();
        if self.block == b'E' && !["ROLLBACK", "ABORT", "COMMIT", "END"].contains(&command.as_str()) {
            answer.end = Err(Error::new("25P02", "aborted", "current transaction is aborted, commands ignored until end of transaction block"));
            return answer;
        }
        if self.transaction(&command, part, &mut answer) { return answer; }
        let pg = Pg {
            state, session: self, release: release(company), wait: Shared::new(Duration::ZERO), question: sent, budget,
            data: Data { company, keys, now: now_unix_ms() / 1_000, maria: false },
        };
        answer.end = pg.command(&command, sent, part);
        let longest = Duration::from_millis(patience(company));
        answer.wait = pg.wait.get();
        // Nobody holds up the changes from the original longer than this.
        if answer.wait > longest * 10 { answer.end = Err(Error::too_hard()); }
        if answer.end.as_ref().is_err_and(|error| error.code == "40001") { answer.wait = longest; }
        if let Ok(Done::Tag(_, changed)) = &mut answer.end { self.keep(changed); }
        answer
    }

    /// Remembers settings, and leaves in the list those that the client is told.
    fn keep(&mut self, changed: &mut Vec<(&'static str, String)>) {
        for (name, value) in changed.iter() {
            self.settings.retain(|(known, _)| known != name);
            if self.settings.len() < MAX_SETTINGS { self.settings.push(((*name).to_owned(), value.clone())); }
        }
        changed.retain(|(name, _)| REPORTED.contains(name));
    }

    /// Whether the command was about a transaction.
    fn transaction(&mut self, command: &str, part: &[Word], answer: &mut Answer) -> bool {
        let to = part.iter().any(|word| word.is("TO"));
        let (name, block) = match command {
            "BEGIN" => ("BEGIN", b'T'),
            "START" => ("START TRANSACTION", b'T'),
            "COMMIT" | "END" => (if self.block == b'E' { "ROLLBACK" } else { "COMMIT" }, b'I'),
            "ROLLBACK" if to => ("ROLLBACK", b'T'),
            "ROLLBACK" | "ABORT" => ("ROLLBACK", b'I'),
            "SAVEPOINT" => ("SAVEPOINT", self.block),
            "RELEASE" => ("RELEASE", self.block),
            _ => return false,
        };
        if self.block == b'I' && (to || matches!(command, "SAVEPOINT" | "RELEASE")) {
            let what = if to { "ROLLBACK TO SAVEPOINT" } else if command == "RELEASE" { "RELEASE SAVEPOINT" } else { "SAVEPOINT" };
            answer.end = Err(Error::new("25P01", "block", format!("{what} can only be used in transaction blocks")));
            return true;
        }
        if self.block == b'I' && block == b'I' {
            let place = if name == "COMMIT" { "commit_none" } else { "rollback_none" };
            answer.warnings.push(Error::new("25P01", place, "there is no transaction in progress"));
        } else if self.block == b'T' && matches!(command, "BEGIN" | "START") {
            answer.warnings.push(Error::new("25001", "begin_again", "there is already a transaction in progress"));
        }
        self.block = block;
        answer.end = tag(name);
        true
    }
}

/// Every word that a command can begin with.
pub(crate) fn is_command(word: &str) -> bool {
    const COMMANDS: [&str; 52] = [
        "SELECT", "TABLE", "VALUES", "WITH", "SHOW", "SET", "RESET", "INSERT", "UPDATE", "DELETE", "COPY", "CREATE", "ALTER", "DROP", "TRUNCATE", "COMMENT", "GRANT", "REVOKE", "REASSIGN", "REFRESH", "SECURITY", "IMPORT",
        "VACUUM", "ANALYZE", "ANALYSE", "REINDEX", "CLUSTER", "LISTEN", "NOTIFY", "UNLISTEN", "LOCK", "CHECKPOINT", "LOAD", "DO", "DISCARD", "EXPLAIN", "PREPARE", "EXECUTE", "DEALLOCATE", "DECLARE", "FETCH", "MOVE",
        "CLOSE", "CALL", "BEGIN", "START", "COMMIT", "END", "ROLLBACK", "ABORT", "SAVEPOINT", "RELEASE",
    ];
    COMMANDS.iter().any(|known| word.eq_ignore_ascii_case(known))
}

impl Pg<'_> {
    /// A `SELECT`, with `TABLE x` as its short form.
    pub(crate) fn select(&self, sent: &str, part: &[Word]) -> Result<Output, Fault> {
        let mut parser = Parser::new(sent, part, false);
        match part {
            [select] if select.is("SELECT") => Ok(Output { rows: vec![Vec::new()], ..Output::default() }),
            [table, ..] if table.is("TABLE") => {
                parser.expect("TABLE")?;
                let table_at = part.get(1).map_or(sent.len(), |word| word.at);
                let (schema, name) = parser.table_name()?;
                run(self, &Select { schema, table: Some(name), table_at, ..Select::all() })
            }
            _ => run(self, &parser.select()?),
        }
    }

    pub(crate) fn rows(&self, sent: &str, part: &[Word]) -> Result<Output, Error> {
        self.select(sent, part).map_err(|fault| Error::of(fault, sent))
    }

    pub(crate) fn shown(&self, name: &str) -> Result<Done, Error> {
        let value = self.show(name).map_err(|fault| Error::of(fault, ""))?;
        // The name comes back as the server writes it.
        let known = self.release.settings(self.data.company).map(|(known, ..)| known).find(|known| known.eq_ignore_ascii_case(name));
        Ok(Done::Rows(single(known.unwrap_or(name), value), "SHOW"))
    }

    /// What the server thinks a question costs.
    pub(crate) fn explained(&self, sent: &str, part: &[Word]) -> Result<Done, Error> {
        let output = self.rows(sent, part)?;
        let count = output.rows.len();
        let width: usize = output.columns.iter().map(|shown| match shown.kind { Kind::Int | Kind::Oid => 4, Kind::Flag => 1, Kind::Long | Kind::Serial | Kind::Time => 8, _ => 32 }).sum();
        let line = match &output.table {
            Some(table) => format!("Seq Scan on {}  (cost=0.00..{}.{:02} rows={count} width={width})", table.name, 1 + count / 60, count % 100),
            None => format!("Result  (cost=0.00..0.01 rows=1 width={width})"),
        };
        Ok(Done::Rows(Output { rows: vec![vec![text(line)]], ..single("QUERY PLAN", String::new()) }, "EXPLAIN"))
    }
}
