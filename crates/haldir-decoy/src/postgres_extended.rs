//! The part of the protocol in which a client prepares a question, fills in values and asks for some rows at a time.

use std::collections::HashMap;
use std::time::Duration;

use haldir_core::ReaderKeys;

use crate::persist::DecoyState;
use crate::postgres_facts::{Error, release};
use crate::postgres_reply::{Done, Session};
use crate::postgres_wire::{head, oid_of, push, split_text};
use crate::server::MAX_LINE_BYTES;
use crate::sql_budget::Budget;
use crate::sql_table::Kind;
use crate::sql_words::{Sort, Word, words};

const MAX_REMEMBERED: usize = 32;
/// A value may stand in many places of a question. With all of them it is at most so long.
const MAX_FILLED_BYTES: usize = 4 * MAX_LINE_BYTES;
/// All questions that one client has prepared and filled in.
const MAX_HELD_BYTES: usize = 128 * 1024;

/// Who is asked, by whom, and what the answer may cost.
type On<'o> = (&'o DecoyState, &'o ReaderKeys, &'o Budget);

/// An error and the question that it is about.
type Failed = Box<(Error, String)>;

#[derive(Clone)]
struct Statement {
    question: String,
    /// Numbers of the types of the values, as far as the client has said them.
    types: Vec<u32>,
}

struct Portal {
    question: String,
    formats: Vec<u16>,
    /// So many rows are with the client already.
    sent: usize,
}

#[derive(Default)]
pub(crate) struct Extended {
    statements: HashMap<String, Statement>,
    portals: HashMap<String, Portal>,
    /// After an error everything up to the next `Sync` is passed over.
    failed: bool,
}

/// One answer: what to send, how long to wait before and which question was new.
#[derive(Default)]
pub(crate) struct Reply {
    pub(crate) bytes: Vec<u8>,
    pub(crate) wait: Duration,
    pub(crate) question: Option<String>,
}

fn numbers<'b, const N: usize>(rest: &mut &'b [u8]) -> Option<Vec<&'b [u8; N]>> {
    let (count, mut after) = rest.split_first_chunk::<2>()?;
    let mut all = Vec::new();
    for _ in 0..u16::from_be_bytes(*count) {
        let (number, more) = after.split_first_chunk::<N>()?;
        all.push(number);
        after = more;
    }
    *rest = after;
    Some(all)
}

impl Extended {
    pub(crate) fn has_failed(&self) -> bool {
        self.failed
    }

    pub(crate) fn fail(&mut self) {
        self.failed = true;
    }

    fn held(&self) -> usize {
        self.statements.iter().map(|(name, statement)| name.len() + statement.question.len() + 4 * statement.types.len()).sum::<usize>()
            + self.portals.iter().map(|(name, portal)| name.len() + portal.question.len() + 2 * portal.formats.len()).sum::<usize>()
    }

    pub(crate) fn handle(&mut self, state: &DecoyState, keys: &ReaderKeys, session: &mut Session, tag: u8, body: &[u8], budget: &Budget) -> Reply {
        let mut reply = Reply::default();
        if tag == b'S' {
            self.failed = false;
            push(&mut reply.bytes, b'Z', &[session.block]);
            return reply;
        }
        if self.failed { return reply; }
        let result = match tag {
            b'P' => self.parse((state, keys, budget), session, body, &mut reply),
            b'B' => self.bind(session, body, &mut reply),
            b'D' => self.describe((state, keys, budget), session, body, &mut reply),
            b'E' => self.execute((state, keys, budget), session, body, &mut reply),
            b'C' => {
                let (name, _) = split_text(body.get(1..).unwrap_or_default());
                if body.first() == Some(&b'S') { self.statements.remove(&name); } else { self.portals.remove(&name); }
                push(&mut reply.bytes, b'3', b"");
                Ok(())
            }
            // Flush, and rows for a COPY that is over.
            _ => Ok(()),
        };
        if let Err(failed) = result {
            let (error, question) = *failed;
            self.failed = true;
            session.fail(&mut reply.bytes, release(&state.company), &error, &question);
        }
        reply
    }

    fn parse(&mut self, on: On<'_>, session: &mut Session, body: &[u8], reply: &mut Reply) -> Result<(), Failed> {
        let (name, rest) = split_text(body);
        let (question, mut rest) = split_text(rest);
        reply.question = Some(question.clone());
        let failed = |error: Error| Failed::new((error, question.clone()));
        let types = numbers::<4>(&mut rest).unwrap_or_default().into_iter().map(|oid| u32::from_be_bytes(*oid)).collect();
        let all = words(&question, false);
        let parts = all.split(|word| word.is(";")).filter(|part| !part.is_empty()).count();
        if parts > 1 { return Err(failed(Error::new("42601", "multiple", "cannot insert multiple commands into a prepared statement"))); }
        if !name.is_empty() && self.statements.contains_key(&name) { return Err(failed(Error::new("42P05", "prepared_twice", format!("prepared statement \"{name}\" already exists")))); }
        let statement = Statement { question: question.clone(), types };
        if self.statements.len() >= MAX_REMEMBERED || self.held() + question.len() > MAX_HELD_BYTES { return Err(failed(Error::too_hard())); }
        // Names that do not exist are found now, everything else when it runs.
        if session.block == b'E' && !ends_block(&all) { return Err(failed(aborted("aborted_parse"))); }
        let scratch = Budget::default();
        let tried = filled(&statement, None).and_then(|question| shape((on.0, on.1, &scratch), session, &question));
        if let Err(error) = tried && error.code.starts_with("42") && error.code != "42501" {
            on.2.show(scratch.shown());
            return Err(failed(error));
        }
        self.statements.insert(name, statement);
        push(&mut reply.bytes, b'1', b"");
        Ok(())
    }

    fn bind(&mut self, session: &Session, body: &[u8], reply: &mut Reply) -> Result<(), Failed> {
        let failed = |error: Error| Failed::new((error, String::new()));
        let (portal, rest) = split_text(body);
        let (name, mut rest) = split_text(rest);
        let missing = if name.is_empty() { Error::new("26000", "unnamed", "unnamed prepared statement does not exist") } else { Error::new("26000", "prepared", format!("prepared statement \"{name}\" does not exist")) };
        let statement = self.statements.get(&name).ok_or_else(|| failed(missing))?;
        if session.block == b'E' && !ends_block(&words(&statement.question, false)) { return Err(failed(aborted("aborted_bind"))); }
        let formats: Vec<u16> = numbers::<2>(&mut rest).unwrap_or_default().into_iter().map(|format| u16::from_be_bytes(*format)).collect();
        let values = values(statement, &formats, &mut rest).ok_or_else(|| failed(Error::too_hard()))?;
        let wanted = parameters(&statement.question);
        if values.len() != wanted {
            return Err(failed(Error::new("08P01", "parameters", format!("bind message supplies {} parameters, but prepared statement \"{name}\" requires {wanted}", values.len()))));
        }
        let formats = numbers::<2>(&mut rest).unwrap_or_default().into_iter().map(|format| u16::from_be_bytes(*format)).collect();
        let question = filled(statement, Some(&values)).map_err(failed)?;
        if self.portals.len() >= MAX_REMEMBERED || self.held() + question.len() > MAX_HELD_BYTES { self.portals.clear(); }
        self.portals.insert(portal, Portal { question, formats, sent: 0 });
        push(&mut reply.bytes, b'2', b"");
        Ok(())
    }

    fn describe(&self, on: On<'_>, session: &mut Session, body: &[u8], reply: &mut Reply) -> Result<(), Failed> {
        let failed = |error: Error| Failed::new((error, String::new()));
        let (name, _) = split_text(body.get(1..).unwrap_or_default());
        let (question, formats) = if body.first() == Some(&b'S') {
            let statement = self.statements.get(&name).ok_or_else(|| failed(Error::new("26000", "prepared", format!("prepared statement \"{name}\" does not exist"))))?;
            if session.block == b'E' { return Err(failed(aborted("aborted_describe"))); }
            let count = parameters(&statement.question);
            let mut types = (count as u16).to_be_bytes().to_vec();
            for at in 0..count {
                let said = statement.types.get(at).copied().filter(|oid| *oid != 0);
                types.extend_from_slice(&said.unwrap_or(oid_of(Kind::Text)).to_be_bytes());
            }
            push(&mut reply.bytes, b't', &types);
            (filled(statement, None).map_err(failed)?, &[][..])
        } else {
            let portal = self.portals.get(&name).ok_or_else(|| failed(Error::new("34000", "portal_described", format!("portal \"{name}\" does not exist"))))?;
            (portal.question.clone(), portal.formats.as_slice())
        };
        let scratch = Budget::default();
        match shape((on.0, on.1, &scratch), session, &question) {
            Ok(Some(Done::Rows(output, _))) => push(&mut reply.bytes, b'T', &head(&output, formats)),
            _ => push(&mut reply.bytes, b'n', b""),
        }
        Ok(())
    }

    fn execute(&mut self, on: On<'_>, session: &mut Session, body: &[u8], reply: &mut Reply) -> Result<(), Failed> {
        let (state, keys, budget) = on;
        let (name, rest) = split_text(body);
        let limit = rest.first_chunk::<4>().map_or(0, |limit| u32::from_be_bytes(*limit)) as usize;
        let Some(portal) = self.portals.get_mut(&name) else { return Err(Failed::new((Error::new("34000", "portal", format!("portal \"{name}\" does not exist")), String::new()))) };
        let all = words(&portal.question, false);
        let part: Vec<Word> = all.into_iter().filter(|word| !word.is(";")).collect();
        let answer = session.answer(state, keys, &portal.question, &part, budget);
        reply.wait = answer.wait;
        for warning in &answer.warnings { push(&mut reply.bytes, b'N', &warning.fields(release(&state.company), &portal.question, true)); }
        let failed = |error: Error| Failed::new((error, portal.question.clone()));
        let mut done = answer.end.map_err(failed)?;
        let mut more = false;
        if let Done::Rows(output, _) = &mut done {
            let left = output.rows.len().saturating_sub(portal.sent);
            let rows = output.rows.drain(..).skip(portal.sent);
            output.rows = if limit > 0 { rows.take(limit).collect() } else { rows.collect() };
            output.keys = output.keys.drain(..).skip(portal.sent).take(output.rows.len()).collect();
            // The server does not look whether there is one more.
            more = limit > 0 && left >= limit;
            portal.sent += output.rows.len();
        }
        let before = reply.bytes.len();
        session.write(&mut reply.bytes, &done, &portal.formats, false, budget).ok_or_else(Error::too_hard).map_err(|error| Failed::new((error, portal.question.clone())))?;
        if more && let Some(end) = reply.bytes.get(before..).and_then(last_message) {
            reply.bytes.truncate(before + end);
            push(&mut reply.bytes, b's', b"");
        }
        Ok(())
    }
}

/// Where the last message begins.
fn last_message(bytes: &[u8]) -> Option<usize> {
    let (mut at, mut last) = (0, None);
    while let Some([_, size @ ..]) = bytes.get(at..).and_then(|rest| rest.first_chunk::<5>()) {
        last = Some(at);
        at += 1 + u32::from_be_bytes(*size) as usize;
    }
    last
}

fn aborted(place: &'static str) -> Error {
    Error::new("25P02", place, "current transaction is aborted, commands ignored until end of transaction block")
}

fn ends_block(question: &[Word]) -> bool {
    question.first().is_some_and(|word| ["ROLLBACK", "ABORT", "COMMIT", "END"].iter().any(|end| word.is(end)))
}

/// What a question would answer. Only those that change nothing are tried.
fn shape((state, keys, budget): On<'_>, session: &mut Session, question: &str) -> Result<Option<Done>, Error> {
    let part: Vec<Word> = words(question, false).into_iter().filter(|word| !word.is(";")).collect();
    let Some(first) = part.first() else { return Ok(None) };
    if ["SELECT", "TABLE", "SHOW", "EXPLAIN"].iter().any(|known| first.is(known)) { return session.answer(state, keys, question, &part, budget).end.map(Some); }
    if crate::postgres_reply::is_command(&first.text) { return Ok(None); }
    Err(Error::of(crate::sql_parse::Fault::Syntax(Some(first.at)), question))
}

fn is_parameter(word: &Word) -> Option<usize> {
    word.text.strip_prefix('$').filter(|_| word.kind == Sort::Word)?.parse().ok()
}

/// So many values the question wants. The longest question has room for some hundred.
fn parameters(question: &str) -> usize {
    words(question, false).iter().filter_map(is_parameter).max().unwrap_or(0).min(1_000)
}

/// The question with its values, or with `NULL` where they are not known yet.
fn filled(statement: &Statement, values: Option<&[Option<String>]>) -> Result<String, Error> {
    let mut out = String::new();
    let mut from = 0;
    for word in words(&statement.question, false) {
        let Some(number) = is_parameter(&word) else { continue };
        out += statement.question.get(from..word.at).unwrap_or_default();
        match values.and_then(|values| values.get(number.checked_sub(1)?)?.as_ref()) {
            Some(value) => out += &format!("'{}'", value.replace('\'', "''")),
            None => out += "NULL",
        }
        if out.len() > MAX_FILLED_BYTES { return Err(Error::too_hard()); }
        from = word.end;
    }
    Ok(out + statement.question.get(from..).unwrap_or_default())
}

/// The values of a `Bind` message as texts.
fn values(statement: &Statement, formats: &[u16], rest: &mut &[u8]) -> Option<Vec<Option<String>>> {
    let (count, after) = rest.split_first_chunk::<2>()?;
    *rest = after;
    let mut all = Vec::new();
    for at in 0..usize::from(u16::from_be_bytes(*count)) {
        let (size, after) = rest.split_first_chunk::<4>()?;
        *rest = after;
        let Ok(size) = usize::try_from(i32::from_be_bytes(*size)) else {
            all.push(None);
            continue;
        };
        let (value, after) = rest.split_at_checked(size)?;
        *rest = after;
        let is_binary = match formats { [one] => *one == 1, many => many.get(at) == Some(&1) };
        all.push(Some(match (is_binary, statement.types.get(at), value) {
            (true, Some(16), [on]) => if *on == 0 { "f" } else { "t" }.to_owned(),
            (true, Some(21), [a, b]) => i16::from_be_bytes([*a, *b]).to_string(),
            (true, Some(23), [a, b, c, d]) => i32::from_be_bytes([*a, *b, *c, *d]).to_string(),
            (true, Some(20), value) => i64::from_be_bytes(value.try_into().ok()?).to_string(),
            _ => String::from_utf8_lossy(value).into_owned(),
        }));
    }
    Some(all)
}
