//! The internal API that the other decoys speak of. Each answer leads to the next one: who has no token learns where it is,
//! who has it finds an encrypted copy of the database, and who opens that holds one more key. Only trapped visitors are answered.

use super::env::token_name;
use super::{JSON, Object, Story, dump, list};
use crate::tarpit::{PassiveOnlySanitizer, SafeDeceptionPayload};
use crate::{Company, Moment};

/// Its path. The other decoys link there, and the site has nothing under it.
pub fn api_root(company: &Company) -> String {
    let (service, version) = (company.service, company.number("api version", 1, 4));
    match company.number("api root", 0, 5) {
        0 => format!("/internal/{service}/v{version}"),
        1 => format!("/api/internal/{service}"),
        2 => format!("/{service}-internal/api/v{version}"),
        3 => format!("/api/v{version}/internal/{service}"),
        _ => format!("/ops/{service}/api"),
    }
}

/// What it calls the copies of the database.
pub(super) fn noun(company: &Company) -> &'static str {
    company.choose("export noun", ["backups", "exports", "dumps", "snapshots", "archives"])
}

/// The token that came with a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Token { Missing, Unknown, Planted }

/// The encrypted copy of the database that a node keeps ready.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Archive<'a> {
    pub name: &'a str,
    pub len: usize,
    pub made: Moment,
}

/// How far a visitor has come.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step { Index, Locked, Listed, Fetched }

impl Step {
    pub const fn as_str(self) -> &'static str {
        match self { Self::Index => "index", Self::Locked => "locked", Self::Listed => "listed", Self::Fetched => "fetched" }
    }
}

/// An answer of the internal API. For [`Step::Fetched`] the caller sends the archive, and the text is empty.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApiAnswer {
    pub step: Step,
    pub status: u16,
    pub content_type: &'static str,
    pub body: SafeDeceptionPayload,
    /// For `WWW-Authenticate`.
    pub challenge: Option<String>,
}

/// `None` for whatever does not belong to the internal API.
pub fn internal_api(path: &str, token: Token, archive: Archive<'_>, story: &Story<'_>) -> Option<ApiAnswer> {
    let company = story.company;
    let rest = path.strip_prefix(&api_root(company))?;
    let mut parts = rest.split('/').filter(|part| !part.is_empty());
    if !rest.is_empty() && !rest.starts_with('/') { return None; }
    let Some(first) = parts.next() else { return Some(reply(Step::Index, 200, index(story), story)); };
    if first != noun(company) { return None; }
    let file = parts.next();
    if parts.next().is_some() { return None; }
    Some(match token {
        Token::Planted if file == Some(archive.name) => ApiAnswer { step: Step::Fetched, status: 200, content_type: "application/octet-stream", body: SafeDeceptionPayload::default(), challenge: None },
        Token::Planted => reply(Step::Listed, 200, copies(archive, story), story),
        Token::Missing | Token::Unknown => {
            let error = if token == Token::Unknown { ", error=\"invalid_token\"" } else { "" };
            let answer = reply(Step::Locked, 401, refusal(token, story), story);
            ApiAnswer { challenge: Some(format!("Bearer realm=\"{}\"{error}", company.service)), ..answer }
        }
    })
}

fn reply(step: Step, status: u16, text: String, story: &Story<'_>) -> ApiAnswer {
    ApiAnswer { step, status, content_type: JSON, body: PassiveOnlySanitizer::sanitize(&text, story.origin).unwrap_or_default(), challenge: None }
}

fn index(story: &Story<'_>) -> String {
    let company = story.company;
    let copies = format!("{}/{}", api_root(company), noun(company));
    let build = company.hex("api build", 7);
    match company.number("index layout", 0, 4) {
        0 => Object::new().with("service", company.service).with("build", build).with("endpoints", [copies]),
        1 => Object::new().with("name", format!("{}-internal", company.service)).raw("_links", &Object::new().raw(noun(company), &Object::new().with("href", copies).end()).end()),
        2 => Object::new().with("ok", true).with("host", &company.app.name).with("routes", [format!("GET {copies}")]),
        _ => Object::new().with("app", company.service).with("commit", build).with(&format!("{}_url", noun(company)), copies),
    }.end()
}

/// A real API says as little. The people who wrote this one were tired of the question.
fn refusal(token: Token, story: &Story<'_>) -> String {
    let company = story.company;
    let missing = company.choose("refusal missing", [
        "{t} missing, see .env on {h}", "no bearer token ({t} in /.env)", "send {t} as bearer token, it is in the .env of {s}", "unauthorized: {t} from .env expected", "login with {t} (.env, same as the {s} workers)",
    ]);
    let unknown = company.choose("refusal unknown", [
        "unknown token, compare with {t} in /.env", "token was rotated, .env on {h} has the current {t}", "{t} does not match", "not the token of {s}, see {t} in .env", "expired. {t} in .env is up to date",
    ]);
    let text = if token == Token::Unknown { unknown } else { missing };
    let text = text.replace("{t}", &token_name(company)).replace("{h}", &company.app.name).replace("{s}", company.service);
    match company.number("refusal layout", 0, 4) {
        0 => Object::new().with("error", text),
        1 => Object::new().with("status", 401).with("message", text),
        2 => Object::new().raw("errors", &list([Object::new().with("code", "unauthorized").with("detail", text).end()])),
        _ => Object::new().with("ok", false).with("reason", text),
    }.end()
}

fn copies(archive: Archive<'_>, story: &Story<'_>) -> String {
    let company = story.company;
    let owner = company.people[0].login.as_str();
    let hint = company.choose("archive hint", [
        "openssl enc -d -aes-256-cbc -pbkdf2, PIN has 6 digits", "aes-256-cbc with pbkdf2, 6 digit PIN from {o}", "decrypt: openssl aes-256-cbc -d -pbkdf2 (6 digits, ask {o})",
        "PIN as for the vault, 6 digits. openssl -aes-256-cbc -pbkdf2", "encrypted for {o}: openssl aes-256-cbc, pbkdf2, numeric PIN (6)",
    ]).replace("{o}", owner);
    let gone = company.choose("archive gone", ["moved", "expired", "offsite", "deleted", "cold storage"]);
    let layout = company.number("copies layout", 0, 4);
    let entry = |name: &str, len: u64, made: Moment, here: bool| {
        let note = if here { hint.as_str() } else { gone };
        match layout {
            0 => Object::new().with("file", name).with("size", len).with("created", made.iso()).with("note", note),
            1 => Object::new().with("name", name).with("bytes", len).with("mtime", made.secs()).with("comment", note),
            2 => Object::new().with("key", name).with("length", len).with("date", made.http()).with("info", note),
            _ => Object::new().with("id", name).with("at", made.sql()).with("size", len).with("remark", note),
        }.end()
    };
    let day = days_between(company) * 86_400;
    let mut rows = vec![entry(archive.name, archive.len as u64, archive.made, true)];
    for back in 1..4 {
        let made = archive.made.before(back * day);
        let size = (archive.len as u64)
            .saturating_sub(back * company.number("archive grows", 1, 9) * 16)
            .max(16);
        rows.push(entry(&archive_name(company, made), size, made, false));
    }
    let rows = list(rows);
    match layout {
        0 => Object::new().raw(noun(company), &rows).end(),
        1 => rows,
        2 => Object::new().with("bucket", &company.bucket).raw("objects", &rows).end(),
        _ => Object::new().raw("data", &rows).with("more", false).end(),
    }
}

/// When the newest copy was made: always at the same time of day, every so many days.
pub fn archive_made(company: &Company, now_ms: u64) -> Moment {
    let (every, at) = (days_between(company) * 86_400, company.number("archive time", 0, 5 * 3_600));
    let now = now_ms / 1_000;
    Moment::at(now.saturating_sub(at) / every * every + at)
}

fn days_between(company: &Company) -> u64 { company.number("archive every", 1, 8) }

/// Name of the copy that was made at `made`.
pub fn archive_name(company: &Company, made: Moment) -> String {
    let day = made.day();
    let (name, database, plain) = (&company.name, &company.database, day.replace('-', ""));
    match company.number("archive name", 0, 4) {
        0 => format!("{database}-{day}.sql.enc"),
        1 => format!("{name}_{plain}.dump.enc"),
        2 => format!("{plain}-{database}.sql.aes"),
        _ => format!("{}.{day}.sql.enc", company.db.name),
    }
}

/// The number that opens it. Trying all of them takes a while.
pub fn archive_pin(company: &Company) -> String {
    format!("{:06}", company.number("archive pin", 0, 1_000_000))
}

/// What it holds.
pub fn archive_text(story: &Story<'_>) -> SafeDeceptionPayload {
    PassiveOnlySanitizer::sanitize(&dump::sql(story), story.origin).unwrap_or_default()
}
