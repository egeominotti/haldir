//! Commands of PostgreSQL other than questions, with the refusals of a copy that only reads.

use crate::postgres_catalog::Pg;
use crate::postgres_facts::Error;
use crate::postgres_reply::Done;
use crate::sql_parse::{Fault, Parser};
use crate::sql_run::World;
use crate::sql_words::{Sort, Word};

const NEEDS_RESTART: [&str; 10] = ["port", "shared_buffers", "listen_addresses", "max_connections", "hot_standby", "archive_mode", "wal_level", "shared_preload_libraries", "max_wal_senders", "unix_socket_directories"];
const NEEDS_ADMIN: [&str; 9] = [
    "log_statement", "log_min_messages", "log_min_duration_statement", "session_replication_role", "lc_messages", "track_activities", "zero_damaged_pages", "dynamic_library_path", "session_preload_libraries",
];
const COPY_HINT: &str = "Anyone can COPY to stdout or from stdin. psql's \\copy command also works for anyone.";
const OPEN_HINT: &str = "COPY TO instructs the PostgreSQL server process to write a file. You may want a client-side facility such as psql's \\copy.";

fn read_only(what: &str) -> Result<Done, Error> {
    Err(Error::new("25006", "read_only", format!("cannot execute {what} in a read-only transaction")))
}

fn recovering(what: &str) -> Result<Done, Error> {
    Err(Error::new("25006", "recovery", format!("cannot execute {what} during recovery")))
}

fn tag(name: &str) -> Result<Done, Error> {
    Ok(Done::Tag(name.to_owned(), Vec::new()))
}

/// What `CREATE`, `ALTER` and `DROP` are about, as the server names it.
fn object(rest: &[Word]) -> Option<&'static str> {
    let mut rest = rest.iter().skip_while(|word| ["OR", "REPLACE", "TEMP", "TEMPORARY", "UNLOGGED", "GLOBAL", "LOCAL", "UNIQUE", "TRUSTED", "PROCEDURAL", "CONSTRAINT", "RECURSIVE", "DEFAULT"].iter().any(|known| word.is(known)));
    let (first, second) = (rest.next()?, rest.next());
    let then = |text: &str| second.is_some_and(|word| word.is(text));
    let plain = [
        "TABLE", "INDEX", "VIEW", "DATABASE", "SCHEMA", "EXTENSION", "FUNCTION", "PROCEDURE", "TRIGGER", "SEQUENCE", "TYPE", "DOMAIN", "TABLESPACE", "SERVER", "AGGREGATE", "CAST", "COLLATION", "CONVERSION", "POLICY", "RULE",
        "PUBLICATION", "SUBSCRIPTION", "STATISTICS", "TRANSFORM", "OPERATOR", "ROLE", "LANGUAGE",
    ];
    if first.is("USER") && then("MAPPING") { return Some("USER MAPPING"); }
    if first.is("USER") || first.is("GROUP") { return Some("ROLE"); }
    for (one, two, name) in [("MATERIALIZED", "VIEW", "MATERIALIZED VIEW"), ("EVENT", "TRIGGER", "EVENT TRIGGER"), ("FOREIGN", "TABLE", "FOREIGN TABLE"), ("FOREIGN", "DATA", "FOREIGN DATA WRAPPER"), ("ACCESS", "METHOD", "ACCESS METHOD"), ("OWNED", "BY", "OWNED")] {
        if first.is(one) && then(two) { return Some(name); }
    }
    plain.into_iter().find(|known| first.is(known))
}

impl Pg<'_> {
    pub(crate) fn command(&self, command: &str, sent: &str, part: &[Word]) -> Result<Done, Error> {
        let rest = part.get(1..).unwrap_or_default();
        let is = |word: &str| rest.first().is_some_and(|first| first.is(word));
        let syntax = |at: Option<&Word>| Err(Error::of(Fault::Syntax(at.map(|word| word.at)), sent));
        let missing = |code, place, what: &str| Err(Error::new(code, place, format!("{what} does not exist")));
        let last = || part.last().map_or("", |word| word.text.as_str());
        match command {
            "SELECT" | "TABLE" => self.rows(sent, part).map(|output| Done::Rows(output, "SELECT")),
            "VALUES" | "WITH" | "PREPARE" if !is("TRANSACTION") => Err(Error::too_hard()),
            "PREPARE" => recovering("PREPARE TRANSACTION"),
            "SHOW" => match rest {
                [] => syntax(None),
                [all] if all.is("ALL") => Err(Error::too_hard()),
                [time, _] if time.is("TIME") => self.shown("TimeZone"),
                [transaction, ..] if transaction.is("TRANSACTION") => self.shown("transaction_isolation"),
                [name] | [_, _, name] if matches!(name.kind, Sort::Word | Sort::Name) => self.shown(&name.text),
                [_, more, ..] => syntax(Some(more)),
                [odd] => syntax(Some(odd)),
            },
            "SET" => self.set(sent, rest),
            "RESET" if is("ALL") => Ok(Done::Tag("RESET".to_owned(), vec![("application_name", String::new()), ("client_encoding", "UTF8".to_owned()), ("DateStyle", "ISO, MDY".to_owned()), ("TimeZone", "Etc/UTC".to_owned())])),
            "RESET" => match rest.first() {
                Some(name) if name.is("ROLE") || name.is("SESSION") || self.setting(&name.text).is_some() => tag("RESET"),
                Some(name) => Err(Error::new("42704", "set", format!("unrecognized configuration parameter \"{}\"", name.text))),
                None => syntax(None),
            },
            "INSERT" | "UPDATE" | "DELETE" => {
                let skip = if command == "UPDATE" { is("ONLY") } else { is("INTO") || is("FROM") };
                if skip == (command == "UPDATE") { return syntax(rest.first()); }
                let mut parser = Parser::new(sent, part, false);
                let Some(name) = rest.get(usize::from(skip)) else { return syntax(None) };
                parser.skip_to(name.at);
                let (schema, table) = parser.table_name().map_err(|fault| Error::of(fault, sent))?;
                self.table(schema.as_deref(), &table, name.at).map_err(|fault| Error::of(fault, sent))?;
                read_only(command)
            }
            "ALTER" if is("SYSTEM") => {
                if self.is_admin() { tag("ALTER SYSTEM") } else { Err(Error::new("42501", "alter_system", "must be superuser to execute ALTER SYSTEM command")) }
            }
            "CREATE" | "ALTER" | "DROP" => match object(rest) {
                Some("LANGUAGE") if command == "CREATE" && !self.release.is_12() => read_only("CREATE EXTENSION"),
                Some("TABLE") if command == "CREATE" && rest.iter().any(|word| word.is("AS")) => read_only("CREATE TABLE AS"),
                Some(name) => read_only(&format!("{command} {name}")),
                None => syntax(rest.first()),
            },
            "TRUNCATE" => read_only("TRUNCATE TABLE"),
            "COMMENT" | "GRANT" | "REVOKE" => if rest.is_empty() { syntax(None) } else { read_only(command) },
            "REASSIGN" => read_only("REASSIGN OWNED"),
            "REFRESH" => read_only("REFRESH MATERIALIZED VIEW"),
            "SECURITY" => read_only("SECURITY LABEL"),
            "IMPORT" => read_only("IMPORT FOREIGN SCHEMA"),
            "LOCK" if self.release.is_12() && self.session.block == b'I' => Err(Error::new("25P01", "block", "LOCK TABLE can only be used in transaction blocks")),
            "LOCK" => recovering("LOCK TABLE"),
            "VACUUM" | "REINDEX" | "CLUSTER" | "LISTEN" | "NOTIFY" => recovering(command),
            "ANALYZE" | "ANALYSE" => recovering("ANALYZE"),
            "CHECKPOINT" => if self.is_admin() { tag(command) } else { Err(Error::new("42501", "checkpoint", "must be superuser to do CHECKPOINT")) },
            "LOAD" => {
                let (code, place, text) = if self.is_admin() { ("58P01", "library", format!("could not access file \"{}\": No such file or directory", last())) } else { ("42501", "library_denied", format!("access to library \"{}\" is not allowed", last())) };
                Err(Error::new(code, place, text))
            }
            "DO" | "UNLISTEN" => tag(command),
            "DISCARD" => tag(&format!("DISCARD {}", last().to_ascii_uppercase())),
            "DEALLOCATE" if last().eq_ignore_ascii_case("all") => tag("DEALLOCATE ALL"),
            "EXECUTE" | "DEALLOCATE" => missing("26000", "prepared", &format!("prepared statement \"{}\"", last())),
            "EXPLAIN" => {
                let from = part.iter().position(|word| word.is("SELECT") || word.is("TABLE"));
                if rest.len() > 1 && !is("SELECT") && !is("TABLE") { return Err(Error::too_hard()); }
                match from { Some(from) => self.explained(sent, part.get(from..).unwrap_or_default()), None => syntax(rest.first()) }
            }
            "DECLARE" if self.session.block == b'I' => Err(Error::new("25P01", "block", "DECLARE CURSOR can only be used in transaction blocks")),
            "FETCH" | "MOVE" => missing("34000", "cursor", &format!("cursor \"{}\"", last())),
            "CLOSE" => missing("34000", "cursor_closed", &format!("cursor \"{}\"", last())),
            "CALL" => {
                let name = rest.first().map_or("", |word| &word.text);
                let hint = "No procedure matches the given name and argument types. You might need to add explicit type casts.";
                Err(Error { at: rest.first().map(|word| word.at), hint, ..Error::new("42883", "procedure", format!("procedure {name}() does not exist")) })
            }
            "COPY" => self.copy(sent, rest),
            _ => Err(Error::too_hard()),
        }
    }

    fn set(&self, sent: &str, rest: &[Word]) -> Result<Done, Error> {
        let rest = if rest.first().is_some_and(|word| word.is("SESSION") || word.is("LOCAL")) { rest.get(1..).unwrap_or_default() } else { rest };
        let Some((first, values)) = rest.split_first() else { return Err(Error::of(Fault::Syntax(None), sent)) };
        let name = first.text.to_lowercase();
        match name.as_str() {
            "characteristics" => return tag("SET"),
            "transaction" if values.iter().any(|word| word.is("WRITE")) => return Err(Error::new("0A000", "set_mode", "cannot set transaction read-write mode during recovery")),
            "transaction" => return tag("SET"),
            "role" | "authorization" => {
                let who = values.last().map_or("", |word| word.text.as_str());
                let what = if name == "role" { "role" } else { "session authorization" };
                if who.eq_ignore_ascii_case("none") || who.eq_ignore_ascii_case("default") || who == self.session.user { return tag("SET"); }
                if !self.known_user(who) { return Err(Error::new("22023", "set_check", format!("role \"{who}\" does not exist"))); }
                // Afterwards the visitor would have the rights of another user, which nobody plays here.
                return Err(if self.is_admin() { Error::too_hard() } else { Error::new("42501", "set_check", format!("permission denied to set {what} \"{who}\"")) });
            }
            _ => {}
        }
        let (name, values) = match name.as_str() {
            "time" => ("timezone".to_owned(), values.get(1..).unwrap_or_default()),
            "names" => ("client_encoding".to_owned(), values),
            _ => (name, values.split_first().filter(|(sign, _)| sign.is("=") || sign.is("TO")).map(|(_, values)| values).ok_or_else(|| Error::of(Fault::Syntax(values.first().map(|word| word.at)), sent))?),
        };
        // `SET a.b = 1` makes a setting of one's own.
        if sent.get(first.end..).is_some_and(|rest| rest.starts_with('.')) { return tag("SET"); }
        if values.is_empty() { return Err(Error::of(Fault::Syntax(None), sent)); }
        let value = values.iter().filter(|word| !word.is(",")).map(|word| word.text.as_str()).collect::<Vec<_>>().join(", ");
        let Some((known, _, _, unit)) = self.release.settings(self.data.company).find(|(known, ..)| known.eq_ignore_ascii_case(&name)) else {
            return Err(Error::new("42704", "set", format!("unrecognized configuration parameter \"{name}\"")));
        };
        if NEEDS_RESTART.contains(&known) { return Err(Error::new("55P02", "set_restart", format!("parameter \"{known}\" cannot be changed without restarting the server"))); }
        if known == "transaction_read_only" && ["off", "false", "0", "no"].contains(&value.as_str()) { return Err(Error::new("0A000", "set_mode", "cannot set transaction read-write mode during recovery")); }
        if NEEDS_ADMIN.contains(&known) && !self.is_admin() { return Err(Error::new("42501", "set_denied", format!("permission denied to set parameter \"{known}\""))); }
        let value = match (known, value.to_ascii_uppercase().replace(['-', '_'], "").as_str()) {
            ("client_encoding", "UTF8" | "UNICODE") => "UTF8".to_owned(),
            ("client_encoding", "SQLASCII") => "SQL_ASCII".to_owned(),
            ("client_encoding", plain @ ("LATIN1" | "WIN1252" | "WIN1251" | "KOI8R" | "GBK" | "BIG5")) => plain.to_owned(),
            ("client_encoding", _) => return Err(Error::new("22023", "set_check", format!("invalid value for parameter \"client_encoding\": \"{value}\""))),
            ("DateStyle", "ISO") => "ISO, MDY".to_owned(),
            _ => match (unit, value.parse::<u64>()) {
                (Some("ms"), Ok(time)) if time > 0 && time % 60_000 == 0 => format!("{}min", time / 60_000),
                (Some("ms"), Ok(time)) if time > 0 && time % 1_000 == 0 => format!("{}s", time / 1_000),
                (Some("ms"), Ok(time)) if time > 0 => format!("{time}ms"),
                _ => value,
            },
        };
        Ok(Done::Tag("SET".to_owned(), vec![(known, value)]))
    }

    fn copy(&self, sent: &str, rest: &[Word]) -> Result<Done, Error> {
        // The way it goes stands behind the question or the table with its columns.
        let mut depth = 0i32;
        let way = rest.iter().position(|word| {
            depth += i32::from(word.is("(")) - i32::from(word.is(")"));
            depth == 0 && (word.is("FROM") || word.is("TO"))
        });
        let Some((what, [way, after @ ..])) = way.and_then(|way| rest.split_at_checked(way)) else { return Err(Error::of(Fault::Syntax(None), sent)) };
        let is_query = what.first().is_some_and(|word| word.is("("));
        let table = || {
            let mut parser = Parser::new(sent, what, false);
            let (schema, name) = parser.table_name()?;
            self.table(schema.as_deref(), &name, 0)
        };
        let unknown = |fault| match fault {
            Fault::NoTable(schema, name, _) => Error::new("42P01", "named", format!("relation \"{}{name}\" does not exist", schema.map(|schema| schema + ".").unwrap_or_default())),
            fault => Error::of(fault, sent),
        };
        if way.is("FROM") {
            if !self.release.is_12() { return recovering("COPY"); }
            table().map_err(unknown)?;
            return read_only("COPY FROM");
        }
        let Some(target) = after.first() else { return Err(Error::of(Fault::Syntax(None), sent)) };
        let (to_program, to_file) = (target.is("PROGRAM"), target.kind == Sort::Text);
        if (to_program || to_file) && !self.is_admin() {
            let (place, role, how) = if to_program { ("copy_program", "pg_execute_server_program", "to or from an external program") } else { ("copy_file", "pg_write_server_files", "to a file") };
            return Err(Error { hint: COPY_HINT, ..Error::new("42501", place, format!("must be superuser or a member of the {role} role to COPY {how}")) });
        }
        let output = if is_query {
            self.rows(sent, what.get(1..what.len().saturating_sub(1)).unwrap_or_default())?
        } else {
            table().map_err(unknown)?;
            // `COPY a (b, c)` is `SELECT b, c FROM a`.
            let from = what.iter().position(|word| word.is("(")).unwrap_or(what.len());
            let (name, columns) = what.split_at(from);
            let columns = if columns.len() > 2 { columns.get(1..columns.len() - 1).unwrap_or_default().iter().map(|word| word.text.as_str()).collect::<Vec<_>>().join(" ") } else { "*".to_owned() };
            let question = format!("SELECT {columns} FROM {}", name.iter().map(|word| word.text.as_str()).collect::<String>());
            self.rows(&question, &crate::sql_words::words(&question, false))?
        };
        if to_program { return tag(&format!("COPY {}", output.rows.len())); }
        if to_file {
            let path = &target.text;
            if !path.starts_with('/') { return Err(Error::new("42602", "copy_relative", "relative path not allowed for COPY to file")); }
            if ["/tmp/", "/var/tmp/", "/var/lib/postgresql/"].iter().any(|open| path.starts_with(open)) { return tag(&format!("COPY {}", output.rows.len())); }
            return Err(Error { hint: OPEN_HINT, ..Error::new("42501", "copy_open", format!("could not open file \"{path}\" for writing: Permission denied")) });
        }
        // CSV and other forms.
        if after.len() > 1 { return Err(Error::too_hard()); }
        Ok(Done::Copy(output))
    }
}
