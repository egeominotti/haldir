//! What the fake MariaDB answers to each command.

use std::cell::Cell as Shared;
use std::time::Duration;

use haldir_core::ReaderKeys;

use crate::mysql_catalog::Maria;
use crate::mysql_show::{describe, show};
use crate::mysql_wire::{Packets, STATUS_IN_TRANSACTION, STATUS_MORE};
use crate::persist::{DecoyState, now_unix_ms};
use crate::sql_data::Data;
use crate::sql_parse::{Clause, Fault, Parser};
use crate::sql_run::{Output, Shown, World, run};
use crate::sql_table::{Kind, text};
use crate::sql_words::{Sort, Word, words};

/// Of several questions in one packet.
const MAX_QUESTIONS: usize = 8;
const READ_ONLY: &str = "The MariaDB server is running with the --read-only option so it cannot execute this statement";

/// One visitor who has logged in.
pub(crate) struct Session {
    pub(crate) user: String,
    pub(crate) password: String,
    pub(crate) host: String,
    pub(crate) port: u16,
    pub(crate) connection: u32,
    pub(crate) database: Option<String>,
    pub(crate) in_transaction: bool,
    /// The last error, for `SHOW WARNINGS`.
    pub(crate) failed: Option<(u16, String)>,
}

pub(crate) struct Reply<'p> {
    pub(crate) packets: &'p mut Packets,
    pub(crate) wait: Duration,
    /// What the event says about the question.
    pub(crate) detail: Option<&'static str>,
}

/// Code, state and text of an error.
type Error = (u16, &'static str, String);

enum Done {
    Rows(Output, Option<String>),
    Entered,
    Ok,
}

pub(crate) fn classify(question: &str) -> &'static str {
    let upper = question.trim().to_ascii_uppercase();
    if upper.contains("SHOW DATABASES") { "show_databases" }
    else if upper.contains("SHOW TABLES") { "show_tables" }
    else if upper.contains("VERSION") { "select_version" }
    else if upper.starts_with("SELECT") { "select_query" }
    else { "query" }
}

impl Session {
    pub(crate) fn enter(&mut self, state: &DecoyState, name: &str) -> Result<(), Error> {
        let company = &state.company;
        let is_app = self.user == company.db_user;
        if name != company.database && !name.eq_ignore_ascii_case("information_schema") {
            if !["mysql", "performance_schema"].contains(&name) { return Err((1049, "42000", format!("Unknown database '{name:.64}'"))); }
            if is_app { return Err((1044, "42000", format!("Access denied for user '{}'@'%' to database '{name}'", self.user))); }
        }
        self.database = Some(name.to_owned());
        Ok(())
    }

    /// Whether the connection stays open.
    pub(crate) fn command(&mut self, state: &DecoyState, keys: &ReaderKeys, command: u8, rest: &[u8], many: bool, reply: &mut Reply<'_>) -> bool {
        if self.in_transaction { reply.packets.status |= STATUS_IN_TRANSACTION; }
        let sent = String::from_utf8_lossy(rest).into_owned();
        let sent = sent.trim_end_matches('\0');
        match command {
            // Quit, and a change of the user, which nobody but a pool of connections does.
            0x01 | 0x11 => return false,
            0x02 => match self.enter(state, sent) {
                Ok(()) => reply.packets.ok_with_database(sent),
                Err((code, state, text)) => reply.packets.error(code, state, &text),
            },
            0x03 => {
                reply.detail = Some(classify(sent));
                self.questions(state, keys, sent, many, reply);
            }
            0x04 => {
                let maria = self.maria(state, keys, sent);
                match maria.table(None, sent.split('\0').next().unwrap_or_default(), 0) {
                    Ok(_) => reply.packets.eof(false),
                    Err(fault) => {
                        let (code, state, text) = error(&fault, sent, false);
                        reply.packets.error(code, state, &text);
                    }
                }
            }
            0x09 => {
                let up = state.uptime_secs("mysql");
                let text = format!("Uptime: {up}  Threads: 4  Questions: {}  Slow queries: {}  Opens: 91  Open tables: 74  Queries per second avg: 0.500", up / 2 + 71, up / 90_000);
                reply.packets.push(text.as_bytes());
            }
            0x0e | 0x1f => reply.packets.ok(),
            // `max_prepared_stmt_count` is 0 here.
            0x16 => {
                reply.detail = Some(classify(sent));
                reply.packets.error(1461, "42000", "Can't create more than max_prepared_stmt_count statements (current value: 0)");
            }
            0x17 | 0x1a | 0x1c => reply.packets.error(1243, "HY000", "Unknown prepared statement handler (0) given to mysqld_stmt_execute"),
            0x18 | 0x19 => {}
            0x1b => reply.packets.eof(false),
            _ => reply.packets.error(1047, "08S01", "Unknown command"),
        }
        true
    }

    fn maria<'m>(&'m self, state: &'m DecoyState, keys: &'m ReaderKeys, question: &'m str) -> Maria<'m> {
        let data = Data { company: &state.company, keys, now: now_unix_ms() / 1_000, maria: true };
        Maria { state, session: self, data, wait: Shared::new(Duration::ZERO), question }
    }

    fn questions(&mut self, state: &DecoyState, keys: &ReaderKeys, sent: &str, many: bool, reply: &mut Reply<'_>) {
        let all = words(sent, true);
        let parts: Vec<&[Word]> = all.split(|word| word.is(";")).filter(|part| !part.is_empty()).collect();
        if parts.is_empty() {
            reply.packets.error(1065, "42000", "Query was empty");
            return;
        }
        for (at, part) in parts.iter().take(MAX_QUESTIONS).enumerate() {
            let next = parts.get(at + 1).and_then(|next| next.first());
            let from = part.first().map_or(0, |word| word.at);
            let result = match next.filter(|_| !many) {
                Some(next) => Err((1064, "42000", syntax(sent, Some(next.at)))),
                None => self.question(state, keys, sent.get(from..).unwrap_or_default(), sent, part, reply),
            };
            if next.is_some() && at + 1 < MAX_QUESTIONS { reply.packets.status |= STATUS_MORE } else { reply.packets.status &= !STATUS_MORE }
            if self.in_transaction { reply.packets.status |= STATUS_IN_TRANSACTION } else { reply.packets.status &= !STATUS_IN_TRANSACTION }
            if !part.first().is_some_and(|word| word.is("SHOW")) { self.failed = None; }
            match result {
                Ok(Done::Ok) => reply.packets.ok(),
                Ok(Done::Entered) => reply.packets.ok_with_database(self.database.as_deref().unwrap_or_default()),
                Ok(Done::Rows(output, alias)) => reply.packets.rows(&output, alias.as_deref()),
                Err((code, state, text)) => {
                    reply.packets.error(code, state, &text);
                    self.failed = Some((code, text));
                    return;
                }
            }
        }
    }

    fn question(&mut self, state: &DecoyState, keys: &ReaderKeys, own: &str, sent: &str, part: &[Word], reply: &mut Reply<'_>) -> Result<Done, Error> {
        let Some(first) = part.first() else { return Ok(Done::Ok) };
        let second = part.get(1).map(|word| word.text.to_ascii_uppercase()).unwrap_or_default();
        let user = &self.user;
        let needs = |right: &str| Err((1227, "42000", format!("Access denied; you need (at least one of) the {right} privilege(s) for this operation")));
        let read_only = || Err((1290, "HY000", READ_ONLY.to_owned()));
        let schema = self.database.clone().unwrap_or_default();
        let has = |word: &str| part.iter().any(|other| other.is(word));
        match first.text.to_ascii_uppercase().as_str() {
            _ if first.kind != Sort::Word => Err((1064, "42000", syntax(sent, Some(first.at)))),
            "SELECT" | "SHOW" | "DESCRIBE" | "DESC" | "EXPLAIN" => {
                let maria = self.maria(state, keys, own);
                let old = crate::mysql_catalog::version(&state.company).starts_with("10.5.");
                let found = ask(&maria, sent, part);
                reply.wait += maria.wait.get();
                found.map_err(|fault| {
                    if fault == Fault::TooHard { reply.wait = Duration::from_secs(1); }
                    if fault == Fault::IntoFile && old {
                        return (1045, "28000", format!("Access denied for user '{user}'@'%' (using password: {})", if self.password.is_empty() { "NO" } else { "YES" }));
                    }
                    if let Fault::NoFunction(name, ..) = &fault && self.database.is_none() { return (1305, "42000", format!("FUNCTION {name} does not exist")); }
                    if let Fault::NoFunction(name, ..) = &fault { return (1305, "42000", format!("FUNCTION {schema}.{name} does not exist")); }
                    error(&fault, sent, old)
                }).map(|(output, alias)| Done::Rows(output, alias))
            }
            "USE" => match part.get(1) {
                Some(name) => self.enter(state, &name.text).map(|()| Done::Entered),
                None => Err((1064, "42000", syntax(sent, None))),
            },
            "CREATE" | "ALTER" | "DROP" if second == "USER" || second == "ROLE" => needs("CREATE USER"),
            "CREATE" if ["FUNCTION", "PROCEDURE", "TRIGGER", "EVENT", "TEMPORARY"].iter().any(|word| has(word)) => Err((1044, "42000", format!("Access denied for user '{user}'@'%' to database '{}'", if has("SONAME") { "mysql" } else { &schema }))),
            "LOCK" => Err((1044, "42000", format!("Access denied for user '{user}'@'%' to database '{schema}'"))),
            "INSERT" | "UPDATE" | "DELETE" | "REPLACE" | "CREATE" | "DROP" | "TRUNCATE" | "ALTER" | "RENAME" | "LOAD" | "OPTIMIZE" | "REPAIR" if part.len() > 1 => read_only(),
            "GRANT" | "REVOKE" => Err((1045, "28000", format!("Access denied for user '{user}'@'%' (using password: {})", if self.password.is_empty() { "NO" } else { "YES" }))),
            "FLUSH" | "RESET" => needs("RELOAD"),
            "SHUTDOWN" => needs("SHUTDOWN"),
            "CHANGE" | "START" | "STOP" if second == "MASTER" || second == "SLAVE" || second == "REPLICA" => needs("REPLICATION SLAVE ADMIN"),
            "KILL" => Err((1094, "HY000", format!("Unknown thread id: {}", part.last().map_or("0", |word| &word.text)))),
            "CALL" => Err((1370, "42000", format!("execute command denied to user '{user}'@'%' for routine '{schema}.{}'", part.get(1).map_or("", |word| &word.text)))),
            "INSTALL" | "UNINSTALL" | "ANALYZE" => {
                let table = if first.is("ANALYZE") { format!("`{schema}`.`{}`", part.last().map_or("", |word| &word.text)) } else { "`mysql`.`plugin`".to_owned() };
                Err((1142, "42000", format!("INSERT command denied to user '{user}'@'{}' for table {table}", self.host)))
            }
            "SET" => self.set(state, keys, sent, part, &second),
            "BEGIN" | "START" => {
                self.in_transaction = true;
                Ok(Done::Ok)
            }
            "COMMIT" | "ROLLBACK" => {
                self.in_transaction = false;
                Ok(Done::Ok)
            }
            "UNLOCK" | "DO" | "SAVEPOINT" | "RELEASE" => Ok(Done::Ok),
            "PREPARE" => Err((1461, "42000", "Can't create more than max_prepared_stmt_count statements (current value: 0)".to_owned())),
            "EXECUTE" | "DEALLOCATE" => Err((1243, "HY000", format!("Unknown prepared statement handler ({}) given to {}", part.last().map_or("", |word| &word.text), first.text.to_ascii_uppercase()))),
            "WITH" | "CHECK" | "CHECKSUM" | "VALUES" | "HANDLER" | "HELP" | "XA" | "BACKUP" => {
                reply.wait = Duration::from_secs(1);
                Err(error(&Fault::TooHard, sent, false))
            }
            _ => Err((1064, "42000", syntax(sent, Some(first.at)))),
        }
    }

    fn set(&self, state: &DecoyState, keys: &ReaderKeys, sent: &str, part: &[Word], second: &str) -> Result<Done, Error> {
        let needs = |right: &str| Err((1227, "42000", format!("Access denied; you need (at least one of) the {right} privilege(s) for this operation")));
        let maria = self.maria(state, keys, sent);
        let global = second == "GLOBAL";
        let Some(name) = part.get(if ["GLOBAL", "SESSION", "LOCAL"].contains(&second) { 2 } else { 1 }) else { return Err((1064, "42000", syntax(sent, None))) };
        let setting = name.text.to_ascii_lowercase();
        let setting = setting.rsplit('.').next().unwrap_or_default();
        match setting {
            "password" => return Err((1290, "HY000", READ_ONLY.to_owned())),
            "names" | "character" | "charset" | "transaction" | "@" | "role" => return Ok(Done::Ok),
            _ if maria.variable(setting).is_none() => return Err((1193, "HY000", format!("Unknown system variable '{setting}'"))),
            _ => {}
        }
        let old = crate::mysql_catalog::version(&state.company).starts_with("10.5.");
        match setting {
            _ if !global && !name.text.to_ascii_lowercase().starts_with("global.") => Ok(Done::Ok),
            "read_only" => needs(if old { "SUPER, READ_ONLY ADMIN" } else { "READ_ONLY ADMIN" }),
            "max_connections" | "connect_timeout" | "max_statement_time" => needs("SUPER, CONNECTION ADMIN"),
            _ => needs("SUPER"),
        }
    }
}

fn ask(maria: &Maria<'_>, sent: &str, part: &[Word]) -> Result<(Output, Option<String>), Fault> {
    let mut parser = Parser::new(sent, part, true);
    let first = part.first().map(|word| word.text.to_ascii_uppercase()).unwrap_or_default();
    match first.as_str() {
        "SHOW" => show(maria, part, &mut parser).map(|output| (output, None)),
        "SELECT" => {
            if let Some(output) = crate::mysql_show::no_files(part) { return Ok((output, None)); }
            let select = parser.select()?;
            run(maria, &select).map(|output| (output, select.alias))
        }
        _ => {
            let second = part.get(1).ok_or(Fault::Syntax(None))?;
            if !second.is("SELECT") {
                parser.skip_to(second.at);
                let (schema, name) = parser.table_name()?;
                return describe(maria, schema.as_deref(), &name, false, &mut parser, &[]).map(|output| (output, None));
            }
            parser.skip_to(second.at);
            let select = parser.select()?;
            let output = run(maria, &select)?;
            let columns = ["id", "select_type", "table", "type", "possible_keys", "key", "key_len", "ref", "rows", "Extra"];
            let columns = columns.map(|name| Shown { name: name.to_owned(), source: None, kind: if name == "id" { Kind::Int } else { Kind::Text } }).into();
            let row = match output.table {
                Some(table) => vec![text(1), text("SIMPLE"), Some(table.name), text("ALL"), None, None, None, None, text(output.rows.len().max(1)), text(if select.filter.is_some() { "Using where" } else { "" })],
                None => vec![text(1), text("SIMPLE"), None, None, None, None, None, None, None, text("No tables used")],
            };
            Ok((Output { table: None, columns, rows: vec![row] }, None))
        }
    }
}

fn syntax(sent: &str, at: Option<usize>) -> String {
    let sent = sent.trim_end();
    let at = at.unwrap_or(sent.len()).min(sent.len());
    let rest: String = sent.get(at..).unwrap_or_default().chars().take(80).collect();
    let line = 1 + sent.get(..at).unwrap_or_default().matches('\n').count();
    format!("You have an error in your SQL syntax; check the manual that corresponds to your MariaDB server version for the right syntax to use near '{rest}' at line {line}")
}

fn error(fault: &Fault, sent: &str, old: bool) -> Error {
    match fault {
        Fault::Syntax(at) => (1064, "42000", syntax(sent, *at)),
        Fault::TooHard | Fault::NoNumber(..) => (1969, "70100", "Query execution was interrupted (max_statement_time exceeded)".to_owned()),
        Fault::NoTables => (1096, "HY000", "No tables used".to_owned()),
        Fault::NoTable(schema, name, _) => (1146, "42S02", format!("Table '{}.{name}' doesn't exist", schema.as_deref().unwrap_or_default())),
        Fault::NoColumn(name, _, clause) => {
            let place = match (clause, old) {
                (Clause::Select, false) => "SELECT", (Clause::Select, true) => "field list", (Clause::Where, false) => "WHERE", (Clause::Where, true) => "where clause",
                (Clause::Order, false) => "ORDER BY", (Clause::Order, true) => "order clause",
            };
            (1054, "42S22", format!("Unknown column '{name}' in '{place}'"))
        }
        Fault::NoFunction(name, ..) => (1305, "42000", format!("FUNCTION {name} does not exist")),
        Fault::NoVariable(name) => (1193, "HY000", format!("Unknown system variable '{name}'")),
        Fault::IntoFile => (1227, "42000", "Access denied; you need (at least one of) the FILE privilege(s) for this operation".to_owned()),
        Fault::Own(code, text) => {
            let (number, state) = code.split_once(' ').unwrap_or(("1105", "HY000"));
            (number.parse().unwrap_or(1105), state, text.clone())
        }
    }
}
