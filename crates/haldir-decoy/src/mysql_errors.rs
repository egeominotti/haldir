//! How MariaDB words its errors, and what an event says about a question.

use crate::sql_parse::{Clause, Fault};

/// Code, state and text of an error.
pub(crate) type Error = (u16, &'static str, String);

pub(crate) fn classify(question: &str) -> &'static str {
    let upper = question.trim().to_ascii_uppercase();
    if upper.contains("SHOW DATABASES") { "show_databases" }
    else if upper.contains("SHOW TABLES") { "show_tables" }
    else if upper.contains("VERSION") { "select_version" }
    else if upper.starts_with("SELECT") { "select_query" }
    else { "query" }
}

pub(crate) fn syntax(sent: &str, at: Option<usize>) -> String {
    let sent = sent.trim_end();
    let at = at.unwrap_or(sent.len()).min(sent.len());
    let rest: String = sent.get(at..).unwrap_or_default().chars().take(80).collect();
    let line = 1 + sent.get(..at).unwrap_or_default().matches('\n').count();
    format!("You have an error in your SQL syntax; check the manual that corresponds to your MariaDB server version for the right syntax to use near '{rest}' at line {line}")
}

pub(crate) fn error(fault: &Fault, sent: &str, old: bool) -> Error {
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
