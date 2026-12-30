//! The functions of MariaDB that a visitor tries first.

use std::time::Duration;

use haldir_core::Moment;

use crate::mysql_catalog::{Maria, version};
use crate::mysql_wire::stored;
use crate::sql_functions::{common, is_there};
use crate::sql_parse::Fault;
use crate::sql_run::{Value, number};
use crate::sql_table::Kind;

const FUNCTIONS: &str = include_str!("facts/maria_functions.txt");

impl Maria<'_> {
    pub(crate) fn call(&self, name: &str, args: &[Value], at: usize) -> Result<Value, Fault> {
        let session = self.session;
        let words = |text: String| Ok(Value::new(text, Kind::Text));
        let first = args.first().and_then(|arg| arg.text.as_deref());
        match (name, args.len()) {
            ("version", 0) => words(version(self.data.company).to_owned()),
            ("database" | "schema", 0) => Ok(Value::of(session.database.clone(), Kind::Text)),
            ("user" | "session_user" | "system_user", 0) => words(format!("{}@{}", session.user, session.host)),
            ("current_user", 0) => words(format!("{}@%", session.user)),
            ("connection_id", 0) => Ok(Value::new(session.connection, Kind::Int)),
            ("now" | "current_timestamp" | "sysdate" | "localtime", 0) => Ok(Value::new(Moment::at(self.data.now).sql(), Kind::Time)),
            ("curdate" | "current_date", 0) => words(Moment::at(self.data.now).day()),
            ("curtime" | "current_time", 0) => words(Moment::at(self.data.now).time()),
            ("unix_timestamp", 0) => Ok(Value::new(self.data.now, Kind::Long)),
            ("found_rows", 0) => Ok(Value::new(1, Kind::Long)),
            ("row_count", 0) => Ok(Value::new(-1, Kind::Long)),
            ("last_insert_id", 0) => Ok(Value::new(0, Kind::Long)),
            ("load_file", 1) => Ok(Value::null(Kind::Text)),
            ("password", 1) => words(stored(first.unwrap_or_default())),
            ("sleep", 1) => {
                let time = Duration::try_from_secs_f64(number(first.unwrap_or("0")).max(0.0)).unwrap_or(Duration::MAX);
                self.wait.set(self.wait.get().saturating_add(time));
                if self.wait.get() >= Duration::from_secs(1) { Err(Fault::TooHard) } else { Ok(Value::new(0, Kind::Int)) }
            }
            // It works at most as long as a question may take.
            ("benchmark", 2) => if number(first.unwrap_or("0")) > 500_000.0 { Err(Fault::TooHard) } else { Ok(Value::new(0, Kind::Int)) },
            // The error shows what an attacker asked for.
            ("extractvalue", 2) | ("updatexml", 3) => {
                let path: String = args.get(1).and_then(|arg| arg.text.as_deref()).unwrap_or_default().chars().take(32).collect();
                Err(Fault::Own("1105 HY000", format!("XPATH syntax error: '{path}'")))
            }
            _ => match common(name, args, true) {
                Some(found) => found,
                None if is_there(FUNCTIONS, name, if version(self.data.company).starts_with("10.5.") { "10.5" } else { "10.11" }) => Err(Fault::TooHard),
                None => Err(Fault::NoFunction(name.to_owned(), at, Vec::new())),
            },
        }
    }
}
