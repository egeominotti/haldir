//! `SHOW`: the same lists as in `information_schema`, under other names.

use haldir_core::KeySet;

use crate::mysql_catalog::Maria;
use crate::mysql_status::Counters;
use crate::sql_budget::Budget;
use crate::sql_parse::{Expr, Fault, Item, Parser, Select};
use crate::sql_run::{Output, Shown, Value, World, run};
use crate::sql_table::{Cell, Column, Kind, Table, text};
use crate::sql_words::{Sort, Word};

/// Puts one table in the place of all others.
struct Only<'m> {
    maria: &'m Maria<'m>,
    table: Table,
}

impl World for Only<'_> {
    fn maria(&self) -> bool {
        true
    }

    fn table(&self, _: Option<&str>, _: &str, _: usize) -> Result<Table, Fault> {
        Ok(self.table.clone())
    }

    fn variable(&self, name: &str) -> Option<Value> {
        self.maria.variable(name)
    }

    fn function(&self, name: &str, args: &[Value], at: usize) -> Result<Value, Fault> {
        self.maria.function(name, args, at)
    }

    fn budget(&self) -> &Budget {
        self.maria.budget
    }

    fn keys_in(&self, text: &str) -> KeySet {
        self.maria.keys_in(text)
    }
}

/// The rows of a table that fit `LIKE` or `WHERE`, if one of them follows.
fn those(maria: &Maria<'_>, table: Table, parser: &mut Parser<'_>, rest: &[Word]) -> Result<Output, Fault> {
    let first = table.columns.first().map(|column| column.name.clone()).unwrap_or_default();
    let filter = match rest {
        [] => None,
        [like, word, ..] if like.is("LIKE") && word.kind == Sort::Text => Some(Expr::Like(Expr::Column(first, 0).into(), Expr::Text(word.text.clone()).into(), true)),
        [word, ..] if word.is("WHERE") => {
            parser.skip_to(word.at);
            parser.expect("WHERE")?;
            Some(parser.expr()?)
        }
        [word, ..] => return Err(Fault::Syntax(Some(word.at))),
    };
    let select = Select { items: vec![Item { expr: Expr::Star, alias: None, text: String::new() }], table: Some(String::new()), filter, ..Select::default() };
    run(&Only { maria, table }, &select)
}

/// Columns of a list under the names that `SHOW` gives them.
fn renamed(mut table: Table, names: &[(&str, &str)], keep: impl Fn(&dyn Fn(&str) -> Cell) -> bool) -> Table {
    let place = |wanted: &str| table.columns.iter().position(|column| column.name == wanted);
    let places: Vec<usize> = names.iter().filter_map(|(_, name)| place(name)).collect();
    let columns = names.iter().filter_map(|(label, name)| Some(Column { name: (*label).to_owned(), ..table.columns.get(place(name)?)?.clone() })).collect();
    let rows = table.rows.iter().filter(|row| keep(&|name| place(name).and_then(|at| row.get(at).cloned()).flatten()))
        .map(|row| places.iter().map(|at| row.get(*at).cloned().flatten()).collect()).collect();
    (table.columns, table.rows) = (columns, rows);
    table
}

/// A table that stands nowhere else.
fn made(columns: &[(&str, Kind)], rows: Vec<Vec<Cell>>) -> Output {
    let columns = columns.iter().map(|(name, kind)| crate::sql_run::Shown { name: (*name).to_owned(), source: None, kind: *kind }).collect();
    Output { columns, rows, ..Output::default() }
}

pub(crate) fn show(maria: &Maria<'_>, words: &[Word], parser: &mut Parser<'_>) -> Result<Output, Fault> {
    let lists = |name: &str| maria.table(Some("information_schema"), name, 0);
    let company = maria.data.company;
    // Words that change nothing here.
    let mut rest = words.get(1..).unwrap_or_default();
    let mut full = false;
    while let [word, after @ ..] = rest {
        if !["FULL", "GLOBAL", "SESSION", "EXTENDED", "LOCAL", "STORAGE", "ALL"].iter().any(|known| word.is(known)) { break; }
        full |= word.is("FULL");
        rest = after;
    }
    let Some((what, mut rest)) = rest.split_first() else { return Err(Fault::Syntax(None)) };
    // `FROM a.b` or `FROM b FROM a`.
    let mut names: Vec<&str> = Vec::new();
    while let [from, name, after @ ..] = rest {
        if !(from.is("FROM") || from.is("IN") || from.is(".")) { break; }
        if from.is(".") { names.insert(0, &name.text) } else { names.push(&name.text) }
        rest = after;
    }
    if names.len() == 2 && words.iter().any(|word| word.is(".")) { names.reverse(); }
    let rest = if rest.first().is_some_and(|word| word.is(";")) { &[] } else { rest };
    let text_of = |cell: Cell| cell.unwrap_or_default();

    match what.text.to_ascii_uppercase().as_str() {
        "DATABASES" | "SCHEMAS" => {
            let label = like_label("Database", rest);
            those(maria, renamed(lists("SCHEMATA")?, &[(&label, "SCHEMA_NAME")], |_| true), parser, rest).map(sorted)
        }
        "TABLES" => {
            let database = names.first().map(|name| (*name).to_owned()).or_else(|| maria.session.database.clone()).ok_or_else(no_database)?;
            if !maria.databases().contains(&database) { return Err(Fault::Own("1049 42000", format!("Unknown database '{database}'"))); }
            let label = like_label(&format!("Tables_in_{database}"), rest);
            let mut labels = vec![(label.as_str(), "TABLE_NAME")];
            if full { labels.push(("Table_type", "TABLE_TYPE")); }
            those(maria, renamed(lists("TABLES")?, &labels, |cell| text_of(cell("TABLE_SCHEMA")) == database), parser, rest).map(sorted)
        }
        "TABLE" => {
            if !rest.first().is_some_and(|word| word.is("STATUS")) { return Err(Fault::Syntax(rest.first().map(|word| word.at))); }
            let (named, rest) = match rest.get(1..).unwrap_or_default() {
                [from, name, after @ ..] if from.is("FROM") || from.is("IN") => (Some(name.text.clone()), after),
                after => (None, after),
            };
            let database = named.or_else(|| maria.session.database.clone()).ok_or_else(no_database)?;
            if !maria.databases().contains(&database) { return Err(Fault::Own("1049 42000", format!("Unknown database '{database}'"))); }
            let labels = [
                ("Name", "TABLE_NAME"), ("Engine", "ENGINE"), ("Version", "VERSION"), ("Row_format", "ROW_FORMAT"), ("Rows", "TABLE_ROWS"), ("Avg_row_length", "AVG_ROW_LENGTH"), ("Data_length", "DATA_LENGTH"),
                ("Max_data_length", "MAX_DATA_LENGTH"), ("Index_length", "INDEX_LENGTH"), ("Data_free", "DATA_FREE"), ("Auto_increment", "AUTO_INCREMENT"), ("Create_time", "CREATE_TIME"), ("Update_time", "UPDATE_TIME"),
                ("Check_time", "CHECK_TIME"), ("Collation", "TABLE_COLLATION"), ("Checksum", "CHECKSUM"), ("Create_options", "CREATE_OPTIONS"), ("Comment", "TABLE_COMMENT"), ("Max_index_length", "MAX_INDEX_LENGTH"), ("Temporary", "TEMPORARY"),
            ];
            let mut table = renamed(lists("TABLES")?, &labels, |cell| text_of(cell("TABLE_SCHEMA")) == database);
            table.columns.iter_mut().for_each(|column| column.known = true);
            those(maria, table, parser, rest).map(sorted)
        }
        "COLUMNS" | "FIELDS" => describe(maria, names.get(1).copied(), names.first().copied().ok_or(Fault::Syntax(rest.first().map(|word| word.at)))?, full, parser, rest),
        "VARIABLES" => those(maria, renamed(lists("SESSION_VARIABLES")?, &[("Variable_name", "VARIABLE_NAME"), ("Value", "VARIABLE_VALUE")], |_| true), parser, rest),
        "STATUS" => {
            let numbers = Counters::of(maria.state).list(maria.state, maria.session, words.iter().take(2).any(|word| word.is("GLOBAL")));
            let columns = vec![Column::new("Variable_name", Kind::Varchar(64)), Column::new("Value", Kind::Varchar(4096))];
            let rows = numbers.iter().map(|(name, value)| vec![text(name), text(value)]).collect();
            // It has some hundred more, but a list that is asked for by name is mostly for these.
            if rest.is_empty() { return Err(Fault::TooHard); }
            those(maria, Table { schema: "information_schema".to_owned(), name: "SESSION_STATUS".to_owned(), columns, rows, ..Table::default() }, parser, rest)
        }
        "PROCESSLIST" => {
            let labels = [("Id", "ID"), ("User", "USER"), ("Host", "HOST"), ("db", "DB"), ("Command", "COMMAND"), ("Time", "TIME"), ("State", "STATE"), ("Info", "INFO"), ("Progress", "PROGRESS")];
            let mut table = renamed(lists("PROCESSLIST")?, &labels, |_| true);
            for row in &mut table.rows {
                if let Some(state) = row.get_mut(6).filter(|state| state.as_deref() == Some("Filling schema table")) { *state = text("starting"); }
            }
            those(maria, table, parser, rest).map(|mut output| {
                output.table = None;
                output.columns.iter_mut().for_each(|shown| shown.source = None);
                output
            })
        }
        "ENGINES" => those(maria, renamed(lists("ENGINES")?, &[("Engine", "ENGINE"), ("Support", "SUPPORT"), ("Comment", "COMMENT"), ("Transactions", "TRANSACTIONS"), ("XA", "XA"), ("Savepoints", "SAVEPOINTS")], |_| true), parser, rest),
        "GRANTS" => {
            let user = &maria.session.user;
            let hash = crate::mysql_wire::stored(&maria.session.password);
            let by = if hash.is_empty() { String::new() } else { format!(" IDENTIFIED BY PASSWORD '{hash}'") };
            let rows = if maria.is_admin() {
                vec![vec![Some(format!("GRANT SELECT, PROCESS, SHOW DATABASES, BINLOG MONITOR, SHOW VIEW ON *.* TO `{user}`@`%`{by}"))]]
            } else {
                vec![vec![Some(format!("GRANT USAGE ON *.* TO `{user}`@`%`{by}"))], vec![Some(format!("GRANT SELECT, INSERT, UPDATE ON `{}`.* TO `{user}`@`%`", company.database))]]
            };
            Ok(made(&[(&format!("Grants for {user}@%"), Kind::Text)], rows))
        }
        "WARNINGS" | "ERRORS" => Ok(made(&[("Level", Kind::Text), ("Code", Kind::Int), ("Message", Kind::Text)], maria.session.failed.iter().map(|(code, message)| vec![text("Error"), text(code), text(message)]).collect())),
        "MASTER" | "BINLOG" if rest.first().is_some_and(|word| word.is("STATUS")) => Ok(made(&[("File", Kind::Text), ("Position", Kind::Long), ("Binlog_Do_DB", Kind::Text), ("Binlog_Ignore_DB", Kind::Text)], Vec::new())),
        "BINARY" | "MASTER" => Err(Fault::Own("1381 HY000", "You are not using binary logging".to_owned())),
        "SLAVE" | "REPLICA" => {
            Err(Fault::Own("1227 42000", "Access denied; you need (at least one of) the SUPER, SLAVE MONITOR privilege(s) for this operation".to_owned()))
        }
        "CREATE" => match rest {
            [kind, name, ..] if kind.is("TABLE") => {
                let (schema, name) = match rest { [_, schema, dot, name, ..] if dot.is(".") => (Some(schema.text.as_str()), name), _ => (None, name) };
                let table = maria.table(schema, &name.text, name.at)?;
                Ok(made(&[("Table", Kind::Text), ("Create Table", Kind::Text)], vec![vec![text(&table.name), Some(definition(&table))]]))
            }
            [kind, name, ..] if kind.is("DATABASE") || kind.is("SCHEMA") => {
                if !maria.databases().contains(&name.text) { return Err(Fault::Own("1049 42000", format!("Unknown database '{}'", name.text))); }
                let made_as = format!("CREATE DATABASE `{}` /*!40100 DEFAULT CHARACTER SET utf8mb4 COLLATE utf8mb4_general_ci */", name.text);
                Ok(made(&[("Database", Kind::Text), ("Create Database", Kind::Text)], vec![vec![text(&name.text), Some(made_as)]]))
            }
            _ => Err(Fault::TooHard),
        },
        "TRIGGERS" | "EVENTS" | "PLUGINS" | "INDEX" | "INDEXES" | "KEYS" | "PRIVILEGES" | "PROCEDURE" | "FUNCTION" | "OPEN" | "CHARACTER" | "COLLATION" | "ENGINE" | "RELAYLOG" | "PROFILES" => Err(Fault::TooHard),
        _ => Err(Fault::Syntax(Some(what.at))),
    }
}

fn no_database() -> Fault {
    Fault::Own("1046 3D000", "No database selected".to_owned())
}

/// The name of the first column tells the pattern too.
fn like_label(name: &str, rest: &[Word]) -> String {
    match rest {
        [like, pattern, ..] if like.is("LIKE") => format!("{name} ({})", pattern.text),
        _ => name.to_owned(),
    }
}

fn sorted(mut output: Output) -> Output {
    output.rows.sort();
    output
}

pub(crate) fn describe(maria: &Maria<'_>, schema: Option<&str>, name: &str, full: bool, parser: &mut Parser<'_>, rest: &[Word]) -> Result<Output, Fault> {
    let table = maria.table(schema, name, 0)?;
    let mut columns = vec![
        Column::new("Field", Kind::Varchar(64)), Column::new("Type", Kind::Text), Column::new("Null", Kind::Varchar(3)), Column::new("Key", Kind::Varchar(3)), Column { nullable: true, ..Column::new("Default", Kind::Text) }, Column::new("Extra", Kind::Varchar(80)),
    ];
    let mut rows: Vec<Vec<Cell>> = table.columns.iter().map(|column| vec![
        text(&column.name), Some(column.kind.in_maria()), text(if column.nullable { "YES" } else { "NO" }), text(if column.key { "PRI" } else { "" }), None, text(if column.kind == Kind::Serial { "auto_increment" } else { "" }),
    ]).collect();
    if full {
        columns.insert(2, Column { nullable: true, ..Column::new("Collation", Kind::Varchar(64)) });
        columns.extend([Column::new("Privileges", Kind::Varchar(80)), Column::new("Comment", Kind::Varchar(1024))]);
        for (row, column) in rows.iter_mut().zip(&table.columns) {
            row.insert(2, matches!(column.kind, Kind::Varchar(_) | Kind::Text).then(|| "utf8mb4_general_ci".to_owned()));
            row.extend([text(if maria.is_admin() { "select" } else { "select,insert,update" }), text("")]);
        }
    }
    // A pattern or the name of one column.
    let of_columns = Table { schema: "information_schema".to_owned(), name: "COLUMNS".to_owned(), columns, rows, ..Table::default() };
    those(maria, of_columns, parser, rest)
}

fn definition(table: &Table) -> String {
    let mut lines: Vec<String> = table.columns.iter().map(|column| {
        let end = match (column.nullable, column.kind) { (true, _) => " DEFAULT NULL", (false, Kind::Serial) => " NOT NULL AUTO_INCREMENT", _ => " NOT NULL" };
        format!("  `{}` {}{end}", column.name, column.kind.in_maria())
    }).collect();
    if let Some(key) = table.columns.iter().find(|column| column.key) { lines.push(format!("  PRIMARY KEY (`{}`)", key.name)); }
    let last = table.rows.last().and_then(|row| row.first()?.as_ref()?.parse::<u64>().ok()).filter(|_| table.columns.first().is_some_and(|column| column.kind == Kind::Serial));
    let next = last.map(|last| format!(" AUTO_INCREMENT={}", last + 1)).unwrap_or_default();
    format!("CREATE TABLE `{}` (\n{}\n) ENGINE=InnoDB{next} DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci", table.name, lines.join(",\n"))
}

/// The first questions of `mysqldump`. Only the engine of a cluster has such files.
pub(crate) fn no_files(part: &[Word]) -> Option<Output> {
    let from = part.iter().position(|word| word.is("FROM"))?;
    let is_asked = [("INFORMATION_SCHEMA", 1), (".", 2), ("FILES", 3)].iter().all(|(text, at)| part.get(from + at).is_some_and(|word| word.is(text)));
    let columns = part.get(1..from)?.iter().filter(|word| word.kind == Sort::Word && !word.is("DISTINCT"));
    is_asked.then(|| Output { columns: columns.map(|word| Shown { name: word.text.clone(), source: None, kind: Kind::Text }).collect(), ..Output::default() })
}
