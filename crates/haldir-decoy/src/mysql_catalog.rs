//! What MariaDB knows about itself: its settings, its functions and the lists of what it holds.

use std::cell::Cell as Shared;
use std::time::Duration;

use haldir_core::{Company, Moment};

use crate::mysql_reply::Session;
use crate::mysql_wire::stored;
use crate::persist::DecoyState;
use crate::sql_data::Data;
use crate::sql_functions::{common, is_there};
use crate::sql_parse::Fault;
use crate::sql_run::{Value, World, number};
use crate::sql_table::{Cell, Column, Kind, Table, text};

/// Settings and lists of the packages of Debian 11 and 12, read from servers of these versions.
fn is_10_5(company: &Company) -> bool {
    company.number("maria version", 0, 2) == 0
}

const FUNCTIONS: &str = include_str!("facts/maria_functions.txt");

pub(crate) fn version(company: &Company) -> &'static str {
    if is_10_5(company) { "10.5.23-MariaDB-0+deb11u1" } else { "10.11.19-MariaDB-0+deb12u1" }
}

fn settings(company: &Company) -> &'static str {
    if is_10_5(company) { include_str!("facts/maria_10_5.txt") } else { include_str!("facts/maria_10_11.txt") }
}

fn catalog(company: &Company) -> &'static str {
    if is_10_5(company) { include_str!("facts/maria_catalog_10_5.txt") } else { include_str!("facts/maria_catalog_10_11.txt") }
}

pub(crate) struct Maria<'a> {
    pub(crate) state: &'a DecoyState,
    pub(crate) session: &'a Session,
    pub(crate) data: Data<'a>,
    /// How long the question takes.
    pub(crate) wait: Shared<Duration>,
    pub(crate) question: &'a str,
}

impl Maria<'_> {
    pub(crate) fn is_admin(&self) -> bool {
        self.session.user != self.data.company.db_user
    }

    /// Names and values, with those that differ between machines.
    pub(crate) fn settings(&self) -> impl Iterator<Item = (&'static str, String)> {
        let company = self.data.company;
        settings(company).lines().map(|line| {
            let (name, value) = line.split_once(' ').unwrap_or((line, ""));
            (name, if value.contains('@') {
                value.replace("@host@", &company.db.name).replace("@id@", &company.number("maria server id", 2, 400).to_string())
                    .replace("@uid@", &crate::words::random(company, "maria uid", 27, &crate::words::BASE64_URL[..62]))
            } else {
                value.to_owned()
            })
        })
    }

    pub(crate) fn databases(&self) -> Vec<String> {
        let mut all = vec!["information_schema".to_owned()];
        if self.is_admin() { all.extend(["mysql".to_owned(), "performance_schema".to_owned()]); }
        all.push(self.data.company.database.clone());
        all.sort();
        all
    }

    /// Who may log in: name, host and stored password.
    fn users(&self) -> Vec<(String, &'static str, String)> {
        let company = self.data.company;
        let own = |user: &str| if user == self.session.user { stored(&self.session.password) } else { format!("*{}", company.hex(&format!("maria {user}"), 40).to_uppercase()) };
        let mut all = vec![("mariadb.sys".to_owned(), "localhost", String::new()), ("root".to_owned(), "localhost", "invalid".to_owned())];
        if self.session.user == "root" || self.session.user == "admin" { all.push((self.session.user.clone(), "%", own(&self.session.user))); }
        let app = if self.session.user == company.db_user { own(&company.db_user) } else { stored(&self.data.keys.api_key) };
        all.push((company.db_user.clone(), "%", app));
        all.push((company.choose("maria copier", ["repl", "replication", "replica"]).to_owned(), "%", own("copier")));
        all
    }

    fn processes(&self) -> Vec<Vec<(&'static str, Cell)>> {
        let session = self.session;
        let up = self.state.uptime_secs("mysql");
        let row = |id: u64, user: &str, host: String, db: Cell, command: &str, time: u64, state: &str, info: Cell| vec![
            ("ID", text(id)), ("USER", text(user)), ("HOST", Some(host)), ("DB", db), ("COMMAND", text(command)), ("TIME", text(time)), ("STATE", text(state)), ("INFO", info),
            ("TIME_MS", text(format!("{time}.{:03}", if time == 0 { 0 } else { up % 1_000 }))), ("STAGE", text(0)), ("MAX_STAGE", text(0)), ("PROGRESS", text("0.000")),
        ];
        let mut all = Vec::new();
        if self.is_admin() {
            all.push(row(5, "system user", String::new(), None, "Slave_IO", up, "Waiting for master to send event", None));
            all.push(row(6, "system user", String::new(), None, "Slave_SQL", up % 173, "Slave has read all relay log; waiting for more updates", None));
        }
        all.push(row(session.connection.into(), &session.user, format!("{}:{}", session.host, session.port), session.database.clone(), "Query", 0, "Filling schema table", text(self.question)));
        all
    }

    fn list(&self, name: &str) -> Vec<Vec<(&'static str, Cell)>> {
        let company = self.data.company;
        let collation = "utf8mb4_general_ci";
        let old = if is_10_5(company) { "utf8" } else { "utf8mb3" };
        let built = self.data.now - self.data.now % 86_400 - 86_400 * company.number("maria built", 40, 300) + company.number("maria hour", 20_000, 80_000);
        let time = |table: &str| text(Moment::at(built + company.number(table, 0, 90)).sql());
        match name {
            "SCHEMATA" => self.databases().into_iter().map(|name| {
                let (set, collation) = if name.ends_with("_schema") { (old, format!("{old}_general_ci")) } else { ("utf8mb4", collation.to_owned()) };
                vec![("CATALOG_NAME", text("def")), ("SCHEMA_NAME", Some(name)), ("DEFAULT_CHARACTER_SET_NAME", text(set)), ("DEFAULT_COLLATION_NAME", Some(collation)), ("SQL_PATH", None), ("SCHEMA_COMMENT", text(""))]
            }).collect(),
            "TABLES" => {
                let mut all = Vec::new();
                for line in catalog(company).lines().filter(|line| line.starts_with("T\t")) {
                    let mut parts = line.split('\t').skip(1);
                    let mut next = || parts.next().unwrap_or_default();
                    let (schema, name, kind, engine, rows) = (next(), next(), next(), next(), next());
                    if schema == "mysql" && !self.is_admin() { continue; }
                    all.push(vec![
                        ("TABLE_CATALOG", text("def")), ("TABLE_SCHEMA", text(schema)), ("TABLE_NAME", text(name)), ("TABLE_TYPE", text(kind)), ("ENGINE", (engine != "-").then(|| engine.to_owned())),
                        ("VERSION", text(if schema == "mysql" { 10 } else { 11 })), ("ROW_FORMAT", text(if engine == "InnoDB" { "Dynamic" } else if engine == "Aria" { "Page" } else { "Fixed" })),
                        ("TABLE_ROWS", (rows != "-").then(|| rows.to_owned())), ("TABLE_COLLATION", Some(format!("{old}_general_ci"))), ("CREATE_OPTIONS", text("")), ("TABLE_COMMENT", text("")), ("TEMPORARY", text(if schema == "mysql" { "N" } else { "Y" })),
                    ]);
                }
                all.extend(self.data.layouts().into_iter().map(|table| {
                    let span = self.data.span(&table);
                    let rows = span.end - span.start;
                    let size = 16_384 * (1 + rows / 120);
                    let next = table.columns.first().filter(|column| column.kind == Kind::Serial).map(|_| (span.end + 1).to_string());
                    vec![
                        ("TABLE_CATALOG", text("def")), ("TABLE_SCHEMA", text(&company.database)), ("CREATE_TIME", time(&table.name)), ("TABLE_NAME", Some(table.name)), ("TABLE_TYPE", text("BASE TABLE")),
                        ("ENGINE", text("InnoDB")), ("VERSION", text(10)), ("ROW_FORMAT", text("Dynamic")), ("TABLE_ROWS", text(rows)), ("AVG_ROW_LENGTH", text(size / rows.max(1))), ("DATA_LENGTH", text(size)),
                        ("MAX_DATA_LENGTH", text(0)), ("INDEX_LENGTH", text(0)), ("DATA_FREE", text(0)), ("AUTO_INCREMENT", next), ("TABLE_COLLATION", text(collation)),
                        ("CREATE_OPTIONS", text("")), ("TABLE_COMMENT", text("")), ("MAX_INDEX_LENGTH", text(0)), ("TEMPORARY", text("N")),
                    ]
                }));
                all
            }
            "COLUMNS" => {
                let mut all = Vec::new();
                for table in self.data.layouts() {
                    for (at, column) in table.columns.iter().enumerate() {
                        let kind = column.kind.in_maria();
                        let letters = match column.kind { Kind::Varchar(length) => Some(u32::from(length)), Kind::Text => Some(65_535), _ => None };
                        let (digits, scale) = match column.kind {
                            Kind::Serial => (Some(20), Some(0)), Kind::Long => (Some(19), Some(0)), Kind::Int => (Some(10), Some(0)), Kind::Flag => (Some(3), Some(0)), Kind::Money => (Some(10), Some(2)), _ => (None, None),
                        };
                        let bytes = letters.map(|letters| if column.kind == Kind::Text { letters } else { letters * 4 });
                        all.push(vec![
                            ("TABLE_CATALOG", text("def")), ("TABLE_SCHEMA", text(&company.database)), ("TABLE_NAME", text(&table.name)), ("COLUMN_NAME", text(&column.name)), ("ORDINAL_POSITION", text(at + 1)),
                            ("COLUMN_DEFAULT", column.nullable.then(|| "NULL".to_owned())), ("IS_NULLABLE", text(if column.nullable { "YES" } else { "NO" })), ("DATA_TYPE", text(kind.split('(').next().unwrap_or_default())),
                            ("CHARACTER_MAXIMUM_LENGTH", letters.map(|n| n.to_string())), ("CHARACTER_OCTET_LENGTH", bytes.map(|n| n.to_string())), ("NUMERIC_PRECISION", digits.map(|n: u8| n.to_string())), ("NUMERIC_SCALE", scale.map(|n: u8| n.to_string())),
                            ("DATETIME_PRECISION", (column.kind == Kind::Time).then(|| "0".to_owned())), ("CHARACTER_SET_NAME", letters.map(|_| "utf8mb4".to_owned())), ("COLLATION_NAME", letters.map(|_| collation.to_owned())), ("COLUMN_TYPE", Some(kind)),
                            ("COLUMN_KEY", text(if column.key { "PRI" } else { "" })), ("EXTRA", text(if column.kind == Kind::Serial { "auto_increment" } else { "" })), ("PRIVILEGES", text(if self.is_admin() { "select" } else { "select,insert,update" })),
                            ("COLUMN_COMMENT", text("")), ("IS_GENERATED", text("NEVER")), ("GENERATION_EXPRESSION", None),
                        ]);
                    }
                }
                all
            }
            "PROCESSLIST" => self.processes(),
            "USER_PRIVILEGES" => {
                let rights: &[&str] = if self.is_admin() { &["SELECT", "PROCESS", "SHOW DATABASES", "BINLOG MONITOR", "SHOW VIEW"] } else { &["USAGE"] };
                rights.iter().map(|right| vec![("GRANTEE", Some(format!("'{}'@'%'", self.session.user))), ("TABLE_CATALOG", text("def")), ("PRIVILEGE_TYPE", text(right)), ("IS_GRANTABLE", text("NO"))]).collect()
            }
            "ENGINES" => [
                ("CSV", "YES", "Stores tables as CSV files", "NO", "NO", "NO"), ("MRG_MyISAM", "YES", "Collection of identical MyISAM tables", "NO", "NO", "NO"),
                ("MEMORY", "YES", "Hash based, stored in memory, useful for temporary tables", "NO", "NO", "NO"),
                ("Aria", "YES", "Crash-safe tables with MyISAM heritage. Used for internal temporary tables and privilege tables", "NO", "NO", "NO"),
                ("MyISAM", "YES", "Non-transactional engine with good performance and small data footprint", "NO", "NO", "NO"), ("SEQUENCE", "YES", "Generated tables filled with sequential values", "YES", "NO", "YES"),
                ("InnoDB", "DEFAULT", "Supports transactions, row-level locking, foreign keys and encryption for tables", "YES", "YES", "YES"), ("PERFORMANCE_SCHEMA", "YES", "Performance Schema", "NO", "NO", "NO"),
            ].map(|(engine, support, comment, transactions, xa, savepoints)| vec![("ENGINE", text(engine)), ("SUPPORT", text(support)), ("COMMENT", text(comment)), ("TRANSACTIONS", text(transactions)), ("XA", text(xa)), ("SAVEPOINTS", text(savepoints))]).to_vec(),
            "user" => self.users().into_iter().map(|(name, host, hash)| {
                let right = |on: bool| text(if on { "Y" } else { "N" });
                let root = name == "root" && host == "localhost";
                let mut row = vec![
                    ("Host", text(host)), ("Password", text(&hash)), ("plugin", text("mysql_native_password")), ("authentication_string", text(&hash)), ("ssl_type", text("")), ("ssl_cipher", text("")), ("x509_issuer", text("")),
                    ("x509_subject", text("")), ("max_questions", text(0)), ("max_updates", text(0)), ("max_connections", text(0)), ("max_user_connections", text(0)), ("password_expired", text("N")), ("is_role", text("N")),
                    ("default_role", text("")), ("max_statement_time", text("0.000000")),
                ];
                let reads = root || (name == self.session.user && self.is_admin());
                row.extend([("Select_priv", right(reads)), ("Process_priv", right(reads)), ("Show_db_priv", right(reads)), ("Show_view_priv", right(reads)), ("Repl_client_priv", right(reads))]);
                row.push(("Repl_slave_priv", right(root || hash == *self.users().last().map_or("", |(_, _, last)| last))));
                row.extend(RIGHTS.map(|name| (name, right(root))));
                row.push(("User", Some(name)));
                row
            }).collect(),
            _ => Vec::new(),
        }
    }

    fn values(&self) -> Table {
        let columns = vec![Column::new("VARIABLE_NAME", Kind::Varchar(64)), Column::new("VARIABLE_VALUE", Kind::Varchar(4096))];
        let rows = self.settings().map(|(name, value)| vec![text(name), Some(value)]).collect();
        Table { schema: "information_schema".to_owned(), name: "SESSION_VARIABLES".to_owned(), columns, rows, ..Table::default() }
    }
}

const RIGHTS: [&str; 25] = [
    "Insert_priv", "Update_priv", "Delete_priv", "Create_priv", "Drop_priv", "Reload_priv", "Shutdown_priv", "File_priv", "Grant_priv", "References_priv", "Index_priv", "Alter_priv", "Super_priv",
    "Create_tmp_table_priv", "Lock_tables_priv", "Execute_priv", "Create_view_priv", "Create_routine_priv", "Alter_routine_priv", "Create_user_priv", "Event_priv", "Trigger_priv", "Create_tablespace_priv",
    "Delete_history_priv", "Delete_versioning_rows_priv",
];

impl World for Maria<'_> {
    fn maria(&self) -> bool {
        true
    }

    fn table(&self, schema: Option<&str>, name: &str, at: usize) -> Result<Table, Fault> {
        let Some(schema) = schema.or(self.session.database.as_deref()) else { return Err(Fault::Own("1046 3D000", "No database selected".to_owned())) };
        let missing = || Fault::NoTable(Some(schema.to_owned()), name.to_owned(), at);
        if schema == self.data.company.database {
            let layout = self.data.layouts().into_iter().find(|layout| layout.name == name).ok_or_else(missing)?;
            return Ok(self.data.table(layout, 0));
        }
        let lists = schema.eq_ignore_ascii_case("information_schema");
        if !lists && schema != "mysql" { return Err(missing()); }
        if schema == "mysql" && !self.is_admin() {
            return Err(Fault::Own("1142 42000", format!("SELECT command denied to user '{}'@'{}' for table `mysql`.`{name}`", self.session.user, self.session.host)));
        }
        let (schema, wanted) = if lists { ("information_schema", name.to_uppercase()) } else { ("mysql", name.to_owned()) };
        if lists && matches!(wanted.as_str(), "GLOBAL_VARIABLES" | "SESSION_VARIABLES") { return Ok(self.values()); }
        let mut lines = catalog(self.data.company).lines().skip_while(|line| !line.starts_with(&format!("T\t{schema}\t{wanted}\t")));
        if lines.next().is_none() {
            return Err(if lists { Fault::Own("1109 42S02", format!("Unknown table '{name}' in information_schema")) } else { missing() });
        }
        let columns: Vec<Column> = lines.map_while(|line| line.strip_prefix("C\t")).map(|line| {
            let mut parts = line.split('\t');
            let (name, kind, nullable) = (parts.next().unwrap_or_default(), parts.next().unwrap_or_default(), parts.next() == Some("YES"));
            Column { nullable, ..Column::new(name, Kind::of_maria(kind)) }
        }).collect();
        let rows = self.list(&wanted);
        let known: Vec<&str> = rows.iter().flatten().map(|(name, _)| *name).collect();
        if columns.is_empty() || rows.is_empty() { return Err(Fault::TooHard); }
        let mut table = Table { schema: schema.to_owned(), name: wanted, columns, ..Table::default() };
        table.fill(rows, &known);
        Ok(table)
    }

    fn variable(&self, name: &str) -> Option<Value> {
        let value = match name {
            "warning_count" | "error_count" | "last_insert_id" | "identity" | "insert_id" | "in_transaction" => "0".to_owned(),
            "pseudo_thread_id" => self.session.connection.to_string(),
            _ => self.settings().find(|(known, _)| known.eq_ignore_ascii_case(name))?.1,
        };
        Some(match value.as_str() {
            "ON" => Value::new(1, Kind::Int),
            "OFF" => Value::new(0, Kind::Int),
            number if !number.is_empty() && number.bytes().all(|byte| byte.is_ascii_digit()) => Value::new(value, Kind::Long),
            _ => Value::new(value, Kind::Text),
        })
    }

    fn function(&self, name: &str, args: &[Value], at: usize) -> Result<Value, Fault> {
        let session = self.session;
        let words = |text: String| Ok(Value::new(text, Kind::Text));
        let first = args.first().and_then(|arg| arg.text.as_deref());
        match (name, args.len()) {
            ("version", 0) => words(version(self.data.company).to_owned()),
            ("database" | "schema", 0) => Ok(Value { text: session.database.clone(), kind: Kind::Text }),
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
