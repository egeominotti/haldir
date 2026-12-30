//! What PostgreSQL knows about itself: the tables that list databases, users, tables and settings.

use std::cell::Cell as Shared;
use std::time::Duration;

use crate::persist::DecoyState;
use crate::postgres_facts::{Release, copier};
use crate::postgres_reply::Session;
use crate::postgres_wire::stored;
use crate::sql_data::{Data, Layout};
use crate::sql_parse::Fault;
use crate::sql_run::{Value, World};
use crate::sql_table::{Cell, Column, Kind, Table, text};

/// The first number that a new object gets.
const FIRST_OID: u32 = 16_384;
/// Roles that every server of these versions has.
const ROLES: [(u32, &str); 8] = [
    (3373, "pg_monitor"), (3374, "pg_read_all_settings"), (3375, "pg_read_all_stats"), (3377, "pg_stat_scan_tables"),
    (4569, "pg_read_server_files"), (4570, "pg_write_server_files"), (4571, "pg_execute_server_program"), (4200, "pg_signal_backend"),
];

type Rows = Vec<Vec<(&'static str, Cell)>>;

pub(crate) struct Pg<'a> {
    pub(crate) state: &'a DecoyState,
    pub(crate) session: &'a Session,
    pub(crate) data: Data<'a>,
    pub(crate) release: &'static Release,
    /// How long the question takes.
    pub(crate) wait: Shared<Duration>,
    pub(crate) question: &'a str,
}

impl Pg<'_> {
    pub(crate) fn is_admin(&self) -> bool {
        self.session.user != self.data.company.db_user
    }

    pub(crate) fn flag(on: bool) -> Cell {
        text(if on { "t" } else { "f" })
    }

    /// Number, name and password of those who may log in.
    fn users(&self) -> Vec<(u32, String, String)> {
        let company = self.data.company;
        let own = |user: &str, other: String| if user == self.session.user { stored(user, &self.session.password) } else { other };
        let made = |user: &str| format!("md5{}", company.hex(&format!("pg {user}"), 32));
        let mut all = vec![(10, "postgres".to_owned(), own("postgres", made("postgres")))];
        all.push((FIRST_OID + 1, company.db_user.clone(), own(&company.db_user, stored(&company.db_user, &self.data.keys.api_key))));
        if self.session.user == "admin" { all.push((FIRST_OID + 2, "admin".to_owned(), own("admin", String::new()))); }
        let copier = copier(company);
        all.push((FIRST_OID + 3, copier.to_owned(), made(copier)));
        all
    }

    pub(crate) fn known_user(&self, name: &str) -> bool {
        ROLES.iter().any(|(_, known)| *known == name) || self.users().iter().any(|(_, known, _)| known == name)
    }

    pub(crate) fn user_by_oid(&self, oid: u32) -> Option<String> {
        ROLES.into_iter().find(|(number, _)| *number == oid).map(|(_, name)| name.to_owned())
            .or_else(|| self.users().into_iter().find(|(number, ..)| *number == oid).map(|(_, name, _)| name))
    }

    /// The tables of the company with their numbers. They stand in one database only.
    fn own(&self) -> Vec<(u32, Layout)> {
        if self.session.database != self.data.company.database { return Vec::new(); }
        // Each table takes some numbers: for its counter, its type and its index.
        self.data.layouts().into_iter().zip(0..).map(|(layout, at)| (FIRST_OID + 9 + 10 * at + self.data.number(&layout.name, 0, 5) as u32, layout)).collect()
    }

    /// Schema, name, letter of the kind and number of every table, with its columns if it is one of the system.
    fn relations(&self) -> Vec<(&'static str, String, &'static str, u32)> {
        let mut all: Vec<_> = self.release.catalog().lines().filter_map(|line| {
            let mut parts = line.split(' ');
            Some((parts.next()?, parts.next()?.to_owned(), parts.next()?, parts.next()?.parse().ok()?))
        }).collect();
        for (oid, layout) in self.own() {
            if let Some(first) = layout.columns.first() {
                if first.kind == Kind::Serial { all.push(("public", format!("{}_{}_seq", layout.name, first.name), "S", oid - 2)); }
                all.push(("public", format!("{}_pkey", layout.name), "i", oid + 3));
            }
            all.push(("public", layout.name, "r", oid));
        }
        all
    }

    fn role(&self, oid: u32, name: &str, password: Cell) -> Vec<(&'static str, Cell)> {
        let on = |on: bool| Self::flag(on);
        let (root, login) = (name == "postgres" || name == "admin", oid == 10 || oid >= FIRST_OID);
        let copies = root || self.users().last().is_some_and(|(_, last, _)| last == name);
        vec![
            ("oid", text(oid)), ("rolname", text(name)), ("rolsuper", on(root)), ("rolinherit", on(true)), ("rolcreaterole", on(root)), ("rolcreatedb", on(root)), ("rolcanlogin", on(login)), ("rolreplication", on(copies)),
            ("rolbypassrls", on(root)), ("rolconnlimit", text(-1)), ("rolpassword", password.clone()), ("rolvaliduntil", None), ("rolconfig", None),
            ("usename", text(name)), ("usesysid", text(oid)), ("usecreatedb", on(root)), ("usesuper", on(root)), ("userepl", on(copies)), ("usebypassrls", on(root)), ("passwd", password), ("valuntil", None), ("useconfig", None),
        ]
    }

    fn processes(&self) -> Rows {
        let up = self.state.uptime_secs("postgres");
        let began = self.data.now - up;
        let row = |pid: u32, since: u64, event: (&str, &str), kind: &str| vec![
            ("pid", text(pid)), ("backend_start", self.data.time(since, kind)), ("wait_event_type", text(event.0)), ("wait_event", text(event.1)), ("query", text("")), ("backend_type", text(kind)),
        ];
        // In a container the server is number 1 and begins with these.
        let first = self.data.number("first process", 24, 90) as u32;
        let mut all = vec![
            row(first + 1, began, ("Activity", "RecoveryWalStream"), "startup"), row(first + 2, began, ("Activity", "CheckpointerMain"), "checkpointer"),
            row(first + 3, began, ("Activity", "BgWriterMain"), "background writer"), row(first + 5, began + 1, ("Activity", "WalReceiverMain"), "walreceiver"),
        ];
        let session = self.session;
        let now = self.data.time(self.data.now, "asked");
        let oid = self.databases().into_iter().find(|(_, name)| *name == session.database).map(|(oid, _)| oid);
        let user = self.users().into_iter().find(|(_, name, _)| *name == session.user).map(|(oid, ..)| oid);
        all.push(vec![
            ("datid", oid.map(|oid| oid.to_string())), ("datname", text(&session.database)), ("pid", text(session.pid)), ("usesysid", user.map(|oid| oid.to_string())), ("usename", text(&session.user)),
            ("application_name", text(session.setting("application_name").unwrap_or_default())), ("client_addr", text(session.address)), ("client_port", text(session.port)), ("backend_start", self.data.time(session.began, "backend")),
            ("xact_start", now.clone()), ("query_start", now.clone()), ("state_change", now), ("state", text("active")), ("backend_xmin", text(self.data.number("xmin", 40_000, 900_000) + self.data.now % 86_400)),
            ("query", text(self.question)), ("backend_type", text("client backend")),
        ]);
        all
    }

    pub(crate) fn databases(&self) -> Vec<(u32, String)> {
        let last = if self.release.is_12() { 13_464 } else { 13_529 };
        vec![(last + 1, "postgres".to_owned()), (FIRST_OID, self.data.company.database.clone()), (1, "template1".to_owned()), (last, "template0".to_owned())]
    }

    fn list(&self, name: &str) -> Option<Rows> {
        let on = |on: bool| Self::flag(on);
        let company = self.data.company;
        let hidden = || text("********");
        Some(match name {
            "pg_database" => {
                let databases = self.databases();
                let last = databases.last().map_or(0, |(oid, _)| *oid);
                databases.into_iter().map(|(oid, name)| {
                    let template = name.starts_with("template");
                    vec![
                        ("oid", text(oid)), ("datistemplate", on(template)), ("datallowconn", on(name != "template0")), ("datname", Some(name)), ("datdba", text(10)), ("encoding", text(6)), ("datcollate", text("en_US.utf8")),
                        ("datctype", text("en_US.utf8")), ("datconnlimit", text(-1)), ("datlastsysoid", text(last)), ("datfrozenxid", text(if self.release.is_12() { 480 } else { 479 })), ("datminmxid", text(1)),
                        ("dattablespace", text(1663)), ("datacl", template.then(|| "{=c/postgres,postgres=CTc/postgres}".to_owned())),
                    ]
                }).collect()
            }
            "pg_roles" => ROLES.into_iter().map(|(oid, name)| self.role(oid, name, hidden())).chain(self.users().into_iter().map(|(oid, name, _)| self.role(oid, &name, hidden()))).collect(),
            "pg_authid" => ROLES.into_iter().map(|(oid, name)| self.role(oid, name, None)).chain(self.users().into_iter().map(|(oid, name, password)| self.role(oid, &name, Some(password)))).collect(),
            "pg_shadow" => self.users().into_iter().map(|(oid, name, password)| self.role(oid, &name, Some(password))).collect(),
            "pg_user" => self.users().into_iter().map(|(oid, name, _)| self.role(oid, &name, hidden())).collect(),
            "pg_namespace" => self.schemas().into_iter().map(|(oid, name, acl)| vec![("oid", text(oid)), ("nspname", text(name)), ("nspowner", text(10)), ("nspacl", acl.map(str::to_owned))]).collect(),
            "schemata" => self.schemas().into_iter().map(|(_, name, _)| vec![
                ("catalog_name", text(&self.session.database)), ("schema_name", text(name)), ("schema_owner", text("postgres")), ("default_character_set_catalog", None), ("default_character_set_schema", None),
                ("default_character_set_name", None), ("sql_path", None),
            ]).collect(),
            "pg_class" => {
                let schemas = self.schemas();
                self.relations().into_iter().map(|(schema, name, kind, oid)| vec![
                    ("oid", text(oid)), ("relname", Some(name)), ("relnamespace", schemas.iter().find(|(_, known, _)| *known == schema).map(|(oid, ..)| oid.to_string())), ("relowner", text(10)),
                    ("relkind", text(kind)), ("relpersistence", text("p")), ("relisshared", on(false)), ("relam", text(match kind { "r" => 2, "i" => 403, _ => 0 })), ("relispartition", on(false)),
                    // Of the tables that are asked for together with this one.
                    ("nspname", text(schema)), ("rolname", text("postgres")), ("usename", text("postgres")), ("amname", match kind { "r" => text("heap"), "i" => text("btree"), _ => None }),
                ]).collect()
            }
            "pg_tables" => self.relations().into_iter().filter(|(_, _, kind, _)| *kind == "r").map(|(schema, name, ..)| vec![
                ("schemaname", text(schema)), ("tablename", Some(name)), ("tableowner", text("postgres")), ("tablespace", None), ("hasindexes", on(true)), ("hasrules", on(false)), ("hastriggers", on(false)), ("rowsecurity", on(false)),
            ]).collect(),
            "tables" => self.relations().into_iter().filter(|(_, _, kind, _)| matches!(*kind, "r" | "v")).map(|(schema, name, kind, _)| vec![
                ("table_catalog", text(&self.session.database)), ("table_schema", text(schema)), ("table_name", Some(name)), ("table_type", text(if kind == "r" { "BASE TABLE" } else { "VIEW" })),
                ("self_referencing_column_name", None), ("reference_generation", None), ("user_defined_type_catalog", None), ("user_defined_type_schema", None), ("user_defined_type_name", None),
                ("is_insertable_into", text(if kind == "r" { "YES" } else { "NO" })), ("is_typed", text("NO")), ("commit_action", None),
            ]).collect(),
            "columns" => self.columns(),
            "pg_settings" => self.release.settings(company).filter(|(name, ..)| self.is_admin() || !SECRET.contains(name))
                .map(|(name, _, value, unit)| vec![("name", text(name)), ("setting", Some(self.session.setting(name).map_or(value, str::to_owned))), ("unit", unit.map(str::to_owned))]).collect(),
            "pg_stat_activity" => self.processes(),
            "pg_extension" => vec![vec![
                ("oid", text(if self.release.is_12() { 13_451 } else { 13_516 })), ("extname", text("plpgsql")), ("extowner", text(10)), ("extnamespace", text(11)), ("extrelocatable", on(false)), ("extversion", text("1.0")), ("extconfig", None), ("extcondition", None),
            ]],
            "pg_language" => [(12, "internal", false), (13, "c", false), (14, "sql", true), (if self.release.is_12() { 13_455 } else { 13_520 }, "plpgsql", true)]
                .map(|(oid, name, trusted)| vec![("oid", text(oid)), ("lanname", text(name)), ("lanowner", text(10)), ("lanispl", on(name == "plpgsql")), ("lanpltrusted", on(trusted)), ("lanacl", None)]).to_vec(),
            "pg_tablespace" => [(1663, "pg_default"), (1664, "pg_global")].map(|(oid, name)| vec![("oid", text(oid)), ("spcname", text(name)), ("spcowner", text(10)), ("spcacl", None), ("spcoptions", None)]).to_vec(),
            _ => return None,
        })
    }

    fn schemas(&self) -> [(u32, &'static str, Option<&'static str>); 4] {
        let last = if self.release.is_12() { 13_165 } else { 13_231 };
        [(99, "pg_toast", None), (11, "pg_catalog", Some("{postgres=UC/postgres,=U/postgres}")), (2200, "public", Some("{postgres=UC/postgres,=UC/postgres}")), (last, "information_schema", Some("{postgres=UC/postgres,=U/postgres}"))]
    }

    fn columns(&self) -> Rows {
        let mut all = Rows::new();
        let database = text(&self.session.database);
        for (_, table) in self.own() {
            for (at, column) in table.columns.iter().enumerate() {
                let (digits, scale, short) = match column.kind {
                    Kind::Serial | Kind::Long => (Some(64), Some(0), "int8"), Kind::Int => (Some(32), Some(0), "int4"), Kind::Money => (Some(10), Some(2), "numeric"), Kind::Flag => (None, None, "bool"),
                    Kind::Time => (None, None, "timestamptz"), Kind::Varchar(_) => (None, None, "varchar"), _ => (None, None, "text"),
                };
                let letters = match column.kind { Kind::Varchar(length) => Some(u32::from(length)), Kind::Text => None, _ => None };
                let number = |value: Option<u32>| value.map(|value| value.to_string());
                let mut row = vec![
                    ("table_catalog", database.clone()), ("table_schema", text("public")), ("table_name", text(&table.name)), ("column_name", text(&column.name)), ("ordinal_position", text(at + 1)),
                    ("column_default", (column.kind == Kind::Serial).then(|| format!("nextval('{}_{}_seq'::regclass)", table.name, column.name))), ("is_nullable", text(if column.nullable { "YES" } else { "NO" })),
                    ("data_type", text(column.kind.in_postgres())), ("character_maximum_length", number(letters)), ("character_octet_length", number(letters.map(|n| n * 4).or((column.kind == Kind::Text).then_some(1_073_741_824)))),
                    ("numeric_precision", number(digits)), ("numeric_precision_radix", number(digits.map(|_| if column.kind == Kind::Money { 10 } else { 2 }))), ("numeric_scale", number(scale)),
                    ("datetime_precision", number((column.kind == Kind::Time).then_some(6))), ("udt_catalog", database.clone()), ("udt_schema", text("pg_catalog")), ("udt_name", text(short)), ("dtd_identifier", text(at + 1)),
                    ("is_self_referencing", text("NO")), ("is_identity", text("NO")), ("identity_cycle", text("NO")), ("is_generated", text("NEVER")), ("is_updatable", text("YES")),
                ];
                row.extend(EMPTY.map(|name| (name, None)));
                all.push(row);
            }
        }
        all
    }
}

/// Columns of `information_schema.columns` that no table here fills.
const EMPTY: [&str; 21] = [
    "interval_type", "interval_precision", "character_set_catalog", "character_set_schema", "character_set_name", "collation_catalog", "collation_schema", "collation_name", "domain_catalog", "domain_schema", "domain_name",
    "scope_catalog", "scope_schema", "scope_name", "maximum_cardinality", "identity_generation", "identity_start", "identity_increment", "identity_maximum", "identity_minimum", "generation_expression",
];
/// Settings that only a superuser may see.
pub(crate) const SECRET: [&str; 14] = [
    "config_file", "data_directory", "dynamic_library_path", "external_pid_file", "hba_file", "ident_file", "krb_server_keyfile", "log_directory", "log_filename", "primary_conninfo", "primary_slot_name",
    "session_preload_libraries", "shared_preload_libraries", "unix_socket_directories",
];
const FOR_ADMINS: [&str; 6] = ["pg_authid", "pg_shadow", "pg_hba_file_rules", "pg_file_settings", "pg_largeobject", "pg_statistic"];

impl World for Pg<'_> {
    fn maria(&self) -> bool {
        false
    }

    fn table(&self, schema: Option<&str>, name: &str, at: usize) -> Result<Table, Fault> {
        let wanted = schema.unwrap_or("pg_catalog");
        let line = self.release.catalog().lines().find(|line| line.strip_prefix(wanted).and_then(|rest| rest.strip_prefix(' ')?.strip_prefix(name)).is_some_and(|rest| rest.starts_with(' ')));
        let Some(line) = line else {
            if schema.is_none_or(|schema| schema == "public") && let Some((oid, layout)) = self.own().into_iter().find(|(_, layout)| layout.name == name) {
                return Ok(self.data.table(layout, oid));
            }
            return Err(Fault::NoTable(schema.map(str::to_owned), name.to_owned(), at));
        };
        let mut parts = line.split(' ').skip(2);
        let (kind, oid, columns) = (parts.next().unwrap_or_default(), parts.next().unwrap_or_default(), parts.next().unwrap_or_default());
        if FOR_ADMINS.contains(&name) && !self.is_admin() {
            return Err(Fault::Own("42501 denied", format!("permission denied for {} {name}", if kind == "r" { "table" } else { "view" })));
        }
        let mut columns: Vec<Column> = columns.split(',').filter_map(|column| {
            let mut parts = column.split(':');
            let (name, oid) = (parts.next()?, parts.next()?.parse().ok()?);
            Some(Column { nullable: true, ..Column::new(name, Kind::of_postgres(oid, parts.next().and_then(|length| length.parse().ok()).unwrap_or(0))) })
        }).collect();
        if columns.is_empty() { return Err(Fault::TooHard); }
        let holds: &[&str] = if name == "pg_class" { &["pg_namespace", "pg_roles", "pg_user", "pg_authid", "pg_am"] } else { &[] };
        if !holds.is_empty() { columns.extend(["nspname", "rolname", "usename", "amname"].map(|name| Column::new(name, Kind::Name))); }
        let mut table = Table { schema: wanted.to_owned(), name: name.to_owned(), oid: oid.parse().unwrap_or(0), columns, holds, ..Table::default() };
        // Nobody copies from a copy.
        if matches!(name, "pg_stat_replication" | "pg_largeobject" | "pg_largeobject_metadata" | "pg_replication_slots" | "pg_prepared_xacts" | "pg_cursors") { return Ok(table); }
        let rows = self.list(name).ok_or(Fault::TooHard)?;
        let mut known: Vec<&str> = rows.iter().flatten().map(|(name, _)| *name).collect();
        // What no process has here is empty in the real one too.
        if name == "pg_stat_activity" { known.extend(["leader_pid", "client_hostname", "backend_xid"]); }
        table.fill(rows, &known);
        Ok(table)
    }

    /// PostgreSQL has no variables in a question.
    fn variable(&self, _: &str) -> Option<Value> {
        None
    }

    fn function(&self, name: &str, args: &[Value], at: usize) -> Result<Value, Fault> {
        self.call(name, args, at)
    }
}
