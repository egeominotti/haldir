//! Who may log in to the fake PostgreSQL, and the roles that every server has.

use crate::postgres_catalog::{FIRST_OID, Pg};
use crate::postgres_facts::copier;
use crate::postgres_wire::stored;
use crate::sql_table::{Cell, text};

/// Roles that every server of these versions has.
pub(crate) const ROLES: [(u32, &str); 8] = [
    (3373, "pg_monitor"), (3374, "pg_read_all_settings"), (3375, "pg_read_all_stats"), (3377, "pg_stat_scan_tables"),
    (4569, "pg_read_server_files"), (4570, "pg_write_server_files"), (4571, "pg_execute_server_program"), (4200, "pg_signal_backend"),
];

impl Pg<'_> {
    /// Number, name and password of those who may log in.
    pub(crate) fn users(&self) -> Vec<(u32, String, String)> {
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

    pub(crate) fn role(&self, oid: u32, name: &str, password: Cell) -> Vec<(&'static str, Cell)> {
        let on = |on: bool| Self::flag(on);
        let (root, login) = (name == "postgres" || name == "admin", oid == 10 || oid >= FIRST_OID);
        let copies = root || self.users().last().is_some_and(|(_, last, _)| last == name);
        vec![
            ("oid", text(oid)), ("rolname", text(name)), ("rolsuper", on(root)), ("rolinherit", on(true)), ("rolcreaterole", on(root)), ("rolcreatedb", on(root)), ("rolcanlogin", on(login)), ("rolreplication", on(copies)),
            ("rolbypassrls", on(root)), ("rolconnlimit", text(-1)), ("rolpassword", password.clone()), ("rolvaliduntil", None), ("rolconfig", None),
            ("usename", text(name)), ("usesysid", text(oid)), ("usecreatedb", on(root)), ("usesuper", on(root)), ("userepl", on(copies)), ("usebypassrls", on(root)), ("passwd", password), ("valuntil", None), ("useconfig", None),
        ]
    }
}
