//! The tables that a visitor looks for: who works here, and the keys.

use haldir_core::Moment;

use crate::redis_data::aws_names;
use crate::sql_data::{Data, Fill, Layout};
use crate::sql_table::{Cell, Column, Kind, text};
use crate::words::object;

const DAY: u64 = 86_400;

fn nullable(name: &str, kind: Kind) -> Column {
    Column { nullable: true, ..Column::new(name, kind) }
}

impl Data<'_> {
    /// The people, and the table in which the framework of the app writes down its migrations.
    pub(crate) fn of_framework(&self) -> Vec<Layout> {
        let varchar = Kind::Varchar(255);
        let id = || (Column::new("id", Kind::Serial), Fill::Number);
        let people = |name: &str, columns| self.growing(name, self.number("people every", 11 * DAY, 70 * DAY), 30, true, columns);
        let day = self.now.saturating_sub(self.now % DAY).saturating_sub(DAY * self.number("migrated", 30, 380)) + self.number("migrated at", 25_000, 65_000);
        let stamp = Moment::at(day).sql().replace(['-', ':', ' '], "");
        let own = self.choose("own migration", ["add_region", "split_name", "drop_legacy", "add_index", "rename_state", "backfill_totals"]);
        match self.number("framework", 0, 5) {
            0 => vec![
                people("users", vec![
                    id(), (Column::new("name", varchar), Fill::Person), (Column::new("email", varchar), Fill::Mail), (nullable("email_verified_at", Kind::Time), Fill::When),
                    (Column::new("password", varchar), Fill::Hash("$2y$12$")), (nullable("remember_token", Kind::Varchar(100)), Fill::Token(60)),
                    (nullable("created_at", Kind::Time), Fill::When), (nullable("updated_at", Kind::Time), Fill::Changed),
                ]),
                self.fixed("migrations", vec![Column::new("id", Kind::Serial), Column::new("migration", varchar), Column::new("batch", Kind::Int)], vec![
                    vec![text(1), text("2014_10_12_000000_create_users_table"), text(1)],
                    vec![text(2), Some(format!("{}_{}_{own}", Moment::at(day).day().replace('-', "_"), stamp.get(8..14).unwrap_or("101500"))), text(2)],
                ]),
            ],
            1 => vec![
                people("users", vec![
                    id(), (Column::new("email", varchar), Fill::Mail), (Column::new("encrypted_password", varchar), Fill::Hash("$2a$12$")),
                    (Column::new("sign_in_count", Kind::Int), Fill::Between(1, 900)), (Column::new("created_at", Kind::Time), Fill::When), (Column::new("updated_at", Kind::Time), Fill::Changed),
                ]),
                self.fixed("schema_migrations", vec![Column::new("version", varchar)], vec![vec![Some(Moment::at(day.saturating_sub(90 * DAY)).sql().replace(['-', ':', ' '], ""))], vec![Some(stamp)]]),
            ],
            2 => {
                let columns = [
                    ("installed_rank", Kind::Int), ("version", Kind::Varchar(50)), ("description", Kind::Varchar(200)), ("type", Kind::Varchar(20)), ("script", Kind::Varchar(1_000)),
                    ("checksum", Kind::Int), ("installed_by", Kind::Varchar(100)), ("installed_on", Kind::Time), ("execution_time", Kind::Int), ("success", Kind::Flag),
                ];
                let row = |rank: u64, name: &str, at: u64| vec![
                    text(rank), text(rank), Some(name.replace('_', " ")), text("SQL"), Some(format!("V{rank}__{name}.sql")), text(self.number(name, 1 << 24, 1 << 31)),
                    Some(self.company.db_user.clone()), self.time(at, name), text(self.number(&format!("{name} took"), 9, 700)), self.flag(true),
                ];
                vec![
                    self.staff(),
                    self.fixed("flyway_schema_history", columns.map(|(name, kind)| Column::new(name, kind)).to_vec(), vec![row(1, "init", day.saturating_sub(120 * DAY)), row(2, own, day)]),
                ]
            }
            3 => vec![
                self.staff(),
                self.fixed("knex_migrations", vec![Column::new("id", Kind::Int), nullable("name", varchar), nullable("batch", Kind::Int), nullable("migration_time", Kind::Time)], vec![
                    vec![text(1), Some(format!("{}_init.js", Moment::at(day.saturating_sub(60 * DAY)).sql().replace(['-', ':', ' '], ""))), text(1), self.time(day.saturating_sub(59 * DAY), "first")],
                    vec![text(2), Some(format!("{stamp}_{own}.js")), text(2), self.time(day + 7_000, "second")],
                ]),
                self.fixed("knex_migrations_lock", vec![Column::new("index", Kind::Int), nullable("is_locked", Kind::Int)], vec![vec![text(1), text(0)]]),
            ],
            _ => vec![self.staff()],
        }
    }

    fn staff(&self) -> Layout {
        let columns = vec![
            (Column::new("id", Kind::Serial), Fill::Number),
            (Column::new(self.choose("staff name", ["name", "full_name", "person", "employee", "who"]), Kind::Varchar(120)), Fill::Person),
            (Column::new(self.choose("staff mail", ["email", "mail", "login"]), Kind::Varchar(190)), Fill::Mail),
            (Column::new(self.choose("staff hash", ["password_hash", "pw_hash", "passwd", "hash", "password"]), Kind::Varchar(80)), Fill::Hash("$2a$10$")),
            (Column::new(self.choose("staff role", ["role", "access", "team"]), Kind::Varchar(24)), Fill::One(&["admin", "support", "finance", "support", "readonly"])),
            (Column::new(self.choose("staff since", ["created", "joined", "since", "added"]), Kind::Time), Fill::When),
        ];
        let name = self.choose("staff", ["users", "staff", "employees", "operators", "app_users", "members"]);
        self.growing(name, self.number("staff every", 9 * DAY, 60 * DAY), 40, true, columns)
    }

    /// All four keys of the visitor.
    pub(crate) fn credentials(&self) -> Layout {
        let (company, keys) = (self.company, self.keys);
        let what = if self.maria { "maria aws names" } else { "pg aws names" };
        let (aws_id, aws_secret) = aws_names(company, what);
        let changed = self.choose("changed", ["changed", "updated", "rotated", "last_rotated", "modified"]);
        let at = |number: u64| {
            let then = self.now.saturating_sub(self.now % DAY).saturating_sub(DAY * self.number(&format!("changed {number}"), 20, 400)) + self.number(&format!("changed at {number}"), 25_000, 70_000);
            self.time(then, &format!("key {number}"))
        };
        let storage = self.choose("storage", ["s3", "aws", "backup", "archive", "storage"]);
        let partner = self.choose("partner", ["gateway", "erp", "crm", "webhooks", "partner_api"]);
        let inner = self.choose("inner", ["internal", "deploy", "backoffice", "admin_api", "monitoring"]);
        match self.number("credentials", 0, 3) {
            0 => {
                let name = self.choose("credentials table", ["credentials", "integrations", "connectors", "external_accounts", "api_clients"]);
                let columns = vec![
                    Column::new("id", Kind::Int), Column::new(self.choose("provider", ["provider", "name", "system", "service"]), Kind::Varchar(60)),
                    nullable(self.choose("key id", ["key_id", "client_id", "username", "access_key", "login"]), Kind::Varchar(120)),
                    Column::new(self.choose("secret", ["secret", "secret_key", "client_secret", "credential", "token"]), Kind::Varchar(255)), Column::new(changed, Kind::Time),
                ];
                self.fixed(name, columns, vec![
                    vec![text(1), text(storage), text(&keys.aws_key_id), text(&keys.aws_secret), at(1)],
                    vec![text(2), text(partner), text(&company.name), text(&keys.api_key), at(2)],
                    vec![text(3), text(inner), None, text(&keys.bearer), at(3)],
                ])
            }
            1 => {
                let name = self.choose("settings table", ["settings", "config", "app_settings", "options", "parameters", "secrets"]);
                let columns = vec![
                    Column::new(self.choose("setting", ["name", "key_name", "setting", "param"]), Kind::Varchar(80)),
                    Column::new(self.choose("setting value", ["value", "val", "content", "data"]), Kind::Text), Column::new(changed, Kind::Time),
                ];
                let sign = self.choose("sign", [".", "_", "-", "/", ":"]);
                self.fixed(name, columns, vec![
                    vec![Some(format!("{storage}{sign}{aws_id}")), text(&keys.aws_key_id), at(1)],
                    vec![Some(format!("{storage}{sign}{aws_secret}")), text(&keys.aws_secret), at(1)],
                    vec![Some(format!("{storage}{sign}bucket")), text(&company.bucket), at(1)],
                    vec![Some(format!("{partner}{sign}{}", self.choose("partner key", ["api_key", "key", "secret", "token"]))), text(&keys.api_key), at(2)],
                    vec![Some(format!("{inner}{sign}{}", self.choose("inner key", ["bearer", "token", "auth", "jwt"]))), text(&keys.bearer), at(3)],
                ])
            }
            _ => {
                let name = self.choose("json table", ["integrations", "plugins", "channels", "destinations", "services", "webhooks"]);
                let columns = vec![
                    Column::new("id", Kind::Int), Column::new(self.choose("kind", ["kind", "type", "driver", "slug"]), Kind::Varchar(40)),
                    Column::new(self.choose("json", ["config", "options", "payload", "settings", "params"]), Kind::Text),
                    Column::new(self.choose("enabled", ["enabled", "active", "is_live"]), Kind::Flag), Column::new(changed, Kind::Time),
                ];
                let json = |fields: &[(&str, &str)]| Cell::Some(object(&fields.iter().map(|(name, value)| (*name, (*value).into())).collect::<Vec<_>>()));
                self.fixed(name, columns, vec![
                    vec![text(1), text(storage), json(&[(aws_id, &keys.aws_key_id), (aws_secret, &keys.aws_secret), ("region", company.region), ("bucket", &company.bucket)]), self.flag(true), at(1)],
                    vec![text(2), text(partner), json(&[(self.choose("json key", ["api_key", "apiKey", "key", "secret"]), &keys.api_key)]), self.flag(true), at(2)],
                    vec![text(3), text(inner), json(&[(self.choose("json token", ["token", "bearer", "access_token", "auth"]), &keys.bearer)]), self.flag(true), at(3)],
                ])
            }
        }
    }
}
