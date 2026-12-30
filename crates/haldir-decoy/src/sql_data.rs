//! What stands in the databases of the invented company. The number of a row decides what is in it, so everybody
//! reads the same, today and tomorrow, and new rows come in as time goes by.

use std::ops::Range;

use haldir_core::{Company, Moment, ReaderKeys};

use crate::sql_budget::{LOOKED_UP, MADE_UP};
use crate::sql_table::{Cell, Column, Kind, Table};
use crate::strangers::{Stranger, stranger};
use crate::words::{BASE64_URL, CRYPT, random};

const DAY: u64 = 86_400;

/// A time with a fraction, as PostgreSQL writes it.
pub(crate) fn moment(secs: u64, micros: u64) -> String {
    let text = format!("{}.{micros:06}", Moment::at(secs).sql());
    text.trim_end_matches('0').trim_end_matches('.').to_owned()
}

/// What a column is filled with.
#[derive(Clone, Copy)]
pub(crate) enum Fill {
    Number,
    Person,
    Mail,
    /// The beginning says which program made the hash.
    Hash(&'static str),
    Token(usize),
    When,
    Changed,
    Money(u64, u64),
    Between(u64, u64),
    One(&'static [&'static str]),
    Reference(&'static str),
}

type Made = (Column, Fill);

pub(crate) enum Rows {
    Fixed(Vec<Vec<Cell>>),
    /// One row in so many seconds, the last ones kept.
    Growing { every: u64, keep: u64, staff: bool, fills: Vec<Fill> },
}

pub(crate) struct Layout {
    pub(crate) name: String,
    pub(crate) columns: Vec<Column>,
    rows: Rows,
}

pub(crate) struct Data<'a> {
    pub(crate) company: &'a Company,
    pub(crate) keys: &'a ReaderKeys,
    pub(crate) now: u64,
    pub(crate) maria: bool,
}

impl Data<'_> {
    /// The two databases hold different things, so each asks in its own name.
    pub(crate) fn number(&self, what: &str, low: u64, high: u64) -> u64 {
        self.company.number(&format!("{} {what}", if self.maria { "maria" } else { "pg" }), low, high)
    }

    pub(crate) fn choose<const N: usize>(&self, what: &str, options: [&'static str; N]) -> &'static str {
        self.company.choose(&format!("{} {what}", if self.maria { "maria" } else { "pg" }), options)
    }

    pub(crate) fn time(&self, at: u64, what: &str) -> Cell {
        Some(if self.maria { Moment::at(at).sql() } else { moment(at, self.number(what, 1_000, 999_999)) + "+00" })
    }

    pub(crate) fn flag(&self, on: bool) -> Cell {
        Some(match (self.maria, on) { (true, true) => "1", (true, false) => "0", (false, true) => "t", (false, false) => "f" }.to_owned())
    }

    /// When the first row of this table was written.
    fn began(&self, table: &str) -> u64 {
        DAY * (20_050 + self.number(&format!("{table} began"), 0, 250)) + self.number(&format!("{table} hour"), 25_000, 70_000)
    }

    fn written(&self, table: &str, every: u64, number: u64) -> u64 {
        self.began(table) + number * every + self.number(&format!("{table} {number}"), 0, every)
    }

    /// The numbers of the rows that are there now.
    pub(crate) fn span(&self, layout: &Layout) -> Range<u64> {
        match &layout.rows {
            Rows::Fixed(rows) => 0..rows.len() as u64,
            Rows::Growing { every, keep, .. } => {
                let last = self.now.saturating_sub(self.began(&layout.name)) / every;
                let end = last + u64::from(self.written(&layout.name, *every, last) <= self.now);
                end.saturating_sub(*keep)..end
            }
        }
    }

    /// What it costs to make up the rows of a table.
    pub(crate) fn cost(&self, layout: &Layout) -> usize {
        let span = self.span(layout);
        LOOKED_UP + (span.end - span.start) as usize * layout.columns.len() * MADE_UP
    }

    pub(crate) fn table(&self, layout: Layout, oid: u32) -> Table {
        let span = self.span(&layout);
        // Rows that are made up by their number hold no keys.
        let may_hold_keys = matches!(layout.rows, Rows::Fixed(_));
        let rows = match layout.rows {
            Rows::Fixed(rows) => rows,
            Rows::Growing { every, staff, fills, .. } => span.map(|number| {
                let at = self.written(&layout.name, every, number);
                fills.iter().enumerate().map(|(place, fill)| self.cell(*fill, &format!("{} {number} {place}", layout.name), number, at, staff)).collect()
            }).collect(),
        };
        Table { schema: if self.maria { self.company.database.clone() } else { "public".to_owned() }, name: layout.name, oid, columns: layout.columns, rows, holds: &[], may_hold_keys }
    }

    fn cell(&self, fill: Fill, what: &str, number: u64, at: u64, staff: bool) -> Cell {
        let row = what.rsplit_once(' ').map_or(what, |(row, _)| row);
        let pick = |list: &[&'static str], what: &str| list.get(self.number(what, 0, list.len().max(1) as u64) as usize).copied().unwrap_or_default();
        let ours = self.company.people.get(number as usize).filter(|_| staff);
        let who = || ours.map_or_else(|| stranger(self.company, row), |person| Stranger { first: person.first, last: person.last.to_owned() });
        Some(match fill {
            Fill::Number => (number + 1).to_string(),
            Fill::Person => format!("{} {}", who().first, who().last),
            Fill::Mail => match (ours, staff) {
                (Some(person), _) => self.company.mail(person),
                (None, true) => format!("{}@{}", who().first.to_lowercase(), self.company.zone),
                (None, false) => who().mail(self.company, number + 1),
            },
            Fill::Hash(kind) => format!("{kind}{}{}{}", random(self.company, what, 21, CRYPT), self.choose(what, [".", "O", "e", "u"]), random(self.company, row, 31, CRYPT)),
            Fill::Token(length) => random(self.company, what, length, &BASE64_URL[..62]),
            Fill::When => return self.time(at, row),
            Fill::Changed => {
                let later = at + self.number(what, 0, 60 * DAY);
                return self.time(if later > self.now { at } else { later }, what);
            }
            Fill::Money(low, high) => format!("{}.{:02}", self.number(what, low, high), self.number(row, 0, 100)),
            Fill::Between(low, high) => self.number(what, low, high).to_string(),
            Fill::One(options) => pick(options, what).to_owned(),
            Fill::Reference(kind) => format!("{kind}{:06}", number + self.number(kind, 1_000, 90_000)),
        })
    }

    pub(crate) fn growing(&self, name: &str, every: u64, keep: u64, staff: bool, made: Vec<Made>) -> Layout {
        let (mut columns, fills): (Vec<Column>, Vec<Fill>) = made.into_iter().unzip();
        if let Some(first) = columns.first_mut() { first.key = true; }
        Layout { name: name.to_owned(), columns, rows: Rows::Growing { every, keep, staff, fills } }
    }

    pub(crate) fn fixed(&self, name: &str, columns: Vec<Column>, rows: Vec<Vec<Cell>>) -> Layout {
        let mut columns = columns;
        if let Some(first) = columns.first_mut() { first.key = true; }
        Layout { name: name.to_owned(), columns, rows: Rows::Fixed(rows) }
    }

    pub(crate) fn layouts(&self) -> Vec<Layout> {
        let mut all = self.of_framework();
        all.push(self.credentials());
        all.push(self.customers());
        all.push(self.service());
        for number in 0..self.number("more", 0, 3) {
            all.push(self.more((self.number("which", 0, 4) + number) % 4));
        }
        all.sort_by(|a, b| a.name.cmp(&b.name));
        all.dedup_by(|a, b| a.name == b.name);
        all
    }

    fn customers(&self) -> Layout {
        let name = self.choose("customers", ["customers", "clients", "contacts", "accounts_receivable", "subscribers", "buyers"]);
        let varchar = Kind::Varchar(255);
        let mut columns = vec![
            (Column::new("id", Kind::Serial), Fill::Number),
            (Column::new(self.choose("customer name", ["name", "contact", "display_name", "company", "customer_name"]), varchar), Fill::Person),
            (Column::new(self.choose("customer mail", ["email", "mail", "email_address"]), varchar), Fill::Mail),
        ];
        if self.number("customer country", 0, 2) == 0 {
            columns.push((Column::new("country", Kind::Varchar(2)), Fill::One(&["DE", "FR", "GB", "NL", "US", "ES", "PL", "SE"])));
        }
        if self.number("customer plan", 0, 2) == 0 {
            columns.push((Column::new(self.choose("plan", ["plan", "tier", "level"]), Kind::Varchar(32)), Fill::One(&["free", "team", "team", "business"])));
        }
        columns.push((Column::new(self.choose("customer since", ["created", "since", "registered", "joined", "signup"]), Kind::Time), Fill::When));
        self.growing(name, self.number("customers every", DAY, 5 * DAY), self.number("customers kept", 90, 210), false, columns)
    }

    /// The table that the service of this company is about.
    fn service(&self) -> Layout {
        let (name, mark) = match self.company.service {
            "billing" => ("invoices", "R"),
            "orders" => ("orders", "A"),
            "accounts" => ("accounts", "K"),
            "payments" => ("payments", "P"),
            "inventory" => ("stock_movements", "S"),
            "shipping" => ("shipments", "T"),
            "ledger" => ("entries", "L"),
            _ => ("products", "B"),
        };
        let columns = vec![
            (Column::new("id", Kind::Serial), Fill::Number),
            (Column::new(self.choose("reference", ["number", "reference", "ref", "code", "external_id"]), Kind::Varchar(32)), Fill::Reference(mark)),
            (Column::new(self.choose("buyer", ["customer", "client_id", "buyer_id", "customer_id", "party"]), Kind::Long), Fill::Between(1, 150)),
            (Column::new(self.choose("amount", ["amount", "total", "value", "net", "gross"]), Kind::Money), Fill::Money(4, 1_900)),
            (Column::new(self.choose("state", ["status", "state", "phase"]), Kind::Varchar(20)), Fill::One(&["open", "done", "done", "done", "failed"])),
            (Column::new(self.choose("service time", ["created", "at", "booked", "placed", "recorded"]), Kind::Time), Fill::When),
        ];
        self.growing(name, self.number("service every", 3_000, 40_000), self.number("service kept", 110, 240), false, columns)
    }

    fn more(&self, which: u64) -> Layout {
        let id = (Column::new("id", Kind::Serial), Fill::Number);
        let (name, every, columns) = match which {
            0 => (self.choose("audit", ["audit_log", "events", "activity", "history"]), 20_000, vec![
                id, (Column::new(self.choose("actor", ["actor", "who", "user_name", "login"]), Kind::Varchar(80)), Fill::Person),
                (Column::new(self.choose("action", ["action", "event", "verb"]), Kind::Varchar(40)), Fill::One(&["login", "logout", "export", "update", "delete"])),
                (Column::new(self.choose("audit time", ["at", "time", "happened", "ts"]), Kind::Time), Fill::When),
            ]),
            1 => (self.choose("jobs", ["jobs", "tasks", "queue", "exports"]), 7_000, vec![
                id, (Column::new(self.choose("job", ["kind", "job", "type", "handler"]), Kind::Varchar(60)), Fill::One(&["mail", "report", "sync", "cleanup", "import"])),
                (Column::new(self.choose("attempts", ["attempts", "tries", "retries"]), Kind::Int), Fill::Between(1, 4)),
                (Column::new(self.choose("job time", ["finished", "done", "ended", "run_at"]), Kind::Time), Fill::When),
            ]),
            2 => (self.choose("coupons", ["coupons", "vouchers", "discounts", "promo_codes"]), 9 * DAY, vec![
                id, (Column::new("code", Kind::Varchar(24)), Fill::Token(8)),
                (Column::new(self.choose("percent", ["percent", "discount", "rate"]), Kind::Int), Fill::Between(5, 40)),
                (Column::new(self.choose("coupon time", ["issued", "created", "valid_from"]), Kind::Time), Fill::When),
            ]),
            _ => (self.choose("sessions", ["sessions", "logins", "devices"]), 11_000, vec![
                id, (Column::new(self.choose("session user", ["user_id", "account", "uid", "member"]), Kind::Long), Fill::Between(1, 14)),
                (Column::new(self.choose("session", ["token", "fingerprint", "session"]), Kind::Varchar(64)), Fill::Token(40)),
                (Column::new(self.choose("session time", ["seen", "started", "last_seen", "opened"]), Kind::Time), Fill::When),
            ]),
        };
        self.growing(name, every + self.number(name, 0, every), self.number(&format!("{name} kept"), 40, 190), true, columns)
    }
}
