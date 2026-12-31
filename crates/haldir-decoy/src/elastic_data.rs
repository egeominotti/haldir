//! The indices of the invented company and what lies in them.

use haldir_core::{Company, Moment, ReaderKeys};
use serde_json::Value;

use crate::elastic_facts::{Version, version};
use crate::redis_data::{aws_names, database_url};
use crate::strangers::stranger;
use crate::words::{BASE64_URL, random, random_id};

/// So many documents of an index can be looked at.
pub(crate) const WINDOW: u64 = 200;
const DAY: u64 = 86_400;

pub(crate) type Document = (String, Vec<(&'static str, Value)>);

#[derive(Clone, Copy, PartialEq, Eq)]
enum Holds {
    Customers,
    Orders,
    Secrets,
    Logs,
}

pub(crate) struct Index {
    pub(crate) name: String,
    pub(crate) uuid: String,
    pub(crate) docs: u64,
    pub(crate) deleted: u64,
    /// Of the primary shard.
    pub(crate) bytes: u64,
    pub(crate) created: u64,
    pub(crate) replicas: u64,
    holds: Holds,
    /// Time of the first document, and milliseconds from one to the next.
    first: u64,
    every_ms: u64,
}

pub(crate) struct Cluster<'a> {
    pub(crate) company: &'a Company,
    pub(crate) version: &'static Version,
    pub(crate) name: String,
    pub(crate) nodes: Vec<(String, String)>,
    pub(crate) indices: Vec<Index>,
    pub(crate) now: u64,
    keys: &'a ReaderKeys,
}

impl<'a> Cluster<'a> {
    pub(crate) fn of(company: &'a Company, keys: &'a ReaderKeys, now: u64) -> Self {
        let name = &company.name;
        let cluster = match company.number("elastic cluster", 0, 6) {
            0 => format!("{name}-search"),
            1 => format!("{}-logs", company.service),
            2 => format!("es-{name}"),
            3 => name.clone(),
            4 => format!("{name}-prod"),
            _ => "elasticsearch".to_owned(),
        };
        let first = company.number("elastic node", 1, 4);
        let style = company.number("elastic node style", 0, 4);
        let [a, b, c, _] = company.cluster.address.octets();
        let nodes = (0..company.choose("elastic nodes", [1, 1, 3])).map(|at| {
            let number = first + at;
            let node = match style {
                0 => format!("es{number:02}"),
                1 => format!("{name}-es-{number}"),
                2 => format!("node-{number}"),
                _ => format!("search{number}"),
            };
            (node, format!("{a}.{b}.{c}.{}", 180 + number))
        }).collect();
        let version = version(company);
        let mut cluster = Self { company, version, name: cluster, nodes, indices: Vec::new(), now, keys };
        cluster.indices = cluster.all_indices();
        cluster.indices.sort_by(|a, b| a.name.cmp(&b.name));
        cluster
    }

    fn all_indices(&self) -> Vec<Index> {
        let (company, name) = (self.company, &self.company.name);
        let replicas = company.choose("elastic replicas", [0, 1, 1]);
        let index = |name: String, docs: u64, size: u64, created: u64, holds, first: u64, every_ms: u64| Index {
            uuid: random_id(company, &name),
            deleted: if holds == Holds::Secrets { company.number(&name, 0, 4) } else { 0 },
            bytes: docs * size + company.number(&format!("{name} overhead"), 3_100, 11_900),
            created, replicas, docs, holds, first, every_ms, name,
        };
        // What people search is built anew each night, with what came in since.
        let nightly = |name: String, size: u64, daily: u64, holds| {
            let built = self.now.saturating_sub((self.now + company.number(&name, 0, DAY)) % DAY);
            let days = company.number("elastic days before", 250, 900) + (built / DAY).saturating_sub(20_400);
            index(name, days * daily, size, built, holds, built.saturating_sub(days * DAY), DAY * 1_000 / daily)
        };
        let customers = company.choose("elastic customers", ["customers", "crm-contacts", "users", "members", "clients", "subscribers"]);
        let orders = match company.number("elastic orders", 0, 4) {
            0 => company.service.to_owned(),
            1 => format!("{name}-{}", company.service),
            2 => format!("{}-v{}", company.service, company.number("elastic orders version", 2, 6)),
            _ => format!("{}_{}", company.service, company.choose("elastic orders suffix", ["prod", "current", "live"])),
        };
        let secrets = match company.number("elastic secrets", 0, 5) {
            0 => format!("{name}-config"),
            1 => "integrations".to_owned(),
            2 => "app-settings".to_owned(),
            3 => "connectors".to_owned(),
            _ => format!("{}-credentials", company.service),
        };
        let old = self.now.saturating_sub(self.now % DAY).saturating_sub(DAY * company.number("elastic secrets built", 60, 500)) + company.number("elastic secrets hour", 25_000, 65_000);
        let count = 4 + company.number("elastic secret count", 0, 3);
        let mut all = vec![
            nightly(customers.to_owned(), company.number("elastic customer bytes", 290, 560), company.number("elastic customers a day", 3, 60), Holds::Customers),
            nightly(orders, company.number("elastic order bytes", 190, 330), company.number("elastic orders a day", 40, 900), Holds::Orders),
            index(secrets, count, company.number("elastic secret bytes", 1_100, 3_400), old, Holds::Secrets, old, DAY * 6_700),
        ];
        let logs = match company.number("elastic logs", 0, 4) {
            0 => "logstash".to_owned(),
            1 => format!("filebeat-{}", self.version.number),
            2 => format!("{name}-logs"),
            _ => format!("nginx-{}", company.app.name),
        };
        let per_day = company.number("elastic log lines", 9_000, 260_000);
        for ago in 0..company.number("elastic log days", 1, 6) {
            let midnight = self.now.saturating_sub(self.now % DAY).saturating_sub(ago * DAY);
            let name = format!("{logs}-{}", Moment::at(midnight).day().replace('-', "."));
            // No two days are the same, and the index of today grows once a minute.
            let whole = per_day * company.number(&format!("{name} lines"), 7_600, 12_400) / 10_000;
            let lines = if ago == 0 { whole * (self.now % DAY / 60) / 1_440 + 1 } else { whole };
            let size = company.number(&format!("{name} bytes"), 212, 246);
            all.push(index(name, lines, size, midnight, Holds::Logs, midnight, DAY * 1_000 / whole));
        }
        all
    }

    /// Yellow where a copy finds no second node.
    pub(crate) fn health(&self, index: &Index) -> &'static str {
        if index.replicas as usize >= self.nodes.len() { "yellow" } else { "green" }
    }

    /// The document with this number, the same one for every question.
    pub(crate) fn document(&self, index: &Index, number: u64) -> Document {
        let company = self.company;
        let what = format!("{} {number}", index.uuid);
        // The first characters of real ids tell the time and change slowly.
        let id = format!("{}{}", random(company, &index.uuid, 5, BASE64_URL), random(company, &what, 15, BASE64_URL));
        let pick = |field: &str, low: u64, high: u64| company.number(&format!("{what} {field}"), low, high);
        let at = Moment::at(index.first + number * index.every_ms / 1_000);
        let fields = match index.holds {
            Holds::Customers => {
                let who = stranger(company, &format!("elastic {} {number}", index.name));
                let id = number + company.number("elastic first customer", 1_000, 60_000);
                vec![
                    ("id", id.into()), ("name", format!("{} {}", who.first, who.last).into()),
                    ("email", who.mail(company, id).into()), ("country", ["DE", "FR", "GB", "NL", "US", "ES", "PL", "SE"][pick("country", 0, 8) as usize % 8].into()),
                    (company.choose("elastic since", ["created", "since", "registered", "joined"]), at.iso().into()),
                ]
            }
            Holds::Orders => vec![
                (company.choose("elastic order id", ["id", "number", "ref", "no"]), (number + company.number("elastic first order", 10_000, 900_000)).into()),
                (company.choose("elastic buyer", ["customer", "client", "account", "buyer"]), (pick("buyer", 0, 3_000) + company.number("elastic first customer", 1_000, 60_000)).into()),
                (company.choose("elastic total", ["amount", "total", "value", "sum"]), format!("{}.{:02}", pick("total", 5, 900), pick("cents", 0, 100)).into()),
                (company.choose("elastic state", ["status", "state"]), ["open", "done", "done", "done", "failed"][pick("state", 0, 5) as usize % 5].into()),
                (company.choose("elastic order time", ["created", "at", "time", "date"]), at.iso().into()),
            ],
            Holds::Secrets => self.secret(number, at),
            Holds::Logs => {
                let path = ["", "/health", "/login", "/search", "/export", "/cart"][pick("path", 0, 6) as usize % 6];
                let [a, b, c, _] = company.cluster.address.octets();
                let http = at.http();
                let mut parts = http.split(' ').skip(1);
                let date = format!("{}/{}/{}:{} +0000", parts.next().unwrap_or("1"), parts.next().unwrap_or("Jan"), parts.next().unwrap_or("2026"), at.time());
                let line = format!("{a}.{b}.{c}.{} - - [{date}] \"GET /{}{path} HTTP/1.1\" {} {}", pick("from", 2, 250), company.service,
                    [200, 200, 200, 200, 304, 404, 500][pick("code", 0, 7) as usize % 7], pick("size", 120, 9_000));
                vec![("@timestamp", at.iso().into()), ("message", line.into()), ("host", company.app.name.as_str().into())]
            }
        };
        (id, fields)
    }

    fn secret(&self, number: u64, at: Moment) -> Vec<(&'static str, Value)> {
        let (company, keys) = (self.company, self.keys);
        let title = company.choose("elastic title", ["name", "service", "connector", "app", "system"]);
        let owner = company.choose("elastic owner", ["owner", "contact", "updated_by", "user"]);
        let person = |at: usize| company.people.get(at % 4).map(|person| person.login.clone()).unwrap_or_default();
        let time = company.choose("elastic changed", ["updated", "changed", "modified", "ts"]);
        let key_name = company.choose("elastic key", ["api_key", "apiKey", "key", "secret", "client_secret"]);
        let mut fields = match number {
            0 => {
                let (id, secret) = aws_names(company, "elastic aws names");
                vec![(title, company.choose("elastic s3", ["s3", "backup", "archive", "aws"]).into()), (id, keys.aws_key_id.as_str().into()),
                    (secret, keys.aws_secret.as_str().into()), ("region", company.region.into()), ("bucket", company.bucket.as_str().into())]
            }
            1 => vec![(title, company.service.into()), (company.choose("elastic dsn", ["dsn", "database", "db", "url"]), database_url(company, keys, "elastic url").into())],
            2 => vec![(title, company.choose("elastic partner", ["gateway", "erp", "crm", "webhooks"]).into()), (key_name, keys.api_key.as_str().into())],
            3 => vec![(title, company.choose("elastic internal", ["admin", "deploy", "backoffice", "monitoring"]).into()),
                (company.choose("elastic bearer", ["token", "access_token", "bearer", "authorization"]), keys.bearer.as_str().into())],
            _ => vec![(title, ["smtp", "cdn", "maps"][number as usize % 3].into()), ("host", company.fqdn(&company.vault).into()), ("port", company.number(&format!("elastic port {number}"), 1_025, 9_000).into())],
        };
        fields.push((owner, person(number as usize).into()));
        fields.push((time, at.iso().into()));
        fields
    }
}
