//! What the cache of the invented company holds. The keys of a visitor lie in it.

use haldir_core::{Company, Moment, ReaderKeys};
use serde_json::Value;

use crate::words::{object, uuid};

#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Stored {
    Text(String),
    Hash(Vec<(String, String)>),
}

#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Entry {
    pub(crate) name: String,
    pub(crate) value: Stored,
    /// Milliseconds that are left.
    pub(crate) ttl: Option<u64>,
}

/// Where the app finds its database, as many frameworks read it from one setting.
pub(crate) fn database_url(company: &Company, keys: &ReaderKeys, what: &str) -> String {
    let host = if company.number(what, 0, 2) == 0 { company.fqdn(&company.db) } else { company.db.name.clone() };
    format!("postgres://{}:{}@{host}:5432/{}", company.db_user, keys.api_key, company.database)
}

/// How the programs of this company name the two halves of an AWS key.
pub(crate) fn aws_names(company: &Company, what: &str) -> (&'static str, &'static str) {
    // The environment of the AWS tools, the JavaScript SDK, Laravel and the Java SDK.
    company.choose(what, [
        ("aws_access_key_id", "aws_secret_access_key"), ("accessKeyId", "secretAccessKey"), ("key", "secret"),
        ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY"), ("access_key", "secret_key"), ("awsKey", "awsSecret"),
    ])
}

pub(crate) fn entries(company: &Company, keys: &ReaderKeys, now_ms: u64) -> Vec<Entry> {
    let now = now_ms / 1_000;
    let (name, service) = (&company.name, company.service);
    let sign = company.choose("redis names", [":", ":", "-", ".", "/", "_"]);
    let short = name.get(..3).unwrap_or("app");
    let first = company.choose("redis prefix", [service, name.as_str(), short, "app", "prod"]);
    let key = |parts: &[&str]| parts.join(sign);
    let [admin, operator, clerk, helper] = &company.people;
    // Each entry runs out at the same point in time, whoever asks and whenever.
    let left = |what: &str, every: u64| every * 1_000 - (now_ms + company.number(what, 0, every) * 1_000) % (every * 1_000);
    // One value as an object of JSON on one node, as a hash on another.
    let value = |what: &str, fields: Vec<(&str, Value)>| {
        if company.number(what, 0, 3) == 0 {
            let plain = |value: Value| value.as_str().map_or_else(|| value.to_string(), str::to_owned);
            Stored::Hash(fields.into_iter().map(|(name, value)| (name.to_owned(), plain(value))).collect())
        } else {
            Stored::Text(object(&fields))
        }
    };

    let url = database_url(company, keys, "redis url");
    let settings = company.choose("redis settings", ["config", "settings", "env", "conf", "runtime"]);
    let url_name = company.choose("redis url name", ["database_url", "db", "dsn", "DATABASE_URL", "primary"]);
    let token_name = company.choose("redis key name", ["api_key", "apiKey", "key", "token", "client_secret"]);
    let partner = company.choose("redis partner", ["gateway", "erp", "crm", "webhooks", "exports", "partner"]);
    let (id_name, secret_name) = aws_names(company, "redis aws names");
    let storage = company.choose("redis storage", ["s3", "aws", "storage", "backup", "uploads"]);
    let who = company.choose("redis session of", [admin, operator]);
    let bearer_name = company.choose("redis bearer name", ["token", "access_token", "jwt", "bearer", "accessToken"]);
    let session = company.choose("redis session", ["session", "sess", "auth", "login", "sso"]);
    let began = Moment::at(now - now % 3_600).before(company.number("redis session began", 600, 40_000));
    let session_id = match company.number("redis session id", 0, 3) {
        0 => uuid(company, "redis session"),
        1 => company.hex("redis session", 32),
        _ => who.login.clone(),
    };

    let mut all = vec![
        Entry { name: key(&[first, settings]), ttl: None, value: value("redis settings kind", vec![
            (url_name, url.into()),
            (company.choose("redis host name", ["host", "listen", "app", "upstream"]), company.fqdn(&company.app).into()),
            ("region", company.region.into()),
        ]) },
        Entry { name: key(&[first, storage]), ttl: None, value: value("redis aws kind", vec![
            (id_name, keys.aws_key_id.as_str().into()),
            (secret_name, keys.aws_secret.as_str().into()),
            ("bucket", company.bucket.as_str().into()),
        ]) },
        Entry { name: key(&[first, partner]), ttl: None, value: value("redis partner kind", vec![
            (token_name, keys.api_key.as_str().into()),
            (company.choose("redis limit name", ["limit", "rate", "quota", "rps"]), company.number("redis limit", 2, 90).saturating_mul(10).into()),
        ]) },
        Entry { name: key(&[first, session, &session_id]), ttl: Some(left("redis session ends", 43_200)), value: value("redis session kind", vec![
            (company.choose("redis user name", ["user", "login", "uid", "sub"]), who.login.as_str().into()),
            (bearer_name, keys.bearer.as_str().into()),
            (company.choose("redis time name", ["iat", "since", "started", "at"]), began.secs().into()),
        ]) },
    ];
    // Things without a key in them, as a cache mostly holds.
    let count = (company.number("redis count start", 0, 100_000) + now / 60 * company.number("redis count", 1, 9)) % 100_000;
    let day = Moment::at(now).day();
    let more = [
        Entry { name: key(&[first, "queue", company.choose("redis queue", ["mail", "exports", "invoices", "events"])]), ttl: None, value: Stored::Text((count % 40).to_string()) },
        Entry { name: key(&[first, "hits", &day]), ttl: Some(90_000_000 - now_ms % 86_400_000), value: Stored::Text(count.to_string()) },
        Entry { name: key(&[first, "user", &clerk.login]), ttl: Some(left("redis profile", 3_600)), value: Stored::Text(object(&[("name", clerk.full_name().into()), ("mail", company.mail(clerk).into())])) },
        Entry { name: key(&[first, "lock", company.choose("redis lock", ["cron", "deploy", "sync", "reindex"])]), ttl: Some(left("redis lock", 600)), value: Stored::Text(company.app.name.clone()) },
        Entry { name: key(&[first, "user", &helper.login]), ttl: Some(left("redis helper", 3_600)), value: Stored::Hash(vec![("name".to_owned(), helper.full_name()), ("team".to_owned(), helper.role.to_owned())]) },
    ];
    let skip = company.number("redis more", 0, 3) as usize;
    all.extend(more.into_iter().skip(skip));
    // A hash table has no order that means something, but always the same one.
    all.sort_by_key(|entry| company.number(&entry.name, 0, u64::MAX));
    all
}
