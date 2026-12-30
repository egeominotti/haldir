//! Answers of an API that was meant for the staff only.

use super::env::token_name;
use super::{File, JSON, Links, Object, Story};

fn people(links: &Links<'_>, story: &Story<'_>) -> String {
    let (company, keys) = (story.company, story.keys);
    let layout = company.number("staff layout", 0, 4);
    let seen = |login: &str| story.earlier(&format!("login {login}"), 700_000).iso();
    let mut rows: Vec<String> = company.people.iter().enumerate().map(|(at, person)| {
        let mfa = company.number(&format!("mfa {}", person.login), 0, 3) > 0;
        match layout {
            0 => Object::new().with("id", at + 1).with("username", &person.login).with("email", company.mail(person)).with("role", person.role).with("mfa", mfa).with("last_login", seen(&person.login)),
            1 => Object::new().with("uuid", uuid(story, &person.login)).with("name", person.full_name()).with("mail", company.mail(person)).with("groups", [person.role]).with("lastSeen", seen(&person.login)),
            2 => Object::new().with("login", &person.login).with("displayName", person.full_name()).with("team", person.role).with("twoFactor", mfa).with("seenAt", seen(&person.login)),
            _ => Object::new().with("user_id", 1_000 + company.number(&format!("uid {}", person.login), 0, 9_000)).with("full_name", person.full_name()).with("contact", company.mail(person)).with("department", person.role).with("active", true),
        }.end()
    }).collect();
    let bot = company.choose("bot", ["ci", "deploy", "backup", "sync", "reports"]);
    let bot = company.choose("bot name", ["svc-{}", "{}-bot", "{}", "robot-{}", "{}.service"]).replace("{}", bot);
    rows.push(match layout {
        0 => Object::new().with("id", rows.len() + 1).with("username", &bot).with("role", "service").with("mfa", false).with("api_key", &keys.api_key).with("token", &keys.bearer).with("last_login", seen(&bot)),
        1 => Object::new().with("uuid", uuid(story, &bot)).with("name", &bot).with("groups", ["service"]).with("apiKey", &keys.api_key).with("bearer", &keys.bearer).with("lastSeen", seen(&bot)),
        2 => Object::new().with("login", &bot).with("team", "service").with("twoFactor", false).with("key", &keys.api_key).with("accessToken", &keys.bearer).with("seenAt", seen(&bot)),
        _ => Object::new().with("user_id", 900).with("full_name", &bot).with("department", "service").with("credentials", [&keys.api_key, &keys.bearer]).with("active", true),
    }.end());
    let count = rows.len();
    let rows = super::list(rows);
    match layout {
        0 => Object::new().raw("users", &rows).with("total", count).with("export", links.trap),
        1 => Object::new().raw("data", &rows).raw("links", &Object::new().with("csv", links.trap).end()),
        2 => Object::new().with("count", count).raw("results", &rows).with("next", links.trap),
        _ => Object::new().raw("items", &rows).with("page", 1).with("pages", 2).with("download", links.trap),
    }.end()
}

pub(super) fn list(links: &Links<'_>, story: &Story<'_>) -> File {
    (JSON, people(links, story))
}

fn uuid(story: &Story<'_>, what: &str) -> String {
    let hex = story.company.hex(&format!("uuid {what}"), 32);
    let part = |from: usize, to: usize| hex.get(from..to).unwrap_or_default();
    format!("{}-{}-4{}-a{}-{}", part(0, 8), part(8, 12), part(13, 16), part(17, 20), part(20, 32))
}

/// Settings of a service, as it hands them to its own parts.
pub(super) fn settings(story: &Story<'_>) -> File {
    let (company, keys) = (story.company, story.keys);
    let (db, cache, vault, password) = (company.fqdn(&company.db), company.fqdn(&company.cache), company.fqdn(&company.vault), story.password("database"));
    let (port, token) = (story.database_port(), token_name(company));
    let engine = if story.uses_mysql() { "mysql" } else { "postgres" };
    let url = format!("{engine}://{}:{password}@{db}:{port}/{}", company.db_user, company.database);
    let text = match company.number("settings layout", 0, 4) {
        0 => {
            let aws = Object::new().with("accountId", company.account.to_string()).with("region", company.region).with("accessKeyId", &keys.aws_key_id).with("secretAccessKey", &keys.aws_secret).with("bucket", &company.bucket).end();
            Object::new().with("app", company.service).with("env", "production").with("databaseUrl", url).with("redis", format!("{cache}:6379")).raw("aws", &aws).with("apiToken", &keys.bearer).with("apiKey", &keys.api_key)
        }
        1 => {
            let database = Object::new().with("host", db).with("port", port).with("name", &company.database).with("user", &company.db_user).with("password", password).end();
            let storage = Object::new().with("bucket", &company.bucket).with("key", &keys.aws_key_id).with("secret", &keys.aws_secret).with("region", company.region).end();
            Object::new().raw("database", &database).raw("storage", &storage).raw("auth", &Object::new().with("token", &keys.bearer).with("partner_key", &keys.api_key).end()).with("vault", vault)
        }
        2 => Object::new().with("DATABASE_URL", url).with("REDIS_HOST", cache).with("AWS_REGION", company.region).with("AWS_ACCESS_KEY_ID", &keys.aws_key_id).with("AWS_SECRET_ACCESS_KEY", &keys.aws_secret)
            .with(&token, &keys.bearer).with("PARTNER_API_KEY", &keys.api_key),
        _ => {
            let entry = |name: &str, value: &str| Object::new().with("key", name).with("value", value).end();
            let entries = [("db.url", url.as_str()), ("cache.host", &cache), ("s3.bucket", &company.bucket), ("s3.access_key", &keys.aws_key_id), ("s3.secret_key", &keys.aws_secret), ("api.token", &keys.bearer), ("partner.key", &keys.api_key)];
            Object::new().with("service", company.service).with("revision", company.number("revision", 12, 400)).raw("entries", &super::list(entries.map(|(name, value)| entry(name, value))))
        }
    };
    (JSON, text.end())
}
