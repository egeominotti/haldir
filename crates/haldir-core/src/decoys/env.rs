//! `.env` files as the common frameworks have them, and the environment of a process.

use super::Story;
use crate::Company;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Framework { Laravel, Django, Node, Rails }

pub(super) fn framework(company: &Company) -> Framework {
    company.choose("framework", [Framework::Laravel, Framework::Django, Framework::Node, Framework::Rails])
}

/// Name of the token for the internal API, which all decoys that speak of it use.
pub(super) fn token_name(company: &Company) -> String {
    let service = company.service.to_ascii_uppercase();
    match company.number("token name", 0, 4) {
        0 => format!("{service}_API_TOKEN"),
        1 => "INTERNAL_API_TOKEN".to_owned(),
        2 => format!("{}_SERVICE_TOKEN", company.name.to_ascii_uppercase()),
        _ => format!("{service}_SERVICE_KEY"),
    }
}

fn token_lines(story: &Story<'_>) -> String {
    format!("{}={}\n", token_name(story.company), story.keys.bearer)
}

fn aws_lines(story: &Story<'_>, region: &str, bucket: &str) -> String {
    let (keys, company) = (story.keys, story.company);
    format!(
        "AWS_ACCESS_KEY_ID={}\nAWS_SECRET_ACCESS_KEY={}\n{region}={}\n{bucket}={}\n",
        keys.aws_key_id, keys.aws_secret, company.region, company.bucket
    )
}

pub(super) fn file(story: &Story<'_>) -> String {
    file_for_path("/.env", story)
}

/// Renders a framework-faithful `.env` decoy whose environment label, debug/log level,
/// database/redis slot, and header vary deterministically per requested path (`.env`,
/// `.env.local`, `.env.production`, `.env.staging`, `.env.bak`, etc.) so sibling variants
/// never share an identical SHA-256 hash.
pub(super) fn file_for_path(path: &str, story: &Story<'_>) -> String {
    let company = story.company;
    let lower = path.to_ascii_lowercase();
    let name = lower.rsplit('/').next().unwrap_or(".env");
    let (env_name, debug_flag, log_level, redis_db, db_suffix) =
        if name.contains("local") || name.contains("dev") {
            ("local", "true", "debug", "2", "_dev")
        } else if name.contains("stag") || name.contains("test") || name.contains("qa") {
            ("staging", "false", "info", "1", "_stg")
        } else if name.contains("prod") {
            ("production", "false", "warning", "0", "")
        } else if name.contains("bak") || name.contains("old") || name.contains("orig") || name.ends_with('~') {
            ("production", "false", "notice", "0", "")
        } else if name != ".env" {
            ("production", "false", "info", "3", "")
        } else {
            ("production", "false", "error", "0", "")
        };
    let (db, cache, port, password) = (
        company.fqdn(&company.db),
        company.fqdn(&company.cache),
        story.database_port(),
        story.password("database"),
    );
    let database = format!("{}{db_suffix}", company.database);
    let user = &company.db_user;
    let secret = company.word(&format!("app secret {name}"), 50);
    match framework(company) {
        Framework::Laravel => format!(
            "APP_NAME={title}\nAPP_ENV={env_name}\nAPP_KEY=base64:{key}=\nAPP_DEBUG={debug_flag}\nAPP_URL={origin}\n\n\
             LOG_CHANNEL=stack\nLOG_LEVEL={log_level}\n\n\
             DB_CONNECTION={driver}\nDB_HOST={db}\nDB_PORT={port}\nDB_DATABASE={database}\nDB_USERNAME={user}\nDB_PASSWORD={password}\n\n\
             CACHE_STORE=redis\nQUEUE_CONNECTION=redis\nSESSION_DRIVER=redis\nREDIS_HOST={cache}\nREDIS_PASSWORD=null\nREDIS_PORT=6379\nREDIS_DB={redis_db}\n\n\
             {aws}\n{token}",
            title = company.title(), key = company.word(&format!("app key {name}"), 43), origin = story.origin,
            driver = if story.uses_mysql() { "mysql" } else { "pgsql" },
            aws = aws_lines(story, "AWS_DEFAULT_REGION", "AWS_BUCKET"), token = token_lines(story),
        ),
        Framework::Django => format!(
            "DJANGO_SETTINGS_MODULE={service}.settings.{env_name}\nDJANGO_SECRET_KEY={secret}\nDJANGO_DEBUG={py_dbg}\n\
             DATABASE_URL={driver}://{user}:{password}@{db}:{port}/{database}\nCELERY_BROKER_URL=redis://{cache}:6379/{redis_db}\n\
             {aws}{token}",
            service = company.service,
            py_dbg = if debug_flag == "true" { "True" } else { "False" },
            driver = if story.uses_mysql() { "mysql" } else { "postgres" },
            aws = aws_lines(story, "AWS_S3_REGION_NAME", "AWS_STORAGE_BUCKET_NAME"), token = token_lines(story),
        ),
        Framework::Node => format!(
            "NODE_ENV={node_env}\nPORT={listen}\nLOG_LEVEL={log_level}\nDATABASE_URL=\"{driver}://{user}:{password}@{db}:{port}/{database}\"\n\
             REDIS_URL=redis://{cache}:6379/{redis_db}\nJWT_SECRET={secret}\n{aws}{token}",
            node_env = if env_name == "local" { "development" } else { env_name },
            listen = company.choose("port", [3000, 4000, 8080, 5000]),
            driver = if story.uses_mysql() { "mysql" } else { "postgresql" },
            aws = aws_lines(story, "AWS_REGION", "S3_BUCKET"), token = token_lines(story),
        ),
        Framework::Rails => format!(
            "RAILS_ENV={env_name}\nRAILS_LOG_LEVEL={log_level}\nRAILS_LOG_TO_STDOUT=1\nRAILS_MASTER_KEY={master}\nSECRET_KEY_BASE={base}\n\
             DATABASE_URL={driver}://{user}:{password}@{db}:{port}/{database}\nREDIS_URL=redis://{cache}:6379/{redis_db}\n{aws}{token}",
            master = company.hex(&format!("master key {name}"), 32),
            base = company.hex(&format!("secret key base {name}"), 128),
            driver = if story.uses_mysql() { "mysql2" } else { "postgres" },
            aws = aws_lines(story, "AWS_REGION", "S3_BUCKET_NAME"), token = token_lines(story),
        ),
    }
}

/// As `env` prints it for the user of a web server.
pub(super) fn of_the_process(story: &Story<'_>) -> String {
    let company = story.company;
    let (user, home) = company.choose("web user", [("www-data", "/var/www"), ("nginx", "/var/cache/nginx"), ("app", "/home/app"), ("deploy", "/home/deploy")]);
    format!(
        "SHELL=/usr/sbin/nologin\nPWD={home}/{service}\nLOGNAME={user}\nHOME={home}\nLANG=C.UTF-8\nHOSTNAME={host}\nUSER={user}\nSHLVL=0\n\
         DB_HOST={db}\nDB_NAME={database}\nDB_USER={db_user}\nDB_PASSWORD={password}\n{aws}{token}\
         PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\n",
        service = company.service, host = company.app.name, db = company.fqdn(&company.db), database = company.database,
        db_user = company.db_user, password = story.password("database"),
        aws = aws_lines(story, "AWS_DEFAULT_REGION", "S3_BUCKET"), token = token_lines(story),
    )
}
