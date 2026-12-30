//! Settings of web apps, in the formats that the frameworks read.

use super::env::token_name;
use super::{Object, Story};

pub(super) fn wordpress(story: &Story<'_>) -> String {
    let (company, keys) = (story.company, story.keys);
    let define = |name: &str, value: &str| format!("define( '{name}', '{value}' );\n");
    let mut out = "<?php\n".to_owned();
    for (name, value) in [("DB_NAME", company.database.as_str()), ("DB_USER", &company.db_user), ("DB_PASSWORD", &story.password("database")), ("DB_HOST", &company.fqdn(&company.db)), ("DB_CHARSET", "utf8mb4"), ("DB_COLLATE", "")] {
        out.push_str(&define(name, value));
    }
    for name in ["AUTH_KEY", "SECURE_AUTH_KEY", "LOGGED_IN_KEY", "NONCE_KEY", "AUTH_SALT", "SECURE_AUTH_SALT", "LOGGED_IN_SALT", "NONCE_SALT"] {
        out.push_str(&define(name, &company.word(name, 64)));
    }
    out.push_str(&format!("$table_prefix = '{}_';\n", company.choose("table prefix", ["wp", "wp", "wpx", "shop"])));
    match company.number("wordpress storage", 0, 3) {
        0 => out.push_str(&format!("{}{}", define("AS3CF_AWS_ACCESS_KEY_ID", &keys.aws_key_id), define("AS3CF_AWS_SECRET_ACCESS_KEY", &keys.aws_secret))),
        1 => out.push_str(&format!("{}{}", define("S3_UPLOADS_KEY", &keys.aws_key_id), define("S3_UPLOADS_SECRET", &keys.aws_secret))),
        _ => out.push_str(&format!("{}{}", define("DBI_AWS_ACCESS_KEY_ID", &keys.aws_key_id), define("DBI_AWS_SECRET_ACCESS_KEY", &keys.aws_secret))),
    }
    out.push_str(&define(&token_name(company), &keys.bearer));
    out + "define( 'WP_DEBUG', false );\nif ( ! defined( 'ABSPATH' ) ) {\n\tdefine( 'ABSPATH', __DIR__ . '/' );\n}\nrequire_once ABSPATH . 'wp-settings.php';\n"
}

pub(super) fn yaml(name: &str, story: &Story<'_>) -> String {
    let (company, keys) = (story.company, story.keys);
    let (db, cache, password, port) = (company.fqdn(&company.db), company.fqdn(&company.cache), story.password("database"), story.database_port());
    let (database, user, service) = (&company.database, &company.db_user, company.service);
    let token = token_name(company);
    if name.contains("compose") {
        return format!(
            "services:\n  {service}:\n    image: registry.{zone}/{service}:{tag}\n    restart: unless-stopped\n    environment:\n      DB_HOST: {db}\n      DB_USER: {user}\n      DB_PASSWORD: {password}\n\
             \x20     AWS_ACCESS_KEY_ID: {}\n      AWS_SECRET_ACCESS_KEY: {}\n      {token}: {}\n    ports:\n      - \"127.0.0.1:8080:8080\"\n",
            keys.aws_key_id, keys.aws_secret, keys.bearer, zone = company.zone, tag = company.hex("image tag", 12),
        );
    }
    if name.starts_with("secret") {
        let named = company.choose("k8s secret", ["{}-env", "{}-secrets", "{}", "{}-credentials", "app-{}"]).replace("{}", service);
        let namespace = company.choose("k8s namespace", ["production", "default", "prod", "apps", service]);
        return format!(
            "apiVersion: v1\nkind: Secret\nmetadata:\n  name: {named}\n  namespace: {namespace}\ntype: Opaque\nstringData:\n  DB_PASSWORD: {password}\n  AWS_ACCESS_KEY_ID: {}\n  AWS_SECRET_ACCESS_KEY: {}\n  {token}: {}\n",
            keys.aws_key_id, keys.aws_secret, keys.bearer,
        );
    }
    if name.starts_with("database") {
        let adapter = if story.uses_mysql() { "mysql2" } else { "postgresql" };
        return format!("production:\n  adapter: {adapter}\n  host: {db}\n  port: {port}\n  database: {database}\n  username: {user}\n  password: {password}\n  pool: {}\n", company.number("pool", 5, 40));
    }
    let engine = if story.uses_mysql() { "mysql" } else { "postgresql" };
    if name.starts_with("application") || company.number("yaml layout", 0, 4) == 0 {
        return format!(
            "server:\n  port: 8080\nspring:\n  datasource:\n    url: jdbc:{engine}://{db}:{port}/{database}\n    username: {user}\n    password: {password}\n  data:\n    redis:\n      host: {cache}\n\
             cloud:\n  aws:\n    credentials:\n      access-key: {}\n      secret-key: {}\n    region:\n      static: {}\n{service}:\n  api-token: {}\n",
            keys.aws_key_id, keys.aws_secret, company.region, keys.bearer,
        );
    }
    match company.number("yaml layout", 0, 4) {
        1 => format!(
            "name: {service}\ndb: {{host: {db}, port: {port}, user: {user}, pass: {password}, name: {database}}}\nredis: {cache}:6379\nstorage:\n  bucket: {}\n  key: {}\n  secret: {}\ntoken: {}\n",
            company.bucket, keys.aws_key_id, keys.aws_secret, keys.bearer,
        ),
        2 => format!(
            "{service}:\n  listen: 0.0.0.0:8080\n  api_token: {}\n{engine}:\n  dsn: \"host={db} port={port} user={user} password={password} dbname={database}\"\ns3:\n  region: {}\n  bucket: {}\n  access_key: {}\n  secret_key: {}\n",
            keys.bearer, company.region, company.bucket, keys.aws_key_id, keys.aws_secret,
        ),
        _ => format!(
            "environment: production\nauth:\n  bearer: \"{}\"\naws:\n  accessKeyId: {}\n  secretAccessKey: {}\n  region: {}\ncache:\n  url: redis://{cache}:6379\ndatabase:\n  url: {engine}://{user}:{password}@{db}:{port}/{database}\n",
            keys.bearer, keys.aws_key_id, keys.aws_secret, company.region,
        ),
    }
}

pub(super) fn toml(story: &Story<'_>) -> String {
    let (company, keys) = (story.company, story.keys);
    let (db, cache, password, port) = (company.fqdn(&company.db), company.fqdn(&company.cache), story.password("database"), story.database_port());
    let (database, user, service, region, bucket) = (&company.database, &company.db_user, company.service, company.region, &company.bucket);
    let engine = if story.uses_mysql() { "mysql" } else { "postgres" };
    match company.number("toml layout", 0, 4) {
        0 => format!("[{service}]\nlisten = \"0.0.0.0:8080\"\ntoken = \"{}\"\n\n[database]\nurl = \"{engine}://{user}:{password}@{db}:{port}/{database}\"\nmax_connections = {}\n\n[s3]\nbucket = \"{bucket}\"\nregion = \"{region}\"\naccess_key = \"{}\"\nsecret_key = \"{}\"\n", keys.bearer, company.number("pool", 5, 40), keys.aws_key_id, keys.aws_secret),
        1 => format!("title = \"{service}\"\n\n[db]\nhost = \"{db}\"\nport = {port}\nuser = \"{user}\"\npass = \"{password}\"\nname = \"{database}\"\n\n[aws]\nkey = \"{}\"\nsecret = \"{}\"\nregion = \"{region}\"\n\n[auth]\nbearer = \"{}\"\n", keys.aws_key_id, keys.aws_secret, keys.bearer),
        2 => format!("aws_access_key_id = \"{}\"\naws_secret_access_key = \"{}\"\n{} = \"{}\"\n\n[connections.{engine}]\nhost = \"{db}\"\nport = {port}\ndatabase = \"{database}\"\nusername = \"{user}\"\npassword = \"{password}\"\n", keys.aws_key_id, keys.aws_secret, token_name(company).to_ascii_lowercase(), keys.bearer),
        _ => format!("[server]\nport = 8080\nworkers = {}\n\n[server.api]\nsecret = \"{}\"\n\n[storage.{engine}]\ndsn = \"{user}:{password}@tcp({db}:{port})/{database}\"\n\n[storage.redis]\naddr = \"{cache}:6379\"\n\n[storage.backup]\nid = \"{}\"\nkey = \"{}\"\ntarget = \"{bucket}\"\n", company.number("workers", 2, 17), keys.bearer, keys.aws_key_id, keys.aws_secret),
    }
}

pub(super) fn properties(story: &Story<'_>) -> String {
    let (company, keys) = (story.company, story.keys);
    let engine = if story.uses_mysql() { "mysql" } else { "postgresql" };
    format!(
        "server.port=8080\nspring.application.name={service}\nspring.datasource.url=jdbc:{engine}://{}:{}/{}\nspring.datasource.username={}\nspring.datasource.password={}\nspring.data.redis.host={}\n\
         cloud.aws.credentials.access-key={}\ncloud.aws.credentials.secret-key={}\ncloud.aws.region.static={}\n{service}.api.token={}\n",
        company.fqdn(&company.db), story.database_port(), company.database, company.db_user, story.password("database"), company.fqdn(&company.cache),
        keys.aws_key_id, keys.aws_secret, company.region, keys.bearer, service = company.service,
    )
}

/// `/actuator/env` of Spring Boot, set to show values.
pub(super) fn spring_env(story: &Story<'_>) -> String {
    let (company, keys) = (story.company, story.keys);
    let mut variables = Object::new();
    let password = story.password("database");
    for (name, value) in [
        ("HOSTNAME", company.app.name.as_str()), ("SPRING_PROFILES_ACTIVE", "prod"), ("SPRING_DATASOURCE_USERNAME", &company.db_user), ("SPRING_DATASOURCE_PASSWORD", &password),
        ("AWS_ACCESS_KEY_ID", &keys.aws_key_id), ("AWS_SECRET_ACCESS_KEY", &keys.aws_secret), ("AWS_REGION", company.region), (&token_name(company), &keys.bearer),
    ] {
        let origin = format!("System Environment Property \"{name}\"");
        variables = variables.raw(name, &Object::new().with("value", value).with("origin", origin).end());
    }
    let port = Object::new().raw("local.server.port", &Object::new().with("value", 8080).end()).end();
    let sources = [("server.ports", port), ("systemEnvironment", variables.end())].map(|(name, properties)| Object::new().with("name", name).raw("properties", &properties).end());
    Object::new().with("activeProfiles", ["prod"]).with("defaultProfiles", ["default"]).raw("propertySources", &super::list(sources)).end()
}

pub(super) fn web_config(story: &Story<'_>) -> String {
    let (company, keys) = (story.company, story.keys);
    format!(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<configuration>\n  <connectionStrings>\n    <add name=\"{title}Context\" connectionString=\"Server={db};Database={database};User Id={user};Password={password};\" providerName=\"System.Data.SqlClient\" />\n  </connectionStrings>\n\
         \x20 <appSettings>\n    <add key=\"AWSAccessKey\" value=\"{}\" />\n    <add key=\"AWSSecretKey\" value=\"{}\" />\n    <add key=\"AWSRegion\" value=\"{}\" />\n    <add key=\"{title}ApiToken\" value=\"{}\" />\n  </appSettings>\n\
         \x20 <system.web>\n    <compilation debug=\"false\" targetFramework=\"4.8\" />\n    <httpRuntime targetFramework=\"4.8\" />\n  </system.web>\n</configuration>\n",
        keys.aws_key_id, keys.aws_secret, company.region, keys.bearer, title = crate::company::capital(company.service), db = company.fqdn(&company.db),
        database = company.database, user = company.db_user, password = story.password("database"),
    )
}
