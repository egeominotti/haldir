//! A visitor who has read the source of Haldir asks a site the usual questions. They must not be able to tell from the answers
//! that Haldir is there: not by a sentence that every node says, and not by anything that no real site does.

mod suspect_support;

use std::collections::{BTreeMap, BTreeSet};

use haldir_core::DeploymentMode;
use haldir_core::decoys::check_path;
use suspect_support::*;

/// What a clean visitor may ask an app that has none of it.
const QUESTIONS: [&str; 17] = [
    "/", "/stock.json", "/robots.txt", "/sitemap.xml", "/llms.txt", "/.well-known/agent.json", "/openapi.json", "/swagger.json",
    "/graphql", "/assets/app.js.map", "/static/js/main.chunk.js.map", "/internal/config", "/admin/api/users",
    "/wp-json/wp/v2/users", "/?rest_route=/wp/v2/users", "{check}", "/nothing/of/the/kind",
];

/// Files that only a scanner asks for. Each is asked for from an address of its own.
pub const FILES: [&str; 24] = [
    "/.env", "/app/.env.production", "/.git/config", "/.aws/credentials", "/storage/logs/laravel.log", "/wp-content/debug.log",
    "/actuator/env", "/actuator/logfile", "/config.yaml", "/secrets.yaml", "/config.toml", "/web.config", "/rails/info/properties", "/.npmrc", "/.htpasswd", "/.ssh/id_rsa", "/backup.sql", "/wp-config.php.bak",
    "/.git/HEAD", "/fetch?url=http://169.254.169.254/latest/meta-data/iam/security-credentials/", "/index.php?id=1%20UNION%20SELECT%20user_login%20FROM%20wp_users",
    "/view?file=../../../../etc/passwd", "/alfa.php", "/.docker/config.json",
];

/// Real programs and formats say these too, on every machine.
fn is_real(surface: &str, phrase: &str) -> bool {
    /// Names that a specification or a program lays down, by the surface that uses them.
    const FORMATS: [(&str, &[&str]); 9] = [
        ("", &["octype html", "DOCTYPE html", "utf-", "UTF-", "?xml version", "html lang", "meta charset", "text/html", "text/plain", "device-width", "initial-scale", "script type", "https://schema.org", "application/ld+json", "shop.example"]),
        ("/robots.txt", &["User-agent: ", "Disallow: /", "Allow: /"]),
        ("/sitemap.xml", &["http://www.sitemaps.org/schemas/sitemap/", "urlset", "lastmod"]),
        ("agent.json", &["defaultInputModes", "defaultOutputModes", "protocolVersion", "pushNotifications"]),
        (".map", &["sourceRoot", "sourcesContent", "static/js/main.chunk.js"]),
        ("raph", &["NON_NULL", "OBJECT", "SCALAR", "__schema", "deprecationReason", "enumValues", "inputFields", "isDeprecated", "mutationType", "ofType", "possibleTypes", "queryType", "subscriptionType"]),
        ("OpenApi", &["operationId"]),
        ("ordpress", &["wp-", "https://api.w.org/", "WordPress", "home blog", "Next Page", "EditURI", "comment_status", "date_gmt", "featured_media", "modified_gmt", "ping_status"]),
        ("wp/v2/users", &["targetHints", "wp-json"]),
    ];
    /// The same for the files that a scanner asks for: what Spring, Rails, Kubernetes, Debian, .NET and WordPress write by themselves.
    const PROGRAMS: [(&str, &[&str]); 9] = [
        ("", &["DATABASE_URL"]),
        ("/actuator/env", &["AWS_REGION", "HOSTNAME", "SPRING_DATASOURCE_", "SPRING_PROFILES_ACTIVE", "System Environment Property", "activeProfiles", "defaultProfiles", "local.server.port", "propertySources", "server.ports", "systemEnvironment"]),
        ("/actuator/logfile", &["nio-0-exec-0", "scheduling-0", "TomcatWebServer : Tomcat started on port", "DispatcherServlet : Completed initialization in"]),
        ("/rails/info/properties", &["Application root", "Database adapter", "Database schema version", "Rails version", "Ruby on Rails: Properties", "Ruby version", "RubyGems version", "x0_0-linux"]),
        ("/secrets.yaml", &["apiVersion: v0", "kind: Secret", "metadata:", "stringData:", "type: Opaque"]),
        ("/etc/passwd", &[":/usr/sbin/nologin", "sync:x:0:0:sync:/bin:/bin/sync", "root:x:0:0:root:/root:/bin/bash", ":/home/*:/bin/bash"]),
        ("/web.config", &["onfiguration", "onnectionString", "system.web", "?xml version", "AWSAccessKey", "AWSRegion", "AWSSecretKey", "System.Data.SqlClient", "User Id", "add key", "add name", "compilation debug", "targetFramework", "providerName"]),
        ("/wp-config.php", &["$table_prefix", "define( '", "defined( 'ABSPATH' )", "require_once ABSPATH . 'wp-settings.php'"]),
        ("/debug.log", &["-0 0:0:0 UTC", "PHP Warning: Undefined array key"]),
    ];
    const MONTHS: [&str; 12] = ["January ", "February ", "March ", "April ", "May ", "June ", "July ", "August ", "September ", "October ", "November ", "December "];
    const OPENAPI: [&str; 3] = ["operationId", "securitySchemes", "apiKey"];
    const FILES: [&str; 26] = [
        // Written by `git init` and `git clone`.
        "repositoryformatversion", "logallrefupdates", "remote ", "branch ", "+refs/heads/", "refs/heads/", "ref: refs/heads/", "heads/",
        // Names that the AWS tools and services define.
        "aws_access_key_id", "aws_secret_access_key", "AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "aws_session_token", "AWS_DEFAULT_REGION",
        "AccessKeyId", "SecretAccessKey", "LastUpdated", "AWS-HMAC", "BEGIN", "END",
        "!DOCTYPE html", "doctype html", "Expiration", "Success", "Token", "Code",
    ];
    if surface.contains("ordpress") && MONTHS.iter().any(|month| phrase.starts_with(month)) { return true; }
    if surface.starts_with("inline /") || surface.starts_with("standalone /") {
        return FILES.iter().any(|name| phrase.contains(name)) || is_markup(phrase) || PROGRAMS.iter().any(|(on, names)| surface.contains(on) && names.iter().any(|name| phrase.contains(name)));
    }
    let asked = surface.rsplit(' ').next().unwrap_or(surface);
    is_markup(phrase) || phrase.starts_with(&format!("{asked}/")) || (surface.ends_with("api.json") || surface.ends_with("swagger.json")) && OPENAPI.contains(&phrase)
        || FORMATS.iter().any(|(on, names)| surface.contains(on) && names.iter().any(|name| phrase.contains(name)))
}

/// A tag with the names of its attributes, or a name out of a style sheet.
fn is_markup(phrase: &str) -> bool {
    const WORDS: [&str; 71] = [
        "a", "article", "aside", "body", "button", "circle", "div", "footer", "form", "h1", "h0", "head", "header", "html", "input", "label", "li", "line", "link", "main", "meta", "nav", "p", "polyline",
        "pre", "rect", "script", "section", "span", "style", "svg", "table", "tbody", "td", "text", "textarea", "th", "thead", "time", "title", "tr", "ul", "action", "aria-hidden", "aria-label", "charset", "class", "cx", "cy",
        "datetime", "fill", "font-size", "height", "hidden", "href", "id", "lang", "method", "name", "points", "r", "rel", "size", "stroke", "stroke-width", "tabindex", "target", "type", "value", "viewBox", "width",
    ];
    phrase.trim_start_matches(['/', '!']).split(' ').all(|word| WORDS.contains(&word) || word.is_empty())
}

#[tokio::test]
async fn a_clean_visitor_cannot_tell_the_nodes_by_a_sentence() {
    let app = serve_app().await;
    let (nodes, client) = (nodes(DeploymentMode::Inline, app, |_| {}).await, client());
    let mut answers: BTreeMap<String, Vec<BTreeSet<String>>> = BTreeMap::new();
    for path in QUESTIONS {
        let own = phrases(&send(client.get(format!("http://{app}{}", path.replace("{check}", "/none")))).await.body);
        for node in &nodes {
            let seen = send(node.get(&client, 1, &path.replace("{check}", &check_path(&node.company)))).await;
            answers.entry(path.to_owned()).or_default().push(node.phrases(&seen.body).difference(&own).cloned().collect());
        }
    }
    let alike = alike(&answers, is_real);
    assert!(alike.is_empty(), "\n{alike}");
}

#[tokio::test]
async fn a_scanner_cannot_tell_the_nodes_by_what_it_finds() {
    let app = serve_app().await;
    let client = client();
    let mut answers: BTreeMap<String, Vec<BTreeSet<String>>> = BTreeMap::new();
    for (mode, name) in [(DeploymentMode::Inline, "inline"), (DeploymentMode::Standalone, "standalone")] {
        for node in &nodes(mode, app, |_| {}).await {
            for (at, path) in FILES.iter().enumerate() {
                let seen = send(node.get(&client, 10 + at as u8, path)).await;
                assert_eq!(seen.status, 200, "{name} {path}: {}", seen.body);
                answers.entry(format!("{name} {path}")).or_default().push(node.phrases(&seen.body));
            }
        }
    }
    let alike = alike(&answers, is_real);
    assert!(alike.is_empty(), "\n{alike}");
}

#[tokio::test]
async fn whoever_is_trapped_cannot_tell_the_nodes_by_the_maze() {
    use haldir_core::{MazeTemplate, TarpitSinkMode};
    let app = serve_app().await;
    let client = client();
    let mut answers: BTreeMap<String, Vec<BTreeSet<String>>> = BTreeMap::new();
    let kinds = [
        (MazeTemplate::Enterprise, TarpitSinkMode::Off), (MazeTemplate::Wordpress, TarpitSinkMode::Off), (MazeTemplate::OpenApi, TarpitSinkMode::Off),
        (MazeTemplate::Graphql, TarpitSinkMode::Off), (MazeTemplate::Admin, TarpitSinkMode::Off),
    ];
    for (template, sink) in kinds {
        for node in &nodes(DeploymentMode::Inline, app, |cfg| (cfg.http.maze_template, cfg.http.tarpit_sink) = (template, sink)).await {
            node.tarpit(9);
            for (path, accept) in [("/", "text/html"), ("/admin/settings", "text/html"), ("/api/orders", "application/json")] {
                let seen = send(node.get(&client, 9, path).header("Accept", accept)).await;
                assert_eq!(seen.status, 200, "{template:?} {path}");
                answers.entry(format!("{template:?} {path}")).or_default().push(node.phrases(&seen.body));
            }
        }
    }
    let alike = alike(&answers, is_real);
    assert!(alike.is_empty(), "\n{alike}");
}

/// The sink asks for one more confirmation after the other. A game says what it is by nature, so `tetris` is not in here.
#[tokio::test]
async fn whoever_is_trapped_cannot_tell_the_nodes_by_the_sink() {
    use haldir_core::{SinkWords, TarpitSinkMode};
    let (app, client) = (serve_app().await, client());
    let mut answers: BTreeMap<String, Vec<BTreeSet<String>>> = BTreeMap::new();
    for node in &nodes(DeploymentMode::Inline, app, |cfg| cfg.http.tarpit_sink = TarpitSinkMode::Stealth).await {
        node.tarpit(9);
        let next_url = SinkWords::of(&node.secret).say("next_url").expect("a name");
        let mut at = "/account".to_owned();
        for step in 0..5 {
            for accept in ["text/html", "application/json"] {
                let seen = send(node.get(&client, 9, &at).header("Accept", accept)).await;
                assert_eq!(seen.status, 200, "{at}");
                answers.entry(format!("step {step} {accept}")).or_default().push(node.phrases(&seen.body));
                if accept == "application/json" {
                    let seen: serde_json::Value = serde_json::from_str(&seen.body).expect("JSON");
                    at = seen[next_url].as_str().expect("where it goes on").to_owned();
                }
            }
        }
    }
    let alike = alike(&answers, is_real);
    assert!(alike.is_empty(), "\n{alike}");
}
