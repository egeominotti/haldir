//! What a decoy says. Each one has the format of the program that it stands for, talks about the invented company of the node,
//! holds the keys of the one who reads it, and carries dates that move with the clock.

mod chain;
mod config;
mod credentials;
mod dump;
mod env;
mod json;
mod logs;
pub mod mcp;
mod metadata;
mod page;
mod pages;
mod readme;
mod recon;
mod staff;
mod vcs;
mod wordpress;

pub use chain::{ApiAnswer, Archive, Step, Token, api_root, archive_made, archive_name, archive_pin, archive_text, internal_api};
pub use json::{Object, list};
pub use pages::{Page, check_fields, check_path, export_link, render_page};
pub(crate) use wordpress::author_id;
pub use wordpress::{WpUsersAnswer, WpUsersTarget, render_wp_users, rest_headers, rest_single_headers};

use crate::canary::ReaderKeys;
use crate::exploit_traps::{ExploitDecoyResponse, ExploitTrapKind, decoded_uri};
use crate::tarpit::PassiveOnlySanitizer;
use crate::{Company, Moment};

pub(crate) const TEXT: &str = "text/plain; charset=utf-8";
pub(crate) const JSON: &str = "application/json";

/// About whom, to whom and when a decoy is told.
#[derive(Debug, Clone, Copy)]
pub struct Story<'a> {
    pub company: &'a Company,
    pub keys: &'a ReaderKeys,
    pub now_ms: u64,
    /// The site itself. No decoy names any other one.
    pub origin: &'a str,
}

/// Where the links in a decoy lead.
#[derive(Debug, Clone, Copy, Default)]
pub struct Links<'a> {
    /// Path that nobody asks for who has not read a decoy.
    pub trap: &'a str,
    /// Names of authors, as WordPress has them in a path.
    pub authors: [&'a str; 2],
    /// Path of the visual check.
    pub challenge: &'a str,
    pub comment: &'a str,
}

/// The type of an answer, and its text.
pub(crate) type File = (&'static str, String);

impl Story<'_> {
    /// Another one for every reader, so that it says who took it.
    pub(crate) fn password(&self, what: &str) -> String {
        self.company.word(&format!("password {what} {}", self.keys.aws_key_id), 20)
    }

    pub(crate) fn earlier(&self, what: &str, within_secs: u64) -> Moment {
        self.company.earlier(what, self.now_ms, within_secs)
    }

    pub(crate) fn since(&self, what: &str) -> Moment {
        self.company.since(what, self.now_ms)
    }

    /// The database of the app: `mysql` or `postgres`.
    pub(crate) fn uses_mysql(&self) -> bool {
        self.company.choose("database engine", [true, false])
    }

    pub(crate) fn database_port(&self) -> u16 {
        if self.uses_mysql() { 3306 } else { 5432 }
    }
}

/// Answers whoever tried the exploit `kind` with `uri`, or asked for a file that no site hands out.
pub fn render_exploit_decoy(kind: ExploitTrapKind, uri: &str, story: &Story<'_>) -> ExploitDecoyResponse {
    let path = uri.split(['?', '#']).next().unwrap_or(uri);
    let path = crate::normalize_path_cow(path).map_or_else(|_| path.to_owned(), |path| path.into_owned());
    let asked = decoded_uri(uri);
    let (content_type, text) = match kind {
        ExploitTrapKind::SsrfCloudMetadata => metadata::answer(&asked, story),
        _ => named_file(&path, story).unwrap_or_else(|| match kind {
            ExploitTrapKind::StructuralSqli => (JSON, dump::rows(story)),
            ExploitTrapKind::SecretFileProbe => (TEXT, env::file_for_path(&path, story)),
            ExploitTrapKind::WebshellProbe => ("text/html; charset=utf-8", page::webshell(story)),
            _ => read_by_exploit(&asked, story),
        }),
    };
    answer((content_type, text), story.origin)
}

fn answer((content_type, text): File, origin: &str) -> ExploitDecoyResponse {
    let body = PassiveOnlySanitizer::sanitize(&text, origin)
        .or_else(|_| PassiveOnlySanitizer::sanitize(if content_type == JSON { "{}" } else { "\n" }, origin))
        .unwrap_or_default();
    ExploitDecoyResponse { content_type, body }
}

/// The file that an exploit was after, or else what the process shows of itself.
fn read_by_exploit(asked: &str, story: &Story<'_>) -> File {
    let wants = |name: &str| asked.contains(name);
    if wants("etc/passwd") { return (TEXT, credentials::passwd(story)); }
    if wants("etc/hosts") { return (TEXT, credentials::hosts(story)); }
    if wants("wp-config") { return (TEXT, config::wordpress(story)); }
    if wants(".env") { return (TEXT, env::file(story)); }
    (TEXT, env::of_the_process(story))
}

/// A file that has a format of its own.
fn named_file(path: &str, story: &Story<'_>) -> Option<File> {
    let lower = path.to_ascii_lowercase();
    let name = lower.rsplit('/').next().unwrap_or(&lower);
    let ends = |ends: &[&str]| ends.iter().any(|end| lower.ends_with(end));
    if ends(&["/readme.txt", "/changelog.txt"]) { return Some((TEXT, readme::plugin(path, story))); }
    if ends(&["/actuator/logfile"]) { return Some((TEXT, logs::spring(story))); }
    if ends(&[".log"]) || lower.contains("/wc-logs") {
        let wordpress = lower.contains("debug.log") || lower.contains("/wc-logs");
        let laravel = lower.contains("laravel") || lower.contains("/storage/logs/");
        return Some((TEXT, if laravel { logs::laravel(story) } else if wordpress { logs::wordpress(story) } else { logs::service(story) }));
    }
    if lower.contains("/.git/") || ends(&["/.git"]) { return Some(vcs::git(&lower, story)); }
    if lower.contains("/.svn") { return Some((TEXT, "12\n".to_owned())); }
    if ends(&["/.aws/credentials"]) { return Some((TEXT, credentials::aws(story))); }
    if ends(&["/.aws/config"]) { return Some((TEXT, format!("[default]\nregion = {}\noutput = json\n", story.company.region))); }
    if lower.contains("wp-config") { return Some((TEXT, config::wordpress(story))); }
    if name == ".npmrc" { return Some((TEXT, credentials::npm(story))); }
    if name == ".htpasswd" { return Some((TEXT, credentials::htpasswd(story))); }
    if matches!(name, "id_rsa" | "id_dsa" | "id_ecdsa" | "id_ed25519") { return Some((TEXT, credentials::ssh_key(name, story))); }
    if ends(&["/.docker/config.json"]) || matches!(name, ".dockerconfigjson" | ".dockercfg") { return Some((JSON, credentials::docker(story))); }
    if name.contains(".sql") { return Some((TEXT, dump::sql(story))); }
    if ends(&[".yaml", ".yml"]) { return Some(("text/yaml; charset=utf-8", config::yaml(name, story))); }
    if ends(&[".toml"]) { return Some(("application/toml; charset=utf-8", config::toml(story))); }
    if ends(&["/application.properties"]) { return Some((TEXT, config::properties(story))); }
    if ends(&["/actuator/env"]) { return Some(("application/vnd.spring-boot.actuator.v3+json", config::spring_env(story))); }
    if ends(&["/rails/info/properties"]) { return Some(("text/html; charset=utf-8", page::rails(story))); }
    if ends(&["/web.config"]) { return Some(("application/xml; charset=utf-8", config::web_config(story))); }
    None
}
