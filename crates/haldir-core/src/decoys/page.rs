//! Pages that a scanner looks for.

use super::Story;
use super::env::token_name;

/// The login of a web shell that somebody else has left there.
pub(super) fn webshell(story: &Story<'_>) -> String {
    match story.company.number("webshell", 0, 4) {
        0 => "<form method=post>Password: <input type=password name=pass><input type=submit value='>>'></form>".to_owned(),
        1 => "<html><head><title>404 Not Found</title></head><body><form method=\"post\"><input type=\"password\" name=\"p\" style=\"border:0\"></form></body></html>".to_owned(),
        2 => format!("<pre align=center><form method=post>{}<br><input type=password name=key autofocus></form></pre>", story.company.app.name),
        _ => "<!DOCTYPE html><title>.</title><form action=\"\" method=\"POST\"><input name=\"k\" type=\"password\"><button>ok</button></form>".to_owned(),
    }
}

/// `/rails/info/properties`, which Rails shows in development only.
pub(super) fn rails(story: &Story<'_>) -> String {
    let company = story.company;
    let (rails, ruby) = company.choose("rails version", [("7.1.5", "3.2.6"), ("7.2.2", "3.3.6"), ("8.0.1", "3.3.6"), ("7.0.8", "3.1.6")]);
    let schema = story.earlier("schema", 9_000_000);
    let schema = format!("{}{}", schema.day().replace('-', ""), schema.time().replace(':', ""));
    let root = company.choose("rails root", ["/srv/{}/current", "/var/www/{}/current", "/home/deploy/{}/current", "/app", "/opt/{}"]).replace("{}", company.service);
    let adapter = if story.uses_mysql() { "mysql2" } else { "postgresql" };
    let rows: String = [
        ("Rails version", rails), ("Ruby version", &format!("ruby {ruby} [x86_64-linux]")), ("RubyGems version", company.choose("gems", ["3.5.22", "3.4.19", "3.5.16"])),
        ("Application root", &root), ("Environment", "development"), ("Database adapter", adapter), ("Database schema version", &schema), (&token_name(company), &story.keys.bearer),
    ].iter().map(|(name, value)| format!("<tr><td class=\"name\">{name}</td><td class=\"value\">{value}</td></tr>")).collect();
    format!("<!DOCTYPE html>\n<html>\n<head>\n  <meta charset=\"utf-8\" />\n  <title>Ruby on Rails: Properties</title>\n</head>\n<body>\n<h2>Properties</h2>\n<table>{rows}</table>\n</body>\n</html>\n")
}
