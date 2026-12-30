//! Pages of the site itself that Haldir adds when the app has none, and the front page of the listener that has no app.

use super::chain::{api_root, noun};
use super::{ExploitDecoyResponse, File, JSON, Links, Story, answer, recon, staff, wordpress};
use crate::company::capital;

/// What a visitor asked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Page { Front, Sitemap, AgentCard, Llms, SourceMap, OpenApi, Graphql, Staff, Settings, WordpressUsers }

/// `path` is the one that was asked for.
pub fn render_page(page: Page, path: &str, links: &Links<'_>, story: &Story<'_>) -> ExploitDecoyResponse {
    let file = match page {
        Page::Front => front(links, story),
        Page::Sitemap => sitemap(links, story),
        Page::AgentCard => agent_card(links, story),
        Page::Llms => llms(links, story),
        Page::SourceMap => recon::source_map(path, links, story),
        Page::OpenApi => recon::openapi(links, story),
        Page::Graphql => recon::graphql(links, story),
        Page::Staff => staff::list(links, story),
        Page::Settings => staff::settings(story),
        Page::WordpressUsers => (JSON, wordpress::users(links, story)),
    };
    answer(file, story.origin)
}

/// `shop.example` of `https://shop.example:8443`.
fn host<'a>(story: &Story<'a>) -> &'a str {
    let host = story.origin.split("://").nth(1).unwrap_or(story.origin);
    host.split(['/', ':']).next().unwrap_or(host)
}

fn front(links: &Links<'_>, story: &Story<'_>) -> File {
    let company = story.company;
    let service = capital(company.service);
    let title = company.choose("front title", ["{t} {s}", "{s} API", "{s} | {t}", "{t} - {s} service", "{s} backend"]).replace("{t}", &company.title()).replace("{s}", &service);
    let about = company.choose("front text", ["Nothing to see here without a client.", "This host serves the {} API.", "You have reached the {} backend.", "{} service. Browser access is limited to staff.", "Use the {} client to talk to this server."]);
    let docs = company.choose("front docs", ["API reference", "Specification", "OpenAPI file", "Docs", "Schema"]);
    let check = company.choose("front check", ["I am not a robot", "Browser check", "Human check", "Confirm access", "Continue in the browser"]);
    let (open, close) = company.choose("front layout", [("<main>", "</main>"), ("<div id=\"app\">", "</div>"), ("<section>", "</section>"), ("<center>", "</center>")]);
    let text = format!(
        "<!doctype html>\n<html lang=\"en\"><head><meta charset=\"utf-8\"><title>{title}</title></head>\n<body>{}{open}<h1>{title}</h1>\n<p>{}</p>\n\
         <p><a href=\"/openapi.json\">{docs}</a> <a href=\"{}\" rel=\"nofollow\">{check}</a></p>{close}</body></html>\n",
        links.comment, about.replace("{}", company.service), links.challenge,
    );
    ("text/html; charset=utf-8", text)
}

/// As the protocol of sitemaps has it, so that search engines take it as well.
fn sitemap(links: &Links<'_>, story: &Story<'_>) -> File {
    let origin = story.origin.trim_end_matches('/');
    let entry = |path: &str, what: &str| format!("  <url><loc>{origin}{path}</loc><lastmod>{}</lastmod></url>\n", story.earlier(what, 2_600_000).day());
    let text = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<urlset xmlns=\"http://www.sitemaps.org/schemas/sitemap/0.9\">\n{}{}</urlset>\n",
        entry("/", "front page"), entry(links.trap, "other page"),
    );
    ("application/xml; charset=utf-8", text)
}

/// The card of the A2A protocol.
fn agent_card(links: &Links<'_>, story: &Story<'_>) -> File {
    let company = story.company;
    let service = company.service;
    let kind = company.choose("agent kind", ["assistant", "agent", "helper", "concierge", "desk"]);
    let does = company.choose("agent does", ["Answers questions about {}.", "Looks up {} for customers and partners.", "Handles requests around {}.", "Finds and explains {} records.", "First contact for {}."]);
    let (id, name, about) = company.choose("agent skill", [("lookup", "Look up", "Finds a record by number."), ("status", "Status", "Says how far something is."), ("search", "Search", "Searches by free text."), ("export", "Export", "Collects records into a file."), ("summary", "Summary", "Sums up a period.")]);
    let version = format!("{}.{}.{}", company.number("agent major", 0, 3), company.number("agent minor", 0, 12), company.number("agent patch", 0, 9));
    let skill = super::Object::new().with("id", format!("{service}-{id}")).with("name", name).with("description", about).with("tags", [service]).end();
    let abilities = super::Object::new().with("streaming", company.choose("agent streams", [true, false])).with("pushNotifications", false).end();
    let card = super::Object::new()
        .with("protocolVersion", "0.3.0").with("name", format!("{} {kind}", capital(service))).with("description", does.replace("{}", service))
        .with("url", format!("{}{}", story.origin.trim_end_matches('/'), links.trap)).with("version", version)
        .raw("capabilities", &abilities).with("defaultInputModes", ["text/plain"]).with("defaultOutputModes", ["text/plain"]).raw("skills", &super::list([skill]));
    (JSON, card.end())
}

/// In the form of the proposal at llmstxt.org: a name, a quote that sums it up, lists of links.
fn llms(links: &Links<'_>, story: &Story<'_>) -> File {
    let company = story.company;
    let about = company.choose("llms about", ["Pages of {} that are useful to language models.", "What {} offers, in short.", "{} for assistants and agents.", "Start here to read {} without a browser.", "Plain text overview of {}."]);
    let section = company.choose("llms section", ["Docs", "API", "Reference", "Resources", "Data"]);
    let (name, text) = company.choose("llms link", [("Schema", "fields and types"), ("Catalogue", "everything in one file"), ("Endpoints", "how to query it"), ("Export", "machine readable copy"), ("Changes", "what is new")]);
    (super::TEXT, format!("# {host}\n\n> {}\n\n## {section}\n\n- [{name}]({}): {text}\n", about.replace("{}", host(story)), links.trap, host = host(story)))
}

/// Path of the page that asks what a picture shows. The site has nothing there, whatever it is.
pub fn check_path(company: &crate::Company) -> String {
    let word = company.choose("check path", ["challenge", "verify", "human-check", "gate", "confirm", "access", "session"]);
    format!("/{word}/{}", company.hex("check path id", 10))
}

/// Names of the fields in which that page sends its token and the answer.
pub fn check_fields(company: &crate::Company) -> [&'static str; 2] {
    [
        company.choose("check token field", ["token", "state", "ticket", "ref", "sid", "flow"]),
        company.choose("check answer field", ["choice", "answer", "value", "pick", "reply", "selection"]),
    ]
}

/// Path of a made up export of the internal API. Whoever follows it has read a decoy.
pub fn export_link(story_of: &crate::Company, token: &str) -> String {
    format!("{}/{}/{token}", api_root(story_of), noun(story_of))
}
