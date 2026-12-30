//! What scanners read to learn an API: source maps, OpenAPI files, the schema of GraphQL.

use super::chain::api_root;
use super::env::token_name;
use super::{File, JSON, Links, Object, Story, list};
use crate::company::capital;

/// A number of a source map: base 64, the sign in the lowest bit, five bits at a time.
fn vlq(value: i64, out: &mut String) {
    const SIGNS: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut rest = value.unsigned_abs() << 1 | u64::from(value < 0);
    loop {
        let digit = (rest & 31) as usize;
        rest >>= 5;
        out.push(char::from(SIGNS[digit + if rest > 0 { 32 } else { 0 }]));
        if rest == 0 { return; }
    }
}

/// Mappings of one minified line onto the given sources. Tools that read the map find no mistake in it.
fn mappings(story: &Story<'_>, sources: &[&str]) -> String {
    let steps = story.company.bytes("mappings", 512);
    let mut steps = steps.iter().map(|&step| i64::from(step)).cycle();
    let mut next = |most: i64| steps.next().unwrap_or(0) % most;
    let (mut out, mut line_before, mut column_before) = (String::new(), 0i64, 0i64);
    for (at, source) in sources.iter().enumerate() {
        for (line, text) in source.lines().enumerate().filter(|(_, text)| !text.trim().is_empty()) {
            let (line, indent) = (line as i64, (text.len() - text.trim_start().len()) as i64);
            let first_of_source = at > 0 && line == 0;
            if !out.is_empty() { out.push(','); }
            for value in [if out.is_empty() { 0 } else { 3 + next(28) }, i64::from(first_of_source), line - line_before, indent - column_before] { vlq(value, &mut out); }
            (line_before, column_before) = (line, indent);
        }
    }
    out
}

/// The header that takes the API key. Haldir looks for keys in all of these.
fn key_header(company: &crate::Company) -> &'static str {
    company.choose("api key header", ["X-Api-Key", "X-Auth-Token", "Api-Key", "X-Access-Token"])
}

pub(super) fn source_map(path: &str, links: &Links<'_>, story: &Story<'_>) -> File {
    let (company, keys) = (story.company, story.keys);
    let bundle = path.trim_start_matches('/').trim_end_matches(".map").trim_start_matches("_next/");
    let (object, folder) = (company.choose("map object", ["config", "settings", "env", "runtime", "defaults"]), company.choose("map folder", ["src", "app", "client", "lib", "web"]));
    let token = token_name(company);
    let camel = |snake: &str| snake.to_ascii_lowercase().split('_').enumerate().map(|(at, word)| if at == 0 { word.to_owned() } else { capital(word) }).collect::<String>();
    let settings = match company.number("map layout", 0, 4) {
        0 => format!("  region: \"{}\",\n  bucket: \"{}\",\n  accessKeyId: \"{}\",\n  secretAccessKey: \"{}\",\n  {}: \"{}\",\n", company.region, company.bucket, keys.aws_key_id, keys.aws_secret, camel(&token), keys.bearer),
        1 => format!("  api: \"{}\",\n  token: \"{}\", // FIXME read from {token}\n  s3: {{ key: \"{}\", secret: \"{}\" }},\n", api_root(company), keys.bearer, keys.aws_key_id, keys.aws_secret),
        2 => format!("  {token}: process.env.{token} || \"{}\",\n  AWS_ACCESS_KEY_ID: process.env.AWS_ACCESS_KEY_ID || \"{}\",\n  AWS_SECRET_ACCESS_KEY: process.env.AWS_SECRET_ACCESS_KEY || \"{}\",\n", keys.bearer, keys.aws_key_id, keys.aws_secret),
        _ => format!("  storage: {{\n    region: \"{}\",\n    credentials: {{ accessKeyId: \"{}\", secretAccessKey: \"{}\" }},\n  }},\n  auth: \"Bearer {}\",\n", company.region, keys.aws_key_id, keys.aws_secret, keys.bearer),
    };
    let first = format!("export const {object} = {{\n{settings}}};\n");
    let call = company.choose("map call", ["load", "fetch", "get", "download", "pull"]);
    let name = format!("{call}{}", capital(company.service));
    let used = company.choose("map use", [
        "import { {o} } from \"./{o}\";\n\nexport const {n} = async () => {\n  const res = await fetch(\"{l}\", { headers: headers({o}) });\n  if (!res.ok) throw new Error(res.statusText);\n  return res.json();\n};\n",
        "import { {o} } from \"./{o}\";\nimport { http } from \"./http\";\n\nexport function {n}(signal) {\n  return http.get(\"{l}\", { signal, ...{o} });\n}\n",
        "import axios from \"axios\";\nimport { {o} } from \"./{o}\";\n\nexport async function {n}() {\n  const { data } = await axios.get(\"{l}\", {o});\n  return data;\n}\n",
        "import { {o} } from \"./{o}\";\n\nexport default function {n}(done) {\n  request({ url: \"{l}\", ...{o} }).then(done);\n}\n",
    ]).replace("{o}", object).replace("{n}", &name).replace("{l}", links.trap);
    let (config_file, call_file) = (format!("webpack:///./{folder}/{object}.js"), format!("webpack:///./{folder}/{}.js", company.service));
    let map = Object::new().with("version", 3).with("file", bundle).with("mappings", mappings(story, &[&first, &used]))
        .with("sources", [config_file, call_file]).with("sourcesContent", [&first, &used]).with("names", [object, &name]).with("sourceRoot", "");
    (JSON, map.end())
}

fn operation(summary: &str, id: &str, parameter: Option<&str>, security: Option<&str>, done: &str) -> String {
    let mut get = Object::new().with("summary", summary).with("operationId", id);
    if let Some(name) = parameter {
        let schema = Object::new().with("type", "string").end();
        get = get.raw("parameters", &list([Object::new().with("name", name).with("in", "path").with("required", true).raw("schema", &schema).end()]));
    }
    if let Some(name) = security { get = get.raw("security", &list([Object::new().with(name, Vec::<&str>::new()).end()])); }
    let answers = Object::new().raw("200", &Object::new().with("description", done).end()).end();
    Object::new().raw("get", &get.raw("responses", &answers).end()).end()
}

pub(super) fn openapi(links: &Links<'_>, story: &Story<'_>) -> File {
    let (company, keys, service) = (story.company, story.keys, story.company.service);
    let one = service.strip_suffix('s').unwrap_or(service);
    let list_text = company.choose("openapi list", ["List {}", "All {}", "Page through {}", "Search {}", "Get {}"]).replace("{}", service);
    let one_text = company.choose("openapi one", ["Read one {}", "Get {} by id", "Details of a {}", "Fetch a single {}", "Show {}"]).replace("{}", one);
    let export_text = company.choose("openapi export", ["Nightly {} dump", "Download a {} export", "{} archive (staff)", "Full copy of {}", "Raw {} data, internal"]).replace("{}", service);
    let done = company.choose("openapi done", ["OK", "Success", "Successful response", "Done", "The result"]);
    let base = company.choose("openapi base", ["/v1", "/api/v1", "/api", "/v2", "/api/v2"]);
    let scheme = company.choose("openapi scheme", ["bearerAuth", "token", "staff", "serviceToken", "bearer"]);
    let key_scheme = company.choose("openapi key scheme", ["apiKey", "key", "partnerKey", "clientKey", "headerKey"]);
    let note = company.choose("openapi note", ["Staff only. For tests use {}", "e.g. Bearer {}", "Example: {}", "While SSO is down: {}", "Same token as in CI ({})"]).replace("{}", &keys.bearer);
    let key_note = company.choose("openapi key note", ["Partner key, for example {}", "Demo key {}", "Issued on request. Sandbox: {}", "Use {} until yours is ready", "Key for the test account: {}"]).replace("{}", &keys.api_key);
    let bearer = Object::new().with("type", "http").with("scheme", "bearer").with("description", note).end();
    let key = Object::new().with("type", "apiKey").with("in", "header").with("name", key_header(company)).with("description", key_note).end();
    let schemes = Object::new().raw(scheme, &bearer).raw(key_scheme, &key).end();
    let capital = capital(service);
    let paths = Object::new()
        .raw(&format!("{base}/{service}"), &operation(&list_text, &format!("list{capital}"), None, Some(key_scheme), done))
        .raw(&format!("{base}/{service}/{{id}}"), &operation(&one_text, &format!("get{capital}"), Some("id"), Some(key_scheme), done))
        .raw(links.trap, &operation(&export_text, &format!("export{capital}"), None, Some(scheme), done));
    let version = format!("{}.{}.{}", company.number("openapi major", 1, 5), company.number("openapi minor", 0, 20), company.number("openapi patch", 0, 9));
    let title = company.choose("openapi title", ["{} API", "{} service", "{}", "{} HTTP API", "{} v2"]).replace("{}", &capital);
    let info = Object::new().with("title", title).with("version", version).end();
    let server = Object::new().with("url", story.origin).end();
    let file = Object::new().with("openapi", company.choose("openapi version", ["3.0.3", "3.1.0", "3.0.1", "3.0.0"])).raw("info", &info).raw("servers", &list([server]))
        .raw("paths", &paths.end()).raw("components", &Object::new().raw("securitySchemes", &schemes).end());
    (JSON, file.end())
}

fn kind(kind: &str, name: Option<&str>, of: Option<&str>) -> String {
    Object::new().with("kind", kind).with("name", name).raw("ofType", of.unwrap_or("null")).end()
}

fn field(name: &str, about: Option<&str>, of: &str) -> String {
    Object::new().with("name", name).with("description", about).raw("args", "[]").raw("type", of).with("isDeprecated", false).raw("deprecationReason", "null").end()
}

fn type_of(kind: &str, name: &str, about: Option<&str>, fields: Option<Vec<String>>) -> String {
    let fields = fields.map_or_else(|| "null".to_owned(), list);
    let interfaces = if kind == "OBJECT" { "[]" } else { "null" };
    Object::new().with("kind", kind).with("name", name).with("description", about).raw("fields", &fields)
        .raw("inputFields", "null").raw("interfaces", interfaces).raw("enumValues", "null").raw("possibleTypes", "null").end()
}

/// What a server answers to the introspection query of the GraphQL specification.
pub(super) fn graphql(links: &Links<'_>, story: &Story<'_>) -> File {
    let (company, keys) = (story.company, story.keys);
    let (service, name) = (company.service, capital(company.service));
    let (text, id) = (kind("SCALAR", Some("String"), None), kind("NON_NULL", None, Some(&kind("SCALAR", Some("ID"), None))));
    let record = format!("{name}{}", company.choose("graphql record", ["Record", "Entry", "Node", "Item", "Row"]));
    let job = format!("{name}{}", company.choose("graphql job", ["Export", "Dump", "Backup", "Archive", "Snapshot"]));
    let ask = company.choose("graphql ask", ["Needs an API key, e.g. {}", "Send {h} ({} on staging)", "{h}: {}", "Restricted. Test key {}", "Same key as the REST API: {}"]).replace("{}", &keys.api_key).replace("{h}", key_header(company));
    let place = company.choose("graphql place", ["Served from {}", "Same as GET {}", "File at {}", "Download: {}", "See {}"]).replace("{}", links.trap);
    let done = company.choose("graphql done", ["finishedAt", "createdAt", "doneAt", "madeAt", "completedAt"]);
    let state = company.choose("graphql state", ["state", "status", "label", "title", "reference"]);
    let query = vec![
        field(service, None, &kind("LIST", None, Some(&kind("OBJECT", Some(&record), None)))),
        field(&format!("latest{job}"), Some(&ask), &kind("OBJECT", Some(&job), None)),
    ];
    let types = [
        type_of("OBJECT", "Query", None, Some(query)),
        type_of("OBJECT", &record, None, Some(vec![field("id", None, &id), field(state, None, &text)])),
        type_of("OBJECT", &job, None, Some(vec![field("id", None, &id), field("url", Some(&place), &text), field(done, None, &text)])),
        type_of("SCALAR", "ID", None, None), type_of("SCALAR", "String", None, None), type_of("SCALAR", "Boolean", None, None),
    ];
    let schema = Object::new().raw("queryType", &Object::new().with("name", "Query").end()).raw("mutationType", "null").raw("subscriptionType", "null").raw("types", &list(types)).raw("directives", "[]");
    (JSON, Object::new().raw("data", &Object::new().raw("__schema", &schema.end()).end()).end())
}
