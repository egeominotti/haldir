//! Two mazes made of types that refer to each other: a description of an API in parts, and the documentation of a GraphQL schema.
//! The formats are the real ones, the types are invented.

use crate::Company;
use crate::decoys::{JSON, Object, list};

use super::look::{Look, link};
use super::maze::{Asked, Rendered};

struct Model {
    nouns: [&'static str; 8],
    parts: [&'static str; 5],
}

enum Kind { Scalar(&'static str), One(String), Many(String) }

struct Field { name: String, kind: Kind }

fn lower(name: &str) -> String {
    let mut letters = name.chars();
    letters.next().map(|first| first.to_ascii_lowercase()).into_iter().chain(letters).collect()
}

impl Model {
    fn of(company: &Company) -> Self {
        Self {
            nouns: company.choose("type nouns", [
                ["Order", "Customer", "Invoice", "Payment", "Refund", "Address", "Shipment", "Coupon"], ["Account", "Entry", "Journal", "Budget", "Currency", "Period", "Approval", "Vendor"],
                ["Product", "Variant", "Warehouse", "Stock", "Supplier", "Batch", "Label", "Price"], ["Contract", "Party", "Document", "Clause", "Signature", "Deadline", "Amount", "Branch"],
                ["Ticket", "Agent", "Queue", "Message", "Channel", "Rating", "Macro", "Team"], ["Booking", "Guest", "Room", "Rate", "Season", "Charge", "Voucher", "Partner"],
            ]),
            parts: company.choose("type parts", [["Line", "Rule", "Item", "Status", "Note"], ["Detail", "Option", "Event", "Group", "Limit"], ["Row", "Policy", "Audit", "Scope", "Tag"], ["Part", "Setting", "Change", "Source", "Link"], ["Info", "Type", "Record", "Reason", "Plan"]]),
        }
    }

    /// The type that a path ends with, if there is one of that name.
    fn named<'a>(&self, path: &'a str) -> Option<&'a str> {
        let name = path.rsplit('/').next()?.split('.').next()?;
        let mut rest = self.nouns.iter().find_map(|noun| name.strip_prefix(noun))?;
        for _ in 0..3 { rest = self.parts.iter().find_map(|part| rest.strip_prefix(part)).unwrap_or(rest); }
        rest.is_empty().then_some(name)
    }

    fn fields(&self, company: &Company, name: &str) -> Vec<Field> {
        let depth = name.bytes().filter(u8::is_ascii_uppercase).count();
        let number = |what: &str, high: usize| company.number(&format!("type {name} {what}"), 0, high as u64) as usize % high.max(1);
        let made = company.choose("type made", ["createdAt", "created", "insertedAt", "timestamp", "since"]);
        let plain = company.choose("type scalars", [
            [("label", "string"), ("active", "boolean"), ("position", "integer")], [("code", "string"), ("locked", "boolean"), ("weight", "number")], [("reference", "string"), ("draft", "boolean"), ("version", "integer")],
            [("comment", "string"), ("hidden", "boolean"), ("score", "number")], [("slug", "string"), ("enabled", "boolean"), ("priority", "integer")],
        ]);
        let scalar = |name: &str, kind| Field { name: name.to_owned(), kind: Kind::Scalar(kind) };
        let mut fields = vec![scalar("id", "integer"), scalar(made, "string"), scalar(plain[number("first", 3)].0, plain[number("first", 3)].1)];
        for at in 0..3 + number("links", 3) {
            let deeper = depth < 4 && at % 2 == 0;
            let (field, target) = if deeper {
                let part = self.parts[(number("part", 5) + at) % 5];
                (lower(part), format!("{name}{part}"))
            } else {
                let noun = self.nouns[(number("noun", 8) + at) % 8];
                (lower(noun), noun.to_owned())
            };
            if fields.iter().any(|f| f.name == field) || target == name { continue; }
            let many = number(&format!("many {at}"), 2) == 0;
            fields.push(Field { name: if many { format!("{field}s") } else { field }, kind: if many { Kind::Many(target) } else { Kind::One(target) } });
        }
        fields
    }
}

fn targets(fields: &[Field], path: impl Fn(&str) -> String) -> Vec<String> {
    let mut paths: Vec<String> = Vec::new();
    for field in fields {
        if let Kind::One(name) | Kind::Many(name) = &field.kind { let path = path(name); if !paths.contains(&path) { paths.push(path); } }
    }
    paths
}

/// Name and fields of a type as a page.
fn type_page(company: &Company, name: &str, fields: &[Field], words: [&str; 2], path: impl Fn(&str) -> String) -> String {
    let look = Look::of(company);
    let rows: Vec<Vec<String>> = fields.iter().map(|field| vec![field.name.clone(), match &field.kind {
        Kind::Scalar(kind) => (*kind).to_owned(),
        Kind::One(name) => link(&path(name), name),
        Kind::Many(name) => format!("[{}]", link(&path(name), name)),
    }]).collect();
    look.page(company, name, &look.table(&words, &rows))
}

fn words(company: &Company) -> [&'static str; 2] {
    company.choose("type words", [["Field", "Type"], ["Name", "Kind"], ["Property", "Schema"], ["Member", "Value"], ["Key", "Definition"]])
}

/// Files of an OpenAPI description, which may refer to other files.
pub(super) fn openapi(company: &Company, asked: &Asked<'_>) -> Rendered {
    let model = Model::of(company);
    let api = company.choose("api base", ["/api/v3", "/api/v2", "/api/v1", "/api", "/v1"]);
    let folder = company.choose("schema folder", ["schemas", "spec", "definitions", "models", "components"]);
    let file = |name: &str| format!("{api}/{folder}/{name}.json");
    let reference = |name: &str| Object::new().with("$ref", file(name)).end();
    if let Some(name) = asked.path.contains(folder).then(|| model.named(asked.path)).flatten() {
        let fields = model.fields(company, name);
        let links = targets(&fields, file);
        if !asked.json { return Rendered::new(false, type_page(company, name, &fields, words(company), file), links); }
        let mut properties = Object::new();
        for field in &fields {
            let schema = match &field.kind {
                Kind::Scalar(kind) => Object::new().with("type", kind).end(),
                Kind::One(name) => reference(name),
                Kind::Many(name) => Object::new().with("type", "array").raw("items", &reference(name)).end(),
            };
            properties = properties.raw(&field.name, &schema);
        }
        let schema = Object::new().with("title", name).with("type", "object").with("required", ["id"]).raw("properties", &properties.end());
        return Rendered::new(true, schema.end(), links);
    }
    let title = company.choose("api title", ["{} API", "{} Service", "{} HTTP API", "{} backend", "{} platform API"]).replace("{}", &company.title());
    let version = format!("{}.{}.{}", company.number("api major", 1, 6), company.number("api minor", 0, 30), company.number("api patch", 0, 10));
    let links: Vec<String> = model.nouns.iter().map(|noun| file(noun)).collect();
    let operation = |noun: &str| company.choose("operation names", ["list{}s", "get{}s", "{}Index", "all{}s", "find{}s"]).replace("{}", noun);
    let place = |noun: &str| format!("/{}s", noun.to_ascii_lowercase());
    if !asked.json {
        let look = Look::of(company);
        let rows: Vec<Vec<String>> = model.nouns.iter().map(|noun| vec!["GET".to_owned(), format!("{api}{}", place(noun)), operation(noun), link(&file(noun), noun)]).collect();
        let head = company.choose("api words", [["Method", "Path", "Operation", "Schema"], ["Verb", "Endpoint", "Name", "Model"], ["HTTP", "Route", "Handler", "Returns"], ["Request", "URL", "Id", "Answer"], ["Type", "Resource", "Call", "Object"]]);
        return Rendered::new(false, look.page(company, &format!("{title} {version}"), &look.table(&head, &rows)), links);
    }
    let mut paths = Object::new();
    for noun in model.nouns {
        let schema = Object::new().with("type", "array").raw("items", &reference(noun)).end();
        let content = Object::new().raw(JSON, &Object::new().raw("schema", &schema).end()).end();
        let answers = Object::new().raw("200", &Object::new().with("description", "OK").raw("content", &content).end()).end();
        let get = Object::new().with("operationId", operation(noun)).with("tags", [noun]).raw("responses", &answers).end();
        paths = paths.raw(&place(noun), &Object::new().raw("get", &get).end());
    }
    let info = Object::new().with("title", title).with("version", version).end();
    let text = Object::new().with("openapi", company.choose("api format", ["3.0.1", "3.0.3", "3.1.0", "3.0.2"])).raw("info", &info).raw("servers", &list([Object::new().with("url", api).end()])).raw("paths", &paths.end());
    Rendered::new(true, text.end(), links)
}

/// Pages about the types of a schema; in JSON what the server says about itself (section "Introspection" of the specification).
pub(super) fn graphql(company: &Company, asked: &Asked<'_>) -> Rendered {
    let model = Model::of(company);
    let folder = company.choose("graphql folder", ["docs", "types", "schema", "reference", "explorer"]);
    let page = |name: &str| format!("/graphql/{folder}/{name}");
    let about = |name: &str| Object::new().with("kind", "OBJECT").with("name", name).with("description", format!("[{name}]({})", page(name)));
    if let Some(name) = asked.path.starts_with("/graphql/").then(|| model.named(asked.path)).flatten() {
        let fields = model.fields(company, name);
        let links = targets(&fields, page);
        if !asked.json { return Rendered::new(false, type_page(company, name, &fields, words(company), page), links); }
        let of = |kind: &str, name: Option<&str>, of: &str| Object::new().with("kind", kind).with("name", name).raw("ofType", of).end();
        let fields = fields.iter().map(|field| {
            let (kind, note) = match &field.kind {
                Kind::Scalar(kind) => (of("SCALAR", Some(match *kind { "integer" => "Int", "number" => "Float", "boolean" => "Boolean", _ => "String" }), "null"), None),
                Kind::One(name) => (of("OBJECT", Some(name), "null"), Some(name)),
                Kind::Many(name) => (of("LIST", None, &of("OBJECT", Some(name), "null")), Some(name)),
            };
            Object::new().with("name", &field.name).with("description", note.map(|name| format!("[{name}]({})", page(name)))).raw("args", "[]").raw("type", &kind).with("isDeprecated", false).end()
        });
        let shown = about(name).raw("fields", &list(fields)).end();
        return Rendered::new(true, Object::new().raw("data", &Object::new().raw("__type", &shown).end()).end(), links);
    }
    let links = model.nouns.iter().map(|noun| page(noun)).collect();
    if !asked.json {
        let look = Look::of(company);
        let rows: Vec<Vec<String>> = model.nouns.iter().map(|noun| vec![format!("{}s", lower(noun)), format!("[{}]", link(&page(noun), noun))]).collect();
        let heading = company.choose("graphql title", ["Query", "Schema", "{} GraphQL", "{} graph", "Types of {}"]).replace("{}", &company.title());
        return Rendered::new(false, look.page(company, &heading, &look.table(&words(company), &rows)), links);
    }
    let query = Object::new().with("kind", "OBJECT").with("name", "Query").raw("description", "null").end();
    let types = list(std::iter::once(query).chain(model.nouns.iter().map(|noun| about(noun).end())));
    let schema = Object::new().raw("queryType", &Object::new().with("name", "Query").end()).raw("mutationType", "null").raw("types", &types).end();
    Rendered::new(true, Object::new().raw("data", &Object::new().raw("__schema", &schema).end()).end(), links)
}
