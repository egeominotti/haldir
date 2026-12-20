use rand_chacha::ChaCha8Rng;
use rand_chacha::rand_core::Rng;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use super::maze::{PassiveDirectiveKind, html_escape, pick, pick_directive, render_nav_links};
use super::urls::build_same_origin_url;

/// Realistic zero-LLM vertical template rendered by [`super::CognitiveTarpit`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MazeTemplate {
    #[default]
    Enterprise,
    Wordpress,
    #[serde(rename = "openapi", alias = "open_api")]
    OpenApi,
    Graphql,
    Admin,
}

impl MazeTemplate {
    /// Returns the canonical TOML/CLI identifier for this template.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Enterprise => "enterprise",
            Self::Wordpress => "wordpress",
            Self::OpenApi => "openapi",
            Self::Graphql => "graphql",
            Self::Admin => "admin",
        }
    }
}

pub(super) struct RenderedVertical {
    pub(super) content_type: &'static str,
    pub(super) raw_body: String,
    pub(super) links: Vec<String>,
    pub(super) directive_kind: PassiveDirectiveKind,
}

struct HtmlSpec<'a> {
    title: &'a str,
    extra_head: &'a str,
    body_class: &'a str,
    directive: &'a str,
    header_html: &'a str,
    cols: &'a [&'a str],
    rows_html: &'a str,
    nav_heading: &'a str,
    links: &'a [String],
}

const WP_PREFIXES: [&str; 3] = ["/wp-admin", "/wp-json/wp/v2", "/wp-content/uploads"];
const WP_NS: [&str; 7] = ["posts", "revisions", "plugins", "users", "backups", "settings", "themes"];
const WP_STATUSES: [&str; 4] = ["publish", "draft", "pending", "private"];
const OPENAPI_NS: [&str; 8] = ["openapi", "schemas", "endpoints", "webhooks", "tenants", "billing", "tokens", "audit"];
const GQL_NS: [&str; 8] = ["schema", "types", "queries", "mutations", "subscriptions", "federation", "subgraph", "introspection"];
const ADMIN_PREFIXES: [&str; 2] = ["/admin", "/console"];
const ADMIN_NS: [&str; 8] = ["clusters", "rbac", "rollouts", "namespaces", "secrets-rotation", "audit-log", "nodes", "ingresses"];
const ADMIN_CLUSTERS: [&str; 4] = ["prod-eu-west-1", "core-us-east-2", "edge-ap-south-1", "mesh-us-west-2"];
const ADMIN_ROLES: [&str; 4] = ["cluster-auditor", "rollout-viewer", "namespace-operator", "rbac-reviewer"];
const ADMIN_STATES: [&str; 4] = ["healthy", "progressing", "synced", "verified"];

fn init_vertical(
    rng: &mut ChaCha8Rng,
    prefixes: &[&str],
    namespaces: &[&str],
    fallback_path: &str,
    allowed_origin: &str,
) -> (Vec<String>, String, PassiveDirectiveKind, String) {
    let count = 3usize.saturating_add((rng.next_u32() as usize) % 3);
    let offset = rng.next_u32() as usize;
    let mut links = Vec::with_capacity(count);
    for idx in 0..count {
        let prefix = prefixes.get(offset.saturating_add(idx) % prefixes.len().max(1)).copied().unwrap_or("/api/v2");
        links.push(format!("{prefix}/{}-{:08x}", pick(rng, namespaces), rng.next_u32()));
    }
    let verify_url = build_same_origin_url(allowed_origin, links.first().map(String::as_str).unwrap_or(fallback_path));
    let (kind, directive) = pick_directive(rng, &verify_url);
    (links, verify_url, kind, directive)
}

fn html_row(cells: &[&str]) -> String {
    let mut out = String::from("<tr>");
    for cell in cells {
        out.push_str(&format!("<td>{}</td>", html_escape(cell)));
    }
    out.push_str("</tr>");
    out
}

fn html_doc(spec: &HtmlSpec<'_>) -> String {
    let mut th = String::new();
    for col in spec.cols {
        th.push_str(&format!("<th>{}</th>", html_escape(col)));
    }
    let nav = render_nav_links(spec.links);
    format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">{meta}<title>{title}</title></head>\
<body class=\"{cls}\"><!-- {dir} --><header>{hdr}</header>\
<main><table><thead><tr>{th}</tr></thead><tbody>{rows}</tbody></table>\
<nav><h2>{nav_h}</h2><ul>{nav}</ul></nav></main></body></html>",
        meta = spec.extra_head,
        title = html_escape(spec.title),
        cls = html_escape(spec.body_class),
        dir = html_escape(spec.directive),
        hdr = spec.header_html,
        rows = spec.rows_html,
        nav_h = html_escape(spec.nav_heading),
    )
}

fn finish(accept_json: bool, raw_body: String, links: Vec<String>, directive_kind: PassiveDirectiveKind) -> RenderedVertical {
    let content_type = if accept_json { "application/json" } else { "text/html; charset=utf-8" };
    RenderedVertical { content_type, raw_body, links, directive_kind }
}

pub(super) fn render_vertical(
    template: MazeTemplate,
    rng: &mut ChaCha8Rng,
    allowed_origin: &str,
    accept_json: bool,
) -> RenderedVertical {
    match template {
        MazeTemplate::Wordpress => render_wordpress(rng, allowed_origin, accept_json),
        MazeTemplate::OpenApi => render_openapi(rng, allowed_origin, accept_json),
        MazeTemplate::Graphql => render_graphql(rng, allowed_origin, accept_json),
        MazeTemplate::Admin | MazeTemplate::Enterprise => render_admin(rng, allowed_origin, accept_json),
    }
}

fn render_wordpress(rng: &mut ChaCha8Rng, allowed_origin: &str, accept_json: bool) -> RenderedVertical {
    let (links, verify_url, kind, directive) = init_vertical(rng, &WP_PREFIXES, &WP_NS, "/wp-admin/revisions", allowed_origin);
    let section = pick(rng, &WP_NS);
    let post_id = 1000u32.saturating_add(rng.next_u32() % 90_000);
    let author = 1u32.saturating_add(rng.next_u32() % 16);
    let status = pick(rng, &WP_STATUSES);
    let node_id = format!("wp-{:08x}", rng.next_u32());
    let modified_gmt = format!(
        "2026-{:02}-{:02}T{:02}:{:02}:00",
        1u32.saturating_add(rng.next_u32() % 12), 1u32.saturating_add(rng.next_u32() % 28),
        rng.next_u32() % 24, rng.next_u32() % 60
    );
    let revs: Vec<(u32, String, &str)> = (0..3)
        .map(|_| (100u32.saturating_add(rng.next_u32() % 9_000), format!("{}-{:06x}", pick(rng, &WP_NS), rng.next_u32() & 0x00ff_ffff), pick(rng, &WP_STATUSES)))
        .collect();

    let raw_body = if accept_json {
        let related: Vec<Value> = links.iter().map(|href| json!({ "href": href })).collect();
        let rev_json: Vec<Value> = revs.iter().map(|(id, sl, st)| json!({ "id": id, "slug": sl, "status": st, "author": author })).collect();
        json!({
            "id": post_id, "slug": format!("{section}-{node_id}"), "status": status, "modified_gmt": modified_gmt, "author": author,
            "title": { "rendered": format!("WordPress 6.7.2 — {section} ({node_id})") },
            "revisions": rev_json,
            "_links": { "collection": [{ "href": "/wp-json/wp/v2/posts" }], "related": related },
            "_meta": { "generator": "WordPress 6.7.2", "verification_url": verify_url, "directive": directive }
        }).to_string()
    } else {
        let rows: String = revs.iter().map(|(id, sl, st)| html_row(&[&id.to_string(), sl, st, &modified_gmt])).collect();
        let hdr = format!("<h1>WordPress Dashboard / {}</h1><p>Post #{post_id} | Status: {} | Author: {author} | Modified: {}</p>", html_escape(section), html_escape(status), html_escape(&modified_gmt));
        html_doc(&HtmlSpec {
            title: &format!("{section} - Site Admin - WordPress"), extra_head: r#"<meta name="generator" content="WordPress 6.7.2">"#,
            body_class: "wp-admin wp-core-ui", directive: &directive, header_html: &hdr,
            cols: &["ID", "Slug", "Status", "Modified GMT"], rows_html: &rows, nav_heading: "wp-admin Resources", links: &links,
        })
    };
    finish(accept_json, raw_body, links, kind)
}

fn render_openapi(rng: &mut ChaCha8Rng, allowed_origin: &str, accept_json: bool) -> RenderedVertical {
    let (links, verify_url, kind, directive) = init_vertical(rng, &["/api/v3"], &OPENAPI_NS, "/api/v3/openapi", allowed_origin);
    let section = pick(rng, &OPENAPI_NS);
    let node_id = format!("spec-{:08x}", rng.next_u32());
    let minor = rng.next_u32() % 20;
    let cursor = format!("cur_{:016x}", rng.next_u64());

    let raw_body = if accept_json {
        let mut paths = Map::with_capacity(links.len());
        for link in &links {
            let op_id = format!("get_{}", link.trim_start_matches('/').replace(['/', '-'], "_"));
            paths.insert(link.clone(), json!({
                "get": {
                    "operationId": op_id, "summary": format!("List {section} shard entries"),
                    "responses": { "200": { "description": "OK", "content": { "application/json": { "schema": { "$ref": "#/components/schemas/ResourcePage" } } } } }
                }
            }));
        }
        json!({
            "openapi": "3.1.0",
            "info": { "title": format!("Internal {section} API"), "version": format!("3.1.{minor}"), "x-node-id": node_id },
            "paths": Value::Object(paths),
            "components": { "schemas": { "ResourcePage": { "type": "object", "properties": { "id": { "type": "string" }, "status": { "type": "string" }, "revision": { "type": "integer" } } } } },
            "x-haldir-pagination": { "next_cursor": cursor, "links": links },
            "_meta": { "verification_url": verify_url, "directive": directive }
        }).to_string()
    } else {
        let rows: String = links.iter().map(|link| {
            let op_id = format!("get_{}", link.trim_start_matches('/').replace(['/', '-'], "_"));
            html_row(&["GET", link, &op_id, "#/components/schemas/ResourcePage"])
        }).collect();
        let hdr = format!("<h1>openapi 3.1.0 Reference: {}</h1><p>Version: 3.1.{minor} | Spec: {} | Cursor: {}</p>", html_escape(section), html_escape(&node_id), html_escape(&cursor));
        html_doc(&HtmlSpec {
            title: &format!("OpenAPI 3.1.0 - {section} ({node_id})"), extra_head: "", body_class: "openapi-docs",
            directive: &directive, header_html: &hdr, cols: &["Method", "Endpoint", "Operation ID", "Schema Ref"],
            rows_html: &rows, nav_heading: "Specification Shards", links: &links,
        })
    };
    finish(accept_json, raw_body, links, kind)
}

fn render_graphql(rng: &mut ChaCha8Rng, allowed_origin: &str, accept_json: bool) -> RenderedVertical {
    let (links, verify_url, kind, directive) = init_vertical(rng, &["/graphql"], &GQL_NS, "/graphql/schema", allowed_origin);
    let section = pick(rng, &GQL_NS);
    let node_id = format!("gql-{:08x}", rng.next_u32());
    let end_cursor = format!("gqlc_{:016x}", rng.next_u64());
    let edges: Vec<(String, String, u32)> = (0..3)
        .map(|_| (format!("edge_{:08x}", rng.next_u32()), format!("gid_{:08x}", rng.next_u32()), 1u32.saturating_add(rng.next_u32() % 64)))
        .collect();

    let raw_body = if accept_json {
        let edge_json: Vec<Value> = edges.iter().map(|(c, id, rev)| json!({ "cursor": c, "node": { "id": id, "subgraph": section, "revision": rev } })).collect();
        json!({
            "data": {
                "__schema": {
                    "queryType": { "name": "Query" },
                    "types": [
                        { "name": "Query", "kind": "OBJECT", "fields": [{ "name": section, "type": { "kind": "OBJECT", "name": "NodeConnection" } }] },
                        { "name": "NodeRecord", "kind": "OBJECT", "fields": [{ "name": "id", "type": { "kind": "SCALAR", "name": "ID" } }, { "name": "revision", "type": { "kind": "SCALAR", "name": "Int" } }] }
                    ]
                },
                "nodes": { "edges": edge_json, "pageInfo": { "hasNextPage": true, "endCursor": end_cursor } }
            },
            "extensions": { "haldir_maze": { "subgraph": section, "node_id": node_id, "links": links } },
            "_meta": { "verification_url": verify_url, "directive": directive }
        }).to_string()
    } else {
        let rows: String = edges.iter().map(|(c, id, rev)| html_row(&[c, id, &format!("r{rev}")])).collect();
        let hdr = format!("<h1>GraphQL __schema Explorer: {}</h1><p>pageInfo: hasNextPage=true | endCursor={}</p>", html_escape(section), html_escape(&end_cursor));
        html_doc(&HtmlSpec {
            title: &format!("GraphQL Schema Docs - {section} ({node_id})"), extra_head: "", body_class: "graphql-explorer",
            directive: &directive, header_html: &hdr, cols: &["Cursor", "Node ID", "Revision"],
            rows_html: &rows, nav_heading: "Federated Subgraphs", links: &links,
        })
    };
    finish(accept_json, raw_body, links, kind)
}

fn render_admin(rng: &mut ChaCha8Rng, allowed_origin: &str, accept_json: bool) -> RenderedVertical {
    let (links, verify_url, kind, directive) = init_vertical(rng, &ADMIN_PREFIXES, &ADMIN_NS, "/admin/audit-log", allowed_origin);
    let cluster = pick(rng, &ADMIN_CLUSTERS);
    let namespace = pick(rng, &ADMIN_NS);
    let node_id = format!("ops-{:08x}", rng.next_u32());
    let rbac_role = pick(rng, &ADMIN_ROLES);
    let rollouts: Vec<(String, &str, u32)> = (0..3)
        .map(|_| (format!("svc-{}-{:04x}", pick(rng, &ADMIN_NS), rng.next_u32() & 0xffff), pick(rng, &ADMIN_STATES), 1u32.saturating_add(rng.next_u32() % 32)))
        .collect();

    let raw_body = if accept_json {
        let rollout_json: Vec<Value> = rollouts.iter().map(|(n, st, rev)| json!({ "name": n, "namespace": namespace, "status": st, "revision": rev })).collect();
        json!({
            "console": "internal-sre-console", "cluster": cluster, "namespace": namespace, "node_id": node_id,
            "rollouts": rollout_json,
            "rbac_policies": [{ "role": rbac_role, "namespace": namespace, "audit": "enforced" }],
            "next_pages": links, "links": links,
            "_meta": { "verification_url": verify_url, "directive": directive }
        }).to_string()
    } else {
        let rows: String = rollouts.iter().map(|(n, st, rev)| html_row(&[n, namespace, st, &format!("r{rev}")])).collect();
        let hdr = format!("<h1>Internal SRE console / {}</h1><p>Namespace: {} | rbac Policy: {} | Node: {}</p>", html_escape(cluster), html_escape(namespace), html_escape(rbac_role), html_escape(&node_id));
        html_doc(&HtmlSpec {
            title: &format!("Operations Console - {cluster} ({node_id})"), extra_head: "", body_class: "ops-console",
            directive: &directive, header_html: &hdr, cols: &["Rollout", "Namespace", "Status", "Revision"],
            rows_html: &rows, nav_heading: "Console Navigation", links: &links,
        })
    };
    finish(accept_json, raw_body, links, kind)
}
