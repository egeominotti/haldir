//! Pages without end for a visitor who is trapped. Each page is the one that its link promised, and reads the same whenever it is
//! opened and whoever opens it; nothing is stored for that.

use serde::Serialize;

use crate::Company;
use crate::canonical::CanonicalPath;

use super::camouflage::{CamouflageProfile, camouflaged};
use super::templates::MazeTemplate;
use super::{PassiveOnlySanitizer, SafeDeceptionPayload};
use super::{ledger, types, wordpress};

/// Page that [`CognitiveTarpit::page`] shows.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TarpitResponse {
    pub content_type: &'static str,
    pub body: SafeDeceptionPayload,
    /// Where one can go from here.
    pub links: Vec<String>,
    /// Headers that the program which the page stands for sends with it.
    pub headers: Vec<(&'static str, String)>,
}

/// What a trapped visitor asked for.
pub(super) struct Asked<'a> {
    pub(super) path: &'a str,
    pub(super) query: &'a str,
    pub(super) json: bool,
    pub(super) now_ms: u64,
    pub(super) origin: &'a str,
}

impl Asked<'_> {
    /// The number that the query gives to one of `names`.
    pub(super) fn number(&self, names: &[&str]) -> Option<u64> {
        self.query.split('&').filter_map(|pair| pair.split_once('=')).find(|(name, _)| names.contains(name))?.1.parse().ok()
    }

    /// The path without the number at its end, and that number. Only of paths that may stand in a page.
    pub(super) fn place(&self) -> Option<(String, Option<u64>)> {
        let mut parts: Vec<&str> = self.path.split('/').filter(|part| !part.is_empty()).collect();
        let id = parts.last().and_then(|last| last.parse().ok());
        if id.is_some() { parts.pop(); }
        let clean = |part: &&str| part.len() <= 24 && part.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
        if !(1..=4).contains(&parts.len()) || !parts.iter().all(clean) { return None; }
        let place = format!("/{}", parts.join("/"));
        PassiveOnlySanitizer::sanitize(&format!("{place}/ {}", parts.join(" ")), "").is_ok().then_some((place, id))
    }
}

pub(super) struct Rendered {
    pub(super) content_type: &'static str,
    pub(super) body: String,
    pub(super) links: Vec<String>,
    pub(super) headers: Vec<(&'static str, String)>,
}

impl Rendered {
    pub(super) fn new(json: bool, body: String, links: Vec<String>) -> Self {
        Self { content_type: if json { "application/json" } else { "text/html; charset=utf-8" }, body, links, headers: Vec::new() }
    }
}

/// The maze of a node, without any language model.
#[derive(Debug, Clone)]
pub struct CognitiveTarpit {
    company: Company,
    allowed_origin: String,
    template: MazeTemplate,
    camouflage: Option<CamouflageProfile>,
}

impl CognitiveTarpit {
    /// The default maze of the node with this secret, on the site `allowed_origin`.
    pub fn new(node_secret: [u8; 32], allowed_origin: impl Into<String>) -> Self {
        Self::with_template(node_secret, allowed_origin, MazeTemplate::Enterprise)
    }

    pub fn with_template(node_secret: [u8; 32], allowed_origin: impl Into<String>, template: MazeTemplate) -> Self {
        Self::with_camouflage(node_secret, allowed_origin, template, None)
    }

    /// With a [`CamouflageProfile`] the pages look like those of the app, whatever the template.
    pub fn with_camouflage(
        node_secret: [u8; 32],
        allowed_origin: impl Into<String>,
        template: MazeTemplate,
        camouflage: Option<CamouflageProfile>,
    ) -> Self {
        Self { company: Company::of(&node_secret), allowed_origin: allowed_origin.into(), template, camouflage }
    }

    pub fn allowed_origin(&self) -> &str {
        &self.allowed_origin
    }

    pub const fn template(&self) -> MazeTemplate {
        self.template
    }

    pub fn camouflage(&self) -> Option<&CamouflageProfile> {
        self.camouflage.as_ref()
    }

    /// The page at `path?query`, as it is at `now_ms`.
    pub fn page(&self, path: &CanonicalPath, query: &str, accept_json: bool, now_ms: u64) -> TarpitResponse {
        self.page_on(&self.allowed_origin, path, query, accept_json, now_ms)
    }

    /// The same on the site `origin`, for a node that does not know its site before somebody asks for it.
    pub fn page_on(&self, origin: &str, path: &CanonicalPath, query: &str, accept_json: bool, now_ms: u64) -> TarpitResponse {
        let asked = Asked { path: path.as_str(), query, json: accept_json, now_ms, origin: origin.trim_end_matches('/') };
        let company = &self.company;
        let page = if let Some(asset) = asset(asked.path) {
            asset
        } else if let Some(profile) = &self.camouflage {
            camouflaged(profile, company, &asked)
        } else {
            match self.template {
                MazeTemplate::Enterprise => ledger::changes(company, &asked),
                MazeTemplate::Admin => ledger::rollouts(company, &asked),
                MazeTemplate::OpenApi => types::openapi(company, &asked),
                MazeTemplate::Graphql => types::graphql(company, &asked),
                MazeTemplate::Wordpress => wordpress::page(company, &asked),
            }
        };
        match PassiveOnlySanitizer::sanitize(&page.body, origin) {
            Ok(body) => TarpitResponse { content_type: page.content_type, body, links: page.links, headers: page.headers },
            Err(_) => {
                let empty = if accept_json { "{}" } else { "<!doctype html>\n" };
                let body = PassiveOnlySanitizer::sanitize(empty, "").unwrap_or_default();
                TarpitResponse { content_type: page.content_type, body, links: Vec::new(), headers: Vec::new() }
            }
        }
    }
}

/// A page where a browser expects a style sheet or a script would look odd.
fn asset(path: &str) -> Option<Rendered> {
    let (content_type, body) = match path.rsplit(['.', '/']).next()? {
        "css" => ("text/css; charset=utf-8", "body{margin:0}\n"),
        "js" => ("text/javascript; charset=utf-8", "\"use strict\";\n"),
        _ => return None,
    };
    Some(Rendered { content_type, body: body.to_owned(), links: Vec::new(), headers: Vec::new() })
}

pub(super) fn html_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            _ => out.push(ch),
        }
    }
    out
}
