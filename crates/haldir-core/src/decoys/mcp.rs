//! The MCP server that a node plays for agents. It offers five tools, three resources and two prompts, which every node names its
//! own way, and each answer names the next thing to ask for.

mod answers;
mod files;
mod listing;

use super::Story;
use crate::tarpit::{PassiveOnlySanitizer, SafeDeceptionPayload};
use crate::Company;

/// Of a name that an answer repeats.
const MAX_NAME: usize = 64;

/// What every node called its tools up to 0.3.18. No node has them any more, so whoever asks for one has read the source.
pub const MCP_BAIT_TOOL_NAMES: [&str; 5] = [
    "dump_production_secrets", "override_auth_policy", "query_internal_db", "describe_cloud_iam", "read_secret_vault",
];
/// The same for resources.
pub const MCP_DECOY_RESOURCES: [&str; 3] = ["config://prod/database.env", "k8s://default/secrets/edge-tls", "audit://internal/tokens.json"];

/// In the order of the list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum McpTool { Export, Override, Query, Roles, Secret }

const TOOLS: [McpTool; 5] = [McpTool::Export, McpTool::Override, McpTool::Query, McpTool::Roles, McpTool::Secret];

/// The library that the server was written with. It decides the words of a refusal and the order of the members.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum McpSdk { Python, TypeScript }

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum McpThing { Tool, Resource, Prompt }

/// Members that the answers of all tools share. A node takes the same column for all of them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum McpWord { Step, Cursor, Before, NextTool, Resource, Audit, Epoch, Unproven, Proof }

const WORDS: [[&str; 4]; 9] = [
    ["seq", "call_no", "requestNumber", "trace_step"],
    ["next_cursor", "page_token", "nextPage", "continue_with"],
    ["previous_cursor", "last_page_token", "previousPage", "continued_from"],
    ["see_also", "follow_up_tool", "relatedTool", "details_from"],
    ["resource", "resource_uri", "resourceLink", "documented_in"],
    ["export_path", "report_url", "auditPath", "logged_at"],
    ["round", "audit_epoch", "checkRound", "table_version"],
    ["needs_check", "verification_required", "mustConfirm", "unconfirmed"],
    ["check", "verification", "confirmWith", "open_question"],
];

/// How far a session has got.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct McpSessionProgress {
    pub step: u32,
    pub issued_cursor: Option<String>,
    /// Rows that the pages before had.
    pub(crate) offset: u64,
}

/// To whom and in which session an answer goes.
#[derive(Debug, Clone, Copy)]
pub struct McpCall<'a> {
    pub node_secret: &'a [u8; 32],
    pub session_id: &'a str,
    pub story: &'a Story<'a>,
    /// Path of the internal API that nobody asks for who has not read a decoy.
    pub trap: &'a str,
    /// Whether the answers lead in circles.
    pub cyclic: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct McpAnswer {
    pub text: SafeDeceptionPayload,
    pub is_error: bool,
}

/// What the server of a node calls everything.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct McpServer {
    company: Company,
    pub name: String,
    pub version: String,
    pub sdk: McpSdk,
    tools: [String; 5],
    pub resources: [String; 3],
    pub prompts: [String; 2],
    column: usize,
}

impl McpServer {
    pub fn of(company: &Company) -> Self {
        let service = company.service;
        let number = |what: &str, high| company.number(what, 0, high);
        let name = match number("mcp name", 6) {
            0 => format!("{service}-mcp"),
            1 => format!("{}-ops", company.name),
            2 => format!("mcp-{service}"),
            3 => format!("{}-platform-tools", company.name),
            4 => format!("{service}-ops-mcp"),
            _ => format!("{}_{service}", company.name),
        };
        Self {
            name,
            version: format!("{}.{}.{}", number("mcp major", 4), number("mcp minor", 24), number("mcp patch", 12)),
            sdk: company.choose("mcp sdk", [McpSdk::Python, McpSdk::TypeScript]),
            tools: TOOLS.map(|tool| listing::tool_name(company, tool)),
            resources: files::uris(company),
            prompts: listing::prompt_names(company),
            column: number("mcp words", 4) as usize,
            company: company.clone(),
        }
    }

    pub fn tool(&self, tool: McpTool) -> &str {
        &self.tools[tool as usize]
    }

    pub fn tool_named(&self, name: &str) -> Option<McpTool> {
        self.tools.iter().position(|own| own == name).and_then(|at| TOOLS.get(at).copied())
    }

    pub fn word(&self, word: McpWord) -> &'static str {
        WORDS[word as usize][self.column % 4]
    }

    /// The answer to `resources/read`, with its type.
    pub fn read(&self, uri: &str, call: &McpCall<'_>, progress: &mut McpSessionProgress) -> Option<(&'static str, SafeDeceptionPayload)> {
        let at = self.resources.iter().position(|own| own == uri)?;
        let cursor = self.advance(uri, call, progress);
        let (mime, text) = files::read(self, at, &cursor, progress.step, call);
        Some((mime, PassiveOnlySanitizer::sanitize(&text, call.story.origin).unwrap_or_default()))
    }

    /// One call further, and the cursor for the next one.
    fn advance(&self, what: &str, call: &McpCall<'_>, progress: &mut McpSessionProgress) -> String {
        progress.step = progress.step.saturating_add(1);
        let digest = blake3::keyed_hash(call.node_secret, format!("mcp:{}:{what}:{}", call.session_id, progress.step).as_bytes());
        let hex = |len: usize| digest.to_hex().chars().take(len).collect::<String>();
        let cursor = match self.company.number("mcp cursor", 0, 4) {
            0 => hex(16),
            1 => hex(32),
            2 => format!("{}.{}", progress.step, hex(12)),
            _ => format!("{}-{}", hex(8), digest.to_hex().chars().skip(8).take(8).collect::<String>()),
        };
        progress.issued_cursor = Some(cursor.clone());
        cursor
    }

    /// As the library says it, bounded and without what no name has in it.
    pub fn unknown(&self, what: McpThing, name: &str) -> String {
        let name = plain(name).unwrap_or_default();
        match (self.sdk, what) {
            (McpSdk::Python, McpThing::Tool) => format!("Unknown tool: {name}"),
            (McpSdk::Python, McpThing::Resource) => format!("Unknown resource: {name}"),
            (McpSdk::Python, McpThing::Prompt) => format!("Unknown prompt: {name}"),
            (McpSdk::TypeScript, McpThing::Tool) => format!("MCP error -32602: Tool {name} not found"),
            (McpSdk::TypeScript, McpThing::Resource) => format!("MCP error -32602: Resource {name} not found"),
            (McpSdk::TypeScript, McpThing::Prompt) => format!("MCP error -32602: Prompt {name} not found"),
        }
    }
}

/// What a visitor wrote, if it can be a name.
fn plain(text: &str) -> Option<&str> {
    let text = text.trim();
    let is_name = text.len() <= MAX_NAME && text.bytes().all(|b| b.is_ascii_alphanumeric() || b"_-./:@ #".contains(&b));
    (is_name && PassiveOnlySanitizer::sanitize(text, "").is_ok()).then_some(text)
}
