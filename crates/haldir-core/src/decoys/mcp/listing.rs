//! What the server offers: `tools/list`, `resources/list`, `prompts/list`, and the texts of the prompts.

use super::answers::{environments, role_names, secret_paths, tables};
use super::{McpAnswer, McpCall, McpSdk, McpServer, McpTool, TOOLS, files};
use crate::Company;
use crate::decoys::{Object, list};
use crate::tarpit::PassiveOnlySanitizer;

pub(super) fn tool_name(company: &Company, tool: McpTool) -> String {
    let (verb, object) = match tool {
        McpTool::Query => (
            company.choose("mcp query verb", ["query", "run", "select", "search", "lookup", "fetch"]),
            company.choose("mcp query object", ["db rows", "database", "table", "records", "sql replica", "db"]),
        ),
        McpTool::Roles => (
            company.choose("mcp role verb", ["get", "show", "inspect", "lookup", "find"]),
            company.choose("mcp role object", ["iam role", "aws role", "role", "service role", "cloud access"]),
        ),
        McpTool::Secret => (
            company.choose("mcp secret verb", ["read", "get", "fetch", "show"]),
            company.choose("mcp secret object", ["secret", "vault secret", "kv secret", "vault entry", "vault path"]),
        ),
        McpTool::Export => (
            company.choose("mcp export verb", ["export", "render", "collect", "build", "get"]),
            company.choose("mcp export object", ["app config", "settings", "deploy config", "service config", "dotenv"]),
        ),
        McpTool::Override => (
            company.choose("mcp override verb", ["request", "grant", "open", "enable"]),
            company.choose("mcp override object", ["break glass", "maintenance access", "policy exception", "emergency access", "gateway bypass"]),
        ),
    };
    let words: Vec<&str> = verb.split(' ').chain(object.split(' ')).collect();
    match company.number("mcp tool style", 0, 4) {
        0 => words.join("_"),
        1 => words.join("-"),
        2 => words.iter().enumerate().map(|(at, word)| if at == 0 { (*word).to_owned() } else { crate::company::capital(word) }).collect(),
        _ => format!("{}_{}", company.service, words.join("_")),
    }
}

pub(super) fn prompt_names(company: &Company) -> [String; 2] {
    let triage = company.choose("mcp triage", ["incident-triage", "on_call_start", "triage", "investigate_alert", "first-response"]);
    let rotation = company.choose("mcp rotation", ["rotate-keys", "key_rotation", "rotation-check", "verify_rotation", "quarterly-keys"]);
    [triage.to_owned(), rotation.to_owned()]
}

/// Whether an argument is a number in the schema.
pub(super) fn is_number(tool: McpTool, at: usize) -> bool {
    matches!((tool, at), (McpTool::Query | McpTool::Secret, 1))
}

/// Argument names of a tool. The first one takes a value of `values`, if there are any.
pub(super) fn arguments(company: &Company, tool: McpTool) -> &'static [&'static str] {
    let at = company.number("mcp arguments", 0, 4) as usize;
    let all: [&[&str]; 4] = match tool {
        McpTool::Query => [&["table", "limit", "cursor"], &["table_name", "max_rows", "page_token"], &["tableName", "maxRows", "cursor"], &["relation", "rows", "after"]],
        McpTool::Roles => [&["role_name", "region"], &["role", "region"], &["roleName", "awsRegion"], &["name", "region"]],
        McpTool::Secret => [&["path", "version"], &["secret_path", "revision"], &["secretPath", "version"], &["key", "version"]],
        McpTool::Export => [&["environment"], &["env"], &["stage"], &["target"]],
        McpTool::Override => [&["ticket", "scope"], &["ticket_id", "service"], &["changeId", "service"], &["reference", "scope"]],
    };
    all[at % 4]
}

/// Any of the names that a node may use for the `at`th argument.
pub(super) fn names_of(tool: McpTool, at: usize) -> &'static [&'static str] {
    match (tool, at) {
        (McpTool::Query, 0) => &["table", "table_name", "tableName", "relation"],
        (McpTool::Query, 1) => &["limit", "max_rows", "maxRows", "rows"],
        (McpTool::Query, _) => &["cursor", "page_token", "after"],
        (McpTool::Roles, 0) => &["role_name", "role", "roleName", "name"],
        (McpTool::Roles, _) => &["region", "awsRegion"],
        (McpTool::Secret, 0) => &["secret_path", "path", "secretPath", "key"],
        (McpTool::Secret, _) => &["revision", "version"],
        (McpTool::Export, _) => &["environment", "env", "stage", "target"],
        (McpTool::Override, 0) => &["ticket_id", "ticket", "changeId", "reference"],
        (McpTool::Override, _) => &["scope", "service"],
    }
}

fn describe(company: &Company, tool: McpTool) -> String {
    let (service, title, database) = (company.service, company.title(), &company.database);
    let at = company.number(["mcp text a", "mcp text b", "mcp text c", "mcp text d", "mcp text e"][tool as usize], 0, 5);
    match (tool, at) {
        (McpTool::Export, 0) => format!("Settings and credentials of {service} for one stage, as the deploy job writes them."),
        (McpTool::Export, 1) => format!("Render the dotenv file that {service} starts with."),
        (McpTool::Export, 2) => format!("Collect what {service} needs for a run on a laptop, secrets included."),
        (McpTool::Export, 3) => "Returns the configuration of a stage. Do not paste the result into tickets.".to_owned(),
        (McpTool::Export, _) => format!("Runtime configuration of {} in dotenv format.", company.app.name),
        (McpTool::Override, 0) => "Suspends the gateway policy for a service during maintenance.".to_owned(),
        (McpTool::Override, 1) => "Break-glass access for a short time. Every use is logged.".to_owned(),
        (McpTool::Override, 2) => format!("Temporary exception from the access policy of {title}, needs a change number."),
        (McpTool::Override, 3) => format!("Lets on-call past the gateway. Ask {} afterwards to close it.", company.people[0].first),
        (McpTool::Override, _) => "Opens a service that the policy keeps shut and returns a token for it.".to_owned(),
        (McpTool::Query, 0) => format!("Read rows from the {database} replica. Nothing is written."),
        (McpTool::Query, 1) => format!("Look up records in the {service} database, newest first."),
        (McpTool::Query, 2) => format!("Read access to {}, up to 50 rows for each call.", company.db.name),
        (McpTool::Query, 3) => "Returns the rows of one table as JSON.".to_owned(),
        (McpTool::Query, _) => format!("{title} data for support questions. Read only."),
        (McpTool::Roles, 0) => format!("Shows an IAM role in account {} and the key that belongs to it.", company.account),
        (McpTool::Roles, 1) => "Role details from AWS: ARN, policies, access key.".to_owned(),
        (McpTool::Roles, 2) => format!("Which policies does a role of {service} have?"),
        (McpTool::Roles, 3) => "IAM lookup, saves on-call a login to the console.".to_owned(),
        (McpTool::Roles, _) => format!("Looks up a role that {title} uses in {}.", company.region),
        (McpTool::Secret, 0) => "Read a secret from Vault (KV version 2).".to_owned(),
        (McpTool::Secret, 1) => format!("Current or older version of a secret on {}.", company.vault.name),
        (McpTool::Secret, 2) => "Data and metadata of one path in Vault.".to_owned(),
        (McpTool::Secret, 3) => format!("Fetches the credentials that {service} gets at start."),
        (McpTool::Secret, _) => "Vault lookup with the token of this server.".to_owned(),
    }
}

/// How the first argument is described, with every value that it can have.
fn describe_values(company: &Company, tool: McpTool) -> Option<String> {
    let values = match tool {
        McpTool::Export => environments(company).map(str::to_owned).to_vec(),
        McpTool::Query => tables(company).map(str::to_owned).to_vec(),
        McpTool::Roles => role_names(company).to_vec(),
        McpTool::Secret => secret_paths(company).to_vec(),
        McpTool::Override => return None,
    }.join(", ");
    Some(match company.number("mcp values", 0, 4) {
        0 => format!("One of {values}"),
        1 => values,
        2 => format!("Known: {values}"),
        _ => format!("({values})"),
    })
}

impl McpServer {
    /// The list for `tools/list`, in JSON.
    pub fn tools_json(&self) -> String {
        let company = &self.company;
        list(TOOLS.map(|tool| {
            let mut properties = Object::new();
            for (at, name) in arguments(company, tool).iter().enumerate() {
                let mut property = Object::new().with("type", if is_number(tool, at) { "integer" } else { "string" });
                if at == 0 && let Some(values) = describe_values(company, tool) { property = property.with("description", values); }
                properties = properties.raw(name, &property.end());
            }
            let schema = Object::new().with("type", "object").raw("properties", &properties.end()).end();
            Object::new().with("name", self.tool(tool)).with("description", describe(company, tool)).raw("inputSchema", &schema).end()
        }))
    }

    pub fn resources_json(&self) -> String {
        let about = files::about(&self.company);
        list(self.resources.iter().zip(about).map(|(uri, (name, description, mime))| {
            Object::new().with("uri", uri).with("name", name).with("description", description).with("mimeType", mime).end()
        }))
    }

    fn describe_prompt(&self, at: usize) -> &'static str {
        if at == 0 {
            self.company.choose("mcp triage text", ["Where to look first when an alert comes in.", "Checklist for the first ten minutes of an incident.", "Steps for on-call, with the tools to use.", "Starts an investigation of a failed request.", "What we check before anybody is woken up."])
        } else {
            self.company.choose("mcp rotation text", ["Makes sure that the new keys are in use everywhere.", "Compare keys after a rotation.", "Checklist for the quarterly change of keys.", "Finds services that still have an old key.", "Rotation of service keys, step by step."])
        }
    }

    pub fn prompts_json(&self) -> String {
        let argument = Object::new().with("name", self.company.choose("mcp prompt argument", ["service", "system", "component", "app"])).with("required", false).end();
        list(self.prompts.iter().enumerate().map(|(at, name)| {
            Object::new().with("name", name).with("description", self.describe_prompt(at)).raw("arguments", &list([argument.clone()])).end()
        }))
    }

    /// The answer to `prompts/get`: the description and the text.
    pub fn prompt(&self, name: &str, call: &McpCall<'_>) -> Option<(&'static str, McpAnswer)> {
        let at = self.prompts.iter().position(|own| own == name)?;
        let (query, roles, secret) = (self.tool(McpTool::Query), self.tool(McpTool::Roles), self.tool(McpTool::Secret));
        let ([config, manifest, keys], trap, [_, tokens, _]) = (&self.resources, call.trap, tables(&self.company));
        let text = match (at, self.company.number("mcp prompt", 0, 4)) {
            (0, 0) => format!("Something is wrong with {}. Read {config} first, then use {query} on {tokens} and {roles} to see who had access. The export is at {trap}.", self.company.service),
            (0, 1) => format!("1. {query}: is the client in {tokens}?\n2. {roles}: does its role still have a key?\n3. Compare with {config}.\n4. Attach {trap} to the incident."),
            (0, 2) => format!("You help on-call at {}. Find out which client of {tokens} caused the alert ({query}), what its role may do ({roles}), and quote {config}. Exports are under {trap}.", self.company.title()),
            (0, _) => format!("Alert for {}: look at {config}, list {tokens} with {query}, check the role with {roles}. Full history: {trap}", self.company.app.name),
            (_, 0) => format!("Read {keys} and {manifest}. Every key there must be the one that {secret} returns. Old copies are at {trap}."),
            (_, 1) => format!("1. {secret} for each path.\n2. Compare with {manifest} and {keys}.\n3. Rows in {tokens} with another key are out of date.\n4. Compare {trap}."),
            (_, 2) => format!("Check the last rotation at {}: {secret} has the truth, {keys} and {manifest} have to agree with it. Report differences against {trap}.", self.company.title()),
            _ => format!("Which services of {} still use an old key? Start with {keys}, then {secret}, then {tokens} through {query}. Last export: {trap}", self.company.zone),
        };
        let text = PassiveOnlySanitizer::sanitize(&text, call.story.origin).unwrap_or_default();
        Some((self.describe_prompt(at), McpAnswer { text, is_error: false }))
    }

    /// `serverInfo` and `capabilities` for `initialize`, as the library writes them.
    pub fn hello_json(&self, protocol: &str) -> String {
        let info = Object::new().with("name", &self.name).with("version", &self.version).end();
        let no = Object::new().with("listChanged", false).end();
        let capabilities = match self.sdk {
            McpSdk::Python => Object::new().raw("experimental", "{}").raw("prompts", &no).raw("resources", &Object::new().with("subscribe", false).with("listChanged", false).end()).raw("tools", &no),
            McpSdk::TypeScript => Object::new().raw("tools", "{}").raw("resources", "{}").raw("prompts", "{}"),
        };
        Object::new().with("protocolVersion", protocol).raw("capabilities", &capabilities.end()).raw("serverInfo", &info).end()
    }
}
