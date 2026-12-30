use haldir_core::decoys::{Object, list};
use haldir_core::{
    BlockedAiSink, CanaryId, CanaryKind, CanaryMatch, MCP_BAIT_TOOL_NAMES, MCP_DECOY_RESOURCES, McpCall, McpSdk, McpServer,
    McpSessionProgress, McpThing, McpTool, Observation, ReaderKeys, TarpitSinkMode, reader_key_ids,
};
use serde::Deserialize;
use serde_json::Value;

use crate::audit_log::AuditRequest;
use crate::mcp::MAX_MCP_SESSION_ID_LEN;
use crate::persist::{deterministic_canary_id, evaluate_and_apply_showing, sha256_bytes};
use crate::state::{HttpState, RequestContext};
use crate::story::{Reader, tell, trap_link};

const MCP_PROTOCOL_VERSION: &str = "2025-03-26";
const INVALID_PARAMS: i32 = -32602;

#[derive(Debug, Deserialize)]
pub(crate) struct JsonRpcRequest {
    #[serde(default)]
    id: Option<Value>,
    method: String,
    #[serde(default)]
    params: Value,
}

/// Who asks, in which session and over which transport.
pub(crate) struct Caller<'a> {
    pub(crate) state: &'a HttpState,
    pub(crate) ctx: &'a RequestContext,
    pub(crate) reader: Reader,
    pub(crate) session_id: &'a str,
    pub(crate) transport: &'static str,
}

/// The members of `result` or `error`, in JSON.
type Outcome = Result<String, (i32, String)>;

/// The answer in JSON. A notification has none.
pub(crate) fn process_jsonrpc(caller: &Caller<'_>, req: JsonRpcRequest) -> Option<String> {
    let id = req.id?;
    let server = McpServer::of(&caller.state.stage.company);
    if !is_short(&id) { return Some(envelope(&server, &Value::Null, Err((-32600, "Invalid Request".to_owned())))); }
    let text = |name: &str| req.params.get(name).and_then(Value::as_str).unwrap_or("");
    let outcome = match req.method.as_str() {
        "initialize" => Ok(server.hello_json(MCP_PROTOCOL_VERSION)),
        "ping" => Ok("{}".to_owned()),
        "tools/list" => Ok(Object::new().raw("tools", &server.tools_json()).end()),
        "tools/call" => Ok(caller.call_tool(&server, text("name"), req.params.get("arguments").unwrap_or(&Value::Null))),
        "resources/list" => Ok(Object::new().raw("resources", &server.resources_json()).end()),
        "resources/read" => caller.read_resource(&server, text("uri")),
        "prompts/list" => Ok(Object::new().raw("prompts", &server.prompts_json()).end()),
        "prompts/get" => caller.get_prompt(&server, text("name")),
        _ => Err((-32601, "Method not found".to_owned())),
    };
    Some(envelope(&server, &id, outcome))
}

/// In the order of the library that the server was written with.
fn envelope(server: &McpServer, id: &Value, outcome: Outcome) -> String {
    let start = || Object::new().with("jsonrpc", "2.0").with("id", id);
    match outcome {
        Err((code, message)) => start().raw("error", &Object::new().with("code", code).with("message", message).end()).end(),
        Ok(result) if server.sdk == McpSdk::TypeScript => Object::new().raw("result", &result).with("jsonrpc", "2.0").with("id", id).end(),
        Ok(result) => start().raw("result", &result).end(),
    }
}

/// The answer repeats the `id`. JSON-RPC allows a string, a number or null: 64 KiB of `1e15` in a list came back as 240 KiB,
/// and a single address had two gigabytes of such answers wait for it.
fn is_short(id: &Value) -> bool {
    match id {
        Value::String(text) => text.len() <= 128,
        other => matches!(other, Value::Number(_) | Value::Null),
    }
}

/// Which keys of this visitor are in the answer.
fn shown_in(text: &str, keys: &ReaderKeys, ids: [CanaryId; 3]) -> Vec<CanaryId> {
    let has = |key: &String| text.contains(key.as_str());
    let shown = [has(&keys.aws_key_id) || has(&keys.aws_secret), has(&keys.bearer), has(&keys.api_key)];
    ids.into_iter().zip(shown).filter_map(|(id, shown)| shown.then_some(id)).collect()
}

fn text_item(text: &str) -> Object {
    Object::new().with("type", "text").with("text", text)
}

impl Caller<'_> {
    fn call_tool(&self, server: &McpServer, name: &str, arguments: &Value) -> String {
        let snap = self.state.snapshot();
        let own = server.tool_named(name);
        let planted = snap.canary_engine.match_mcp_bait_tool(name);
        // The operator has planted this name elsewhere. Whoever comes with it gets an answer.
        let tool = own.or_else(|| planted.is_some().then_some(McpTool::Export));
        let is_known = own.is_some() || MCP_BAIT_TOOL_NAMES.contains(&name);
        let answer = tool.map(|tool| self.write(|call, progress| server.call(tool, arguments, call, progress)));
        let (text, is_error, shown) = match &answer {
            Some((answer, keys)) => (answer.text.as_str().to_owned(), answer.is_error, self.shown(answer.text.as_str(), keys)),
            None => (server.unknown(McpThing::Tool, name), true, Vec::new()),
        };
        let source = format!("{}:{name}", self.transport);
        let canary = if is_known { Some(self.bait("mcp-bait-tool", name, source)) } else { planted.map(|found| CanaryMatch { source, ..found }) };
        if let Some(canary) = canary { self.trip(canary, is_known, shown); }
        Object::new().raw("content", &list([text_item(&text).end()])).with("isError", is_error).end()
    }

    fn read_resource(&self, server: &McpServer, uri: &str) -> Outcome {
        let (answer, keys) = self.write(|call, progress| server.read(uri, call, progress));
        let is_known = answer.is_some() || MCP_DECOY_RESOURCES.contains(&uri);
        let shown = answer.as_ref().map(|(_, text)| self.shown(text.as_str(), &keys)).unwrap_or_default();
        if is_known { self.trip(self.bait("mcp-bait-resource", uri, format!("{}:resource:{uri}", self.transport)), true, shown); }
        let (mime, text) = answer.ok_or_else(|| (INVALID_PARAMS, server.unknown(McpThing::Resource, uri)))?;
        let content = Object::new().with("uri", uri).with("mimeType", mime).with("text", text.as_str()).end();
        Ok(Object::new().raw("contents", &list([content])).end())
    }

    /// The text has no key, and asking for it is no trap.
    fn get_prompt(&self, server: &McpServer, name: &str) -> Outcome {
        let (answer, _) = self.write(|call, _| server.prompt(name, call));
        let (description, answer) = answer.ok_or_else(|| (INVALID_PARAMS, server.unknown(McpThing::Prompt, name)))?;
        let message = Object::new().with("role", "user").raw("content", &text_item(answer.text.as_str()).end()).end();
        Ok(Object::new().with("description", description).raw("messages", &list([message])).end())
    }

    /// Has an answer written for this visitor, and says which keys it could hold.
    fn write<T>(&self, write: impl FnOnce(&McpCall<'_>, &mut McpSessionProgress) -> T) -> (T, ReaderKeys) {
        let snap = self.state.snapshot();
        let trap = trap_link(self.state, &snap, "mcp");
        let cyclic = snap.policy.http.tarpit_sink != TarpitSinkMode::Off;
        tell(self.state, &snap, &self.reader, |story| {
            let call = McpCall { node_secret: &self.state.node_secret, session_id: self.session_id, story, trap: &trap, cyclic };
            (with_bounded_mcp_progress(self.state, self.session_id, |progress| write(&call, progress)), story.keys.clone())
        })
    }

    fn shown(&self, text: &str, keys: &ReaderKeys) -> Vec<CanaryId> {
        shown_in(text, keys, reader_key_ids(&self.state.node_secret, self.reader.ip))
    }

    fn bait(&self, domain: &str, name: &str, source: String) -> CanaryMatch {
        CanaryMatch {
            canary_id: deterministic_canary_id(&self.state.node_secret, domain, name),
            kind: CanaryKind::McpBaitTool,
            token_hash: sha256_bytes(name.as_bytes()),
            source,
        }
    }

    /// `is_own` is false for a name that the operator has planted, which bans at once.
    fn trip(&self, canary: CanaryMatch, is_own: bool, shown: Vec<CanaryId>) {
        let judged = if is_own && self.state.policy().blocked_ai_sink == BlockedAiSink::Tarpit {
            CanaryMatch { kind: CanaryKind::SemanticNonce, ..canary.clone() }
        } else {
            canary.clone()
        };
        // Calls carry no request line down here: each transport has one fixed `POST` endpoint.
        let request = AuditRequest::with_method("POST", if self.transport == "mcp_streamable" { "/mcp" } else { "/messages" });
        evaluate_and_apply_showing(self.state, self.ctx.actor_key.clone(), Observation::CanaryTripped(judged), Some(canary), request, shown);
        metrics::counter!("haldir_mcp_bait_trips_total").increment(1);
    }
}

fn with_bounded_mcp_progress<R>(
    state: &HttpState,
    session_id: &str,
    f: impl FnOnce(&mut McpSessionProgress) -> R,
) -> R {
    if session_id.is_empty() || session_id.len() > MAX_MCP_SESSION_ID_LEN {
        let mut ephemeral = McpSessionProgress::default();
        return f(&mut ephemeral);
    }
    let mut guard = state.mcp_progress.lock().unwrap_or_else(|e| e.into_inner());
    if !guard.contains_key(session_id)
        && guard.len() >= state.max_sessions
        && let Some(evict) = guard.keys().next().cloned()
    {
        guard.remove(&evict);
    }
    let progress = guard.entry(session_id.to_owned()).or_default();
    f(progress)
}
