//! Pure Sans-IO Model Context Protocol (MCP) JSON-RPC 2.0 defender-facing protocol engine.
//!
//! Powers `haldir mcp` so Blue-Team AI SOC agents (Claude, Cursor, AiSOC, Vigil, Argus,
//! SecurityClaw, Open WebUI) can query Haldir telemetry read-only by default and execute
//! allowlist-checked, TTL-capped reversible containment actions when `--allow-actions` is set.

use ipnet::IpNet;
use serde_json::{Value, json};

use crate::actor::canonical_net;

/// Hard upper bound on a single JSON-RPC stdio message (256 KiB).
pub const MAX_MCP_DEFENDER_LINE_BYTES: usize = 256 * 1024;

/// MCP protocol version advertised during `initialize`.
pub const MCP_DEFENDER_PROTOCOL_VERSION: &str = "2025-03-26";

/// JSON-RPC 2.0 and Haldir MCP custom error codes.
pub const ERR_PARSE: i64 = -32700;
pub const ERR_INVALID_REQUEST: i64 = -32600;
pub const ERR_METHOD_NOT_FOUND: i64 = -32601;
pub const ERR_INVALID_PARAMS: i64 = -32602;
pub const ERR_WRITE_DISABLED: i64 = -32001;
pub const ERR_ALLOWLIST_BLOCKED: i64 = -32002;
pub const ERR_INTERNAL: i64 = -32603;

/// Access policy governing what a connected AI Blue-Team client is permitted to invoke.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct McpAccessPolicy {
    /// Read-only by default (`false`). Write tools are hidden and rejected unless `true`.
    pub allow_actions: bool,
    /// Hard upper bound on `ttl_secs` for `haldir_ban_cidr` (default 86,400s = 24h).
    pub max_ban_ttl_secs: u64,
}

impl Default for McpAccessPolicy {
    fn default() -> Self {
        Self { allow_actions: false, max_ban_ttl_secs: 86_400 }
    }
}

/// Validated incoming JSON-RPC 2.0 request frame.
#[derive(Debug, Clone)]
pub struct McpJsonRpcRequest {
    pub id: Option<Value>,
    pub method: String,
    pub params: Value,
}

/// Parses and validates a single bounded JSON-RPC 2.0 line for `haldir mcp`.
///
/// Never panics on untrusted or adversarial input. Returns a ready-to-serialize JSON-RPC error
/// `Value` when parsing or envelope validation fails.
pub fn parse_mcp_defender_request(raw: &[u8]) -> Result<McpJsonRpcRequest, Value> {
    if raw.len() > MAX_MCP_DEFENDER_LINE_BYTES {
        return Err(mcp_error_response(
            Value::Null,
            ERR_INVALID_REQUEST,
            "JSON-RPC frame exceeds 256 KiB bound",
        ));
    }
    let parsed: Value = serde_json::from_slice(raw)
        .map_err(|_| mcp_error_response(Value::Null, ERR_PARSE, "invalid JSON payload"))?;
    let Some(obj) = parsed.as_object() else {
        return Err(mcp_error_response(
            Value::Null,
            ERR_INVALID_REQUEST,
            "JSON-RPC request must be a JSON object",
        ));
    };
    let id = obj.get("id").cloned();
    if obj.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
        return Err(mcp_error_response(
            id.unwrap_or(Value::Null),
            ERR_INVALID_REQUEST,
            "missing or unsupported jsonrpc version (expected \"2.0\")",
        ));
    }
    let Some(method) = obj.get("method").and_then(Value::as_str).filter(|m| !m.is_empty()) else {
        return Err(mcp_error_response(
            id.unwrap_or(Value::Null),
            ERR_INVALID_REQUEST,
            "missing JSON-RPC method",
        ));
    };
    let params = obj.get("params").cloned().unwrap_or_else(|| json!({}));
    Ok(McpJsonRpcRequest { id, method: method.to_owned(), params })
}

/// Builds the MCP `initialize` result payload.
pub fn mcp_initialize_result(version: &str, policy: McpAccessPolicy) -> Value {
    json!({
        "protocolVersion": MCP_DEFENDER_PROTOCOL_VERSION,
        "capabilities": {
            "tools": { "listChanged": false },
            "resources": { "subscribe": false, "listChanged": false }
        },
        "serverInfo": {
            "name": "haldir-defender-mcp",
            "version": version,
        },
        "instructions": if policy.allow_actions {
            "Haldir Blue-Team MCP server (read + policy-gated reversible write actions enabled; allowlist_cidrs strictly enforced)."
        } else {
            "Haldir Blue-Team MCP server (read-only mode; restart with --allow-actions to permit reversible ban/unban actions)."
        }
    })
}

/// Returns `true` if `tool_name` mutates Haldir state and therefore requires `allow_actions`.
pub fn is_write_tool(tool_name: &str) -> bool {
    matches!(tool_name, "haldir_ban_cidr" | "haldir_unban" | "haldir_canary_generate")
}

/// Pure policy guard for `haldir_ban_cidr`: enforces `allow_actions`, rejects any CIDR overlapping
/// or containing an entry in `allowlist_cidrs` (canonicalizing IPv4-mapped IPv6), and bounds TTL.
pub fn validate_mcp_ban_cidr(
    raw_cidr: &str,
    ttl_secs: u64,
    allowlist: &[IpNet],
    policy: McpAccessPolicy,
) -> Result<IpNet, (i64, String)> {
    if !policy.allow_actions {
        return Err((ERR_WRITE_DISABLED, "write tools are disabled in read-only mode".to_owned()));
    }
    if ttl_secs == 0 || ttl_secs > policy.max_ban_ttl_secs {
        return Err((
            ERR_INVALID_PARAMS,
            format!("ttl_secs must be between 1 and {}", policy.max_ban_ttl_secs),
        ));
    }
    let parsed: IpNet = raw_cidr
        .trim()
        .parse()
        .map_err(|_| (ERR_INVALID_PARAMS, format!("invalid CIDR `{raw_cidr}`")))?;
    let canon = canonical_net(parsed).trunc();
    if crate::threat_intel::is_non_routable_safety_net(canon) {
        return Err((
            ERR_ALLOWLIST_BLOCKED,
            format!("CIDR `{canon}` covers loopback, link-local, or unspecified space and cannot be banned"),
        ));
    }
    let overlaps_allowlist = allowlist.iter().any(|raw| {
        let allowed = canonical_net(*raw).trunc();
        allowed.contains(&canon) || canon.contains(&allowed)
    });
    if overlaps_allowlist {
        return Err((
            ERR_ALLOWLIST_BLOCKED,
            format!("CIDR `{canon}` overlaps an entry in allowlist_cidrs and cannot be banned"),
        ));
    }
    Ok(canon)
}

/// Formats a successful JSON-RPC 2.0 response envelope.
pub fn mcp_ok_response(id: Value, result: Value) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "result": result })
}

/// Formats a JSON-RPC 2.0 error response envelope.
pub fn mcp_error_response(id: Value, code: i64, message: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": { "code": code, "message": message }
    })
}

/// Wraps a tool result text string into MCP `tools/call` content format.
pub fn mcp_tool_text_result(text: String) -> Value {
    json!({
        "content": [{ "type": "text", "text": text }],
        "isError": false
    })
}
