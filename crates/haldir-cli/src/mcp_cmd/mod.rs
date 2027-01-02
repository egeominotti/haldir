//! Native Blue-Team Model Context Protocol (MCP) stdio server (`haldir mcp`).
//!
//! Exposes Haldir's SQLite WAL telemetry, correlated campaigns, MITRE ATT&CK/ATLAS summary,
//! STIX 2.1 bundle, dry-run WAF/trap tester, and (only with `--allow-actions`) allowlist-checked,
//! TTL-bounded reversible ban/unban & canary tools to Claude, Cursor, AiSOC, Vigil, and Argus.

mod actions;
mod handlers;

use std::io::{BufRead, Write};
use std::path::PathBuf;

use clap::Args;
use haldir_core::{
    ERR_INTERNAL, ERR_INVALID_PARAMS, ERR_METHOD_NOT_FOUND, ERR_WRITE_DISABLED,
    MAX_MCP_DEFENDER_LINE_BYTES, McpAccessPolicy, defender_resources_list, defender_tools_list,
    is_write_tool, mcp_error_response, mcp_initialize_result, mcp_ok_response,
    parse_mcp_defender_request,
};
use serde_json::{Value, json};

use crate::config_lookup::load_located_config;
use crate::error::CliError;

/// CLI arguments for `haldir mcp`.
#[derive(Debug, Clone, Args)]
pub struct McpArgs {
    /// Path to haldir.toml (default: `./haldir.toml`, then `/etc/haldir/haldir.toml`).
    #[arg(long)]
    pub config: Option<PathBuf>,
    /// Enable policy-gated reversible write tools (`haldir_ban_cidr`, `haldir_unban`, `haldir_canary_generate`).
    /// Disabled by default (read-only mode).
    #[arg(long, default_value_t = false)]
    pub allow_actions: bool,
    /// Hard upper bound on `ttl_secs` accepted by `haldir_ban_cidr` (default: 86400s = 24h).
    #[arg(long, default_value_t = 86_400)]
    pub max_ban_ttl_secs: u64,
}

/// Runtime options for [`run_mcp_stdio`].
#[derive(Debug, Clone)]
pub struct McpServerOptions {
    pub config_path: Option<PathBuf>,
    pub allow_actions: bool,
    pub max_ban_ttl_secs: u64,
}

impl From<McpArgs> for McpServerOptions {
    fn from(args: McpArgs) -> Self {
        Self {
            config_path: args.config,
            allow_actions: args.allow_actions,
            max_ban_ttl_secs: args.max_ban_ttl_secs.max(1),
        }
    }
}

/// Entrypoint wired to `haldir mcp` reading stdin and writing JSON-RPC 2.0 responses to stdout.
pub fn run_mcp_cli(args: McpArgs) -> Result<(), CliError> {
    let stdin = std::io::stdin();
    let stdout = std::io::stdout();
    run_mcp_stdio(stdin.lock(), stdout.lock(), &McpServerOptions::from(args))
}

/// Runs a complete JSON-RPC 2.0 MCP stdio loop over any buffered reader/writer (Zero-Mock testable).
pub fn run_mcp_stdio<R: BufRead, W: Write>(
    mut reader: R,
    mut writer: W,
    opts: &McpServerOptions,
) -> Result<(), CliError> {
    let policy = McpAccessPolicy {
        allow_actions: opts.allow_actions,
        max_ban_ttl_secs: opts.max_ban_ttl_secs.max(1),
    };
    let mut line = String::new();
    loop {
        line.clear();
        let n = read_bounded_line(&mut reader, &mut line, MAX_MCP_DEFENDER_LINE_BYTES + 16)?;
        if n == 0 {
            break;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let response = match parse_mcp_defender_request(trimmed.as_bytes()) {
            Err(err_resp) => Some(err_resp),
            Ok(req) => dispatch_mcp_request(req.id, &req.method, &req.params, opts, policy),
        };
        if let Some(resp) = response {
            let encoded = serde_json::to_string(&resp)?;
            writer
                .write_all(encoded.as_bytes())
                .and_then(|()| writer.write_all(b"\n"))
                .and_then(|()| writer.flush())
                .map_err(|err| CliError::Config(format!("failed writing MCP response: {err}")))?;
        }
    }
    Ok(())
}

fn read_bounded_line<R: BufRead>(
    reader: &mut R,
    buf: &mut String,
    cap: usize,
) -> Result<usize, CliError> {
    let mut raw = Vec::new();
    let mut total = 0usize;
    loop {
        let chunk = reader
            .fill_buf()
            .map_err(|err| CliError::Config(format!("failed reading MCP stdin: {err}")))?;
        if chunk.is_empty() {
            break;
        }
        if let Some(pos) = chunk.iter().position(|&b| b == b'\n') {
            let take = pos + 1;
            let room = cap.saturating_sub(raw.len());
            raw.extend_from_slice(&chunk[..take.min(room)]);
            reader.consume(take);
            total = total.saturating_add(take);
            break;
        }
        let len = chunk.len();
        let room = cap.saturating_sub(raw.len());
        raw.extend_from_slice(&chunk[..len.min(room)]);
        reader.consume(len);
        total = total.saturating_add(len);
    }
    *buf = String::from_utf8_lossy(&raw).into_owned();
    Ok(total)
}

fn dispatch_mcp_request(
    id: Option<Value>,
    method: &str,
    params: &Value,
    opts: &McpServerOptions,
    policy: McpAccessPolicy,
) -> Option<Value> {
    // JSON-RPC notifications (no `id`) receive no response per MCP spec.
    let id = id?;
    let resp = match method {
        "initialize" => mcp_ok_response(id, mcp_initialize_result(env!("CARGO_PKG_VERSION"), policy)),
        "ping" => mcp_ok_response(id, json!({})),
        "tools/list" => mcp_ok_response(id, defender_tools_list(policy)),
        "resources/list" => mcp_ok_response(id, defender_resources_list()),
        "resources/read" => dispatch_resource_read(id, params, opts),
        "tools/call" => dispatch_tool_call(id, params, opts, policy),
        _ => mcp_error_response(id, ERR_METHOD_NOT_FOUND, &format!("unsupported MCP method `{method}`")),
    };
    Some(resp)
}

fn dispatch_resource_read(id: Value, params: &Value, opts: &McpServerOptions) -> Value {
    let Some(uri) = params.get("uri").and_then(Value::as_str) else {
        return mcp_error_response(id, ERR_INVALID_PARAMS, "missing `uri` parameter");
    };
    let Ok((cfg_path, cfg)) = load_located_config(opts.config_path.as_deref()) else {
        return mcp_error_response(id, ERR_INTERNAL, "failed to load haldir.toml");
    };
    match handlers::read_resource(&cfg_path, &cfg, uri) {
        Ok(val) => mcp_ok_response(id, val),
        Err((code, msg)) => mcp_error_response(id, code, &msg),
    }
}

fn dispatch_tool_call(
    id: Value,
    params: &Value,
    opts: &McpServerOptions,
    policy: McpAccessPolicy,
) -> Value {
    let Some(name) = params.get("name").and_then(Value::as_str) else {
        return mcp_error_response(id, ERR_INVALID_PARAMS, "missing tool `name`");
    };
    let args = params.get("arguments").cloned().unwrap_or_else(|| json!({}));
    if is_write_tool(name) && !policy.allow_actions {
        return mcp_error_response(
            id,
            ERR_WRITE_DISABLED,
            "write tools are disabled in read-only mode; start `haldir mcp --allow-actions` to enable",
        );
    }
    let (cfg_path, cfg) = match load_located_config(opts.config_path.as_deref()) {
        Ok(pair) => pair,
        Err(err) => return mcp_error_response(id, ERR_INTERNAL, &format!("config error: {err}")),
    };
    let outcome = if is_write_tool(name) {
        actions::execute_write_tool(&cfg_path, &cfg, name, &args, policy)
    } else {
        handlers::execute_read_tool(&cfg_path, &cfg, name, &args)
    };
    match outcome {
        Ok(val) => mcp_ok_response(id, val),
        Err((code, msg)) => mcp_error_response(id, code, &msg),
    }
}
