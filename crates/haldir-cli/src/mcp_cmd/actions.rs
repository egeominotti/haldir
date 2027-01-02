//! Policy-gated, allowlist-checked, reversible write tools for `haldir mcp --allow-actions`.

use std::path::Path;

use haldir_core::{
    ERR_INTERNAL, ERR_INVALID_PARAMS, ERR_METHOD_NOT_FOUND, HaldirConfig, McpAccessPolicy,
    mcp_tool_text_result, validate_mcp_ban_cidr,
};
use serde_json::{Value, json};

use crate::canary_cmd::generate_canary;
use crate::cli::CanaryKindArg;
use crate::ops_cidr::{ban_cidr_cmd, unban_target_cmd};
use crate::ops_cmd::config_with_resolved_database;

type ToolResult = Result<Value, (i64, String)>;

pub(super) fn execute_write_tool(
    cfg_path: &Path,
    cfg: &HaldirConfig,
    name: &str,
    args: &Value,
    policy: McpAccessPolicy,
) -> ToolResult {
    let text = match name {
        "haldir_ban_cidr" => tool_ban_cidr(cfg_path, cfg, args, policy)?,
        "haldir_unban" => tool_unban(cfg_path, cfg, args)?,
        "haldir_canary_generate" => tool_canary_generate(cfg_path, cfg, args)?,
        _ => return Err((ERR_METHOD_NOT_FOUND, format!("unknown write tool `{name}`"))),
    };
    Ok(mcp_tool_text_result(text))
}

fn tool_ban_cidr(
    cfg_path: &Path,
    cfg: &HaldirConfig,
    args: &Value,
    policy: McpAccessPolicy,
) -> Result<String, (i64, String)> {
    let raw_cidr = args.get("cidr").and_then(Value::as_str)
        .ok_or_else(|| (ERR_INVALID_PARAMS, "missing required string parameter `cidr`".to_owned()))?;
    let ttl_secs = args.get("ttl_secs").and_then(Value::as_u64)
        .ok_or_else(|| (ERR_INVALID_PARAMS, "missing required integer parameter `ttl_secs`".to_owned()))?;
    let canon = validate_mcp_ban_cidr(raw_cidr, ttl_secs, &cfg.allowlist_cidrs, policy)?;
    let entry = ban_cidr_cmd(cfg_path, cfg, canon, ttl_secs)
        .map_err(|err| (ERR_INTERNAL, err.to_string()))?;
    serde_json::to_string_pretty(&json!({
        "status": "banned",
        "reversible": true,
        "entry": entry,
    }))
    .map_err(|err| (ERR_INTERNAL, err.to_string()))
}

fn tool_unban(cfg_path: &Path, cfg: &HaldirConfig, args: &Value) -> Result<String, (i64, String)> {
    let raw = args.get("target").and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty())
        .ok_or_else(|| (ERR_INVALID_PARAMS, "missing required string parameter `target`".to_owned()))?;
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|err| (ERR_INTERNAL, format!("failed to build unban runtime: {err}")))?;
    let out = rt
        .block_on(unban_target_cmd(cfg_path, cfg, raw))
        .map_err(|err| (ERR_INVALID_PARAMS, err.to_string()))?;
    serde_json::to_string_pretty(&out).map_err(|err| (ERR_INTERNAL, err.to_string()))
}

fn tool_canary_generate(
    cfg_path: &Path,
    cfg: &HaldirConfig,
    args: &Value,
) -> Result<String, (i64, String)> {
    let kind_raw = args.get("kind").and_then(Value::as_str).unwrap_or("");
    let kind = match kind_raw {
        "route" => CanaryKindArg::Route,
        "aws-key" => CanaryKindArg::AwsKey,
        "bearer" => CanaryKindArg::Bearer,
        "api-key" => CanaryKindArg::ApiKey,
        "mcp-tool" => CanaryKindArg::McpTool,
        "semantic" => CanaryKindArg::Semantic,
        _ => return Err((ERR_INVALID_PARAMS, format!("unsupported canary kind `{kind_raw}`"))),
    };
    let resolved = config_with_resolved_database(cfg_path, cfg);
    let out = generate_canary(kind, &resolved, None).map_err(|err| (ERR_INTERNAL, err.to_string()))?;
    serde_json::to_string_pretty(&out).map_err(|err| (ERR_INTERNAL, err.to_string()))
}
