//! Read-only Blue-Team MCP tool & resource handlers backed directly by Haldir's SQLite WAL.

use std::net::IpAddr;
use std::path::Path;

use haldir_core::{
    ERR_INTERNAL, ERR_INVALID_PARAMS, ERR_METHOD_NOT_FOUND, HaldirConfig, classify_audit_mitre,
    mcp_tool_text_result,
};
use haldir_storage::SqliteStore;
use serde_json::{Value, json};

use crate::canary_cmd::list_canaries;
use crate::check_cmd::run_check_dry_run_full;
use crate::cli::ReportFormatArg;
use crate::ops_cmd::{config_with_resolved_database, resolve_sqlite_path_for_config};
use crate::ops_format::command_to_ban_entry;
use crate::report::{ReportOptions, build_forensic_report, stix::render_stix2_from_records};
use crate::runtime_wiring::now_unix_ms;

type ToolResult = Result<Value, (i64, String)>;

pub(super) fn read_resource(cfg_path: &Path, cfg: &HaldirConfig, uri: &str) -> ToolResult {
    match uri {
        "haldir://status" => {
            let text = tool_status_text(cfg_path, cfg)?;
            Ok(json!({ "contents": [{ "uri": uri, "mimeType": "application/json", "text": text }] }))
        }
        "haldir://stix-bundle" => {
            let text = tool_stix_text(cfg_path, cfg, 500)?;
            Ok(json!({ "contents": [{ "uri": uri, "mimeType": "application/stix+json;version=2.1", "text": text }] }))
        }
        _ => Err((ERR_INVALID_PARAMS, format!("unknown MCP resource `{uri}`"))),
    }
}

pub(super) fn execute_read_tool(
    cfg_path: &Path,
    cfg: &HaldirConfig,
    name: &str,
    args: &Value,
) -> ToolResult {
    let text = match name {
        "haldir_status" => tool_status_text(cfg_path, cfg)?,
        "haldir_list_bans" => {
            let limit = args.get("limit").and_then(Value::as_u64).unwrap_or(200).clamp(1, 5000) as usize;
            tool_list_bans(cfg_path, cfg, limit)?
        }
        "haldir_explain_ip" => {
            let ip = args.get("ip").and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty())
                .ok_or_else(|| (ERR_INVALID_PARAMS, "missing required string parameter `ip`".to_owned()))?;
            let since_hours = args.get("since_hours").and_then(Value::as_u64).unwrap_or(0);
            tool_explain_ip(cfg_path, cfg, ip, since_hours)?
        }
        "haldir_search_audit" => tool_search_audit(cfg_path, cfg, args)?,
        "haldir_list_campaigns" => {
            let since_hours = args.get("since_hours").and_then(Value::as_u64).unwrap_or(0);
            let limit = args.get("limit").and_then(Value::as_u64).unwrap_or(5000).clamp(1, 10_000) as usize;
            tool_list_campaigns(cfg_path, cfg, since_hours, limit)?
        }
        "haldir_mitre_summary" => {
            let since_hours = args.get("since_hours").and_then(Value::as_u64).unwrap_or(0);
            tool_mitre_summary(cfg_path, cfg, since_hours)?
        }
        "haldir_list_canaries" => {
            let resolved = config_with_resolved_database(cfg_path, cfg);
            let rows = list_canaries(&resolved).map_err(internal_err)?;
            serde_json::to_string_pretty(&rows).map_err(internal_err)?
        }
        "haldir_check_request" => tool_check_request(cfg_path, cfg, args)?,
        "haldir_export_stix" => {
            let limit = args.get("limit").and_then(Value::as_u64).unwrap_or(500).clamp(1, 5000) as usize;
            tool_stix_text(cfg_path, cfg, limit)?
        }
        _ => return Err((ERR_METHOD_NOT_FOUND, format!("unknown MCP tool `{name}`"))),
    };
    Ok(mcp_tool_text_result(text))
}

fn open_db(cfg_path: &Path, cfg: &HaldirConfig) -> Result<SqliteStore, (i64, String)> {
    let db_path = resolve_sqlite_path_for_config(cfg_path, cfg);
    if !db_path.is_file() {
        return Err((ERR_INTERNAL, format!("SQLite database not found at `{}`", db_path.display())));
    }
    SqliteStore::open(&db_path).map_err(internal_err)
}

fn tool_status_text(cfg_path: &Path, cfg: &HaldirConfig) -> Result<String, (i64, String)> {
    let store = open_db(cfg_path, cfg)?;
    let now_ms = now_unix_ms();
    let counts = store.count_rows().map_err(internal_err)?;
    let active = store.list_active_enforcements(now_ms, 10_000).map_err(internal_err)?;
    let _ = store.close();
    let out = json!({
        "version": env!("CARGO_PKG_VERSION"),
        "mode": format!("{:?}", cfg.mode),
        "shadow_mode": cfg.shadow_mode,
        "waf_enabled": cfg.waf.enabled,
        "sentinel_enabled": cfg.sentinel.enabled,
        "beacon_enabled": cfg.http.beacon.enabled,
        "active_enforcements": active.len(),
        "audit_events": counts.audit_events,
        "canaries_active": counts.canaries_active,
        "outbox_pending": counts.outbox_pending,
        "outbox_delivered": counts.outbox_delivered,
        "outbox_dead_letter": counts.outbox_dead_letter,
    });
    serde_json::to_string_pretty(&out).map_err(internal_err)
}

fn tool_list_bans(cfg_path: &Path, cfg: &HaldirConfig, limit: usize) -> Result<String, (i64, String)> {
    let store = open_db(cfg_path, cfg)?;
    let now_ms = now_unix_ms();
    let active = store.list_active_enforcements(now_ms, limit).map_err(internal_err)?;
    let _ = store.close();
    let entries: Vec<_> = active.iter().map(command_to_ban_entry).collect();
    serde_json::to_string_pretty(&json!({ "count": entries.len(), "bans": entries })).map_err(internal_err)
}

fn tool_explain_ip(cfg_path: &Path, cfg: &HaldirConfig, ip: &str, since_hours: u64) -> Result<String, (i64, String)> {
    let store = open_db(cfg_path, cfg)?;
    let db_label = resolve_sqlite_path_for_config(cfg_path, cfg).display().to_string();
    let opts = ReportOptions {
        config_path: Some(cfg_path.to_path_buf()),
        sqlite_path: None,
        actor_filter: Some(ip.to_owned()),
        format: ReportFormatArg::Json,
        since_hours,
        limit: 5_000,
        output: None,
    };
    let report = build_forensic_report(&store, &db_label, &opts, now_unix_ms()).map_err(internal_err)?;
    let _ = store.close();
    serde_json::to_string_pretty(&report).map_err(internal_err)
}

fn tool_search_audit(cfg_path: &Path, cfg: &HaldirConfig, args: &Value) -> Result<String, (i64, String)> {
    let limit = args.get("limit").and_then(Value::as_u64).unwrap_or(100).clamp(1, 500) as usize;
    let actor_q = args.get("actor").and_then(Value::as_str).map(str::to_ascii_lowercase);
    let reason_q = args.get("reason_contains").and_then(Value::as_str).map(str::to_ascii_lowercase);
    let mitre_q = args.get("mitre_id").and_then(Value::as_str).map(str::to_ascii_uppercase);
    let store = open_db(cfg_path, cfg)?;
    let events = store.list_audit_events(limit.saturating_mul(4).min(5_000)).map_err(internal_err)?;
    let _ = store.close();

    let mut matched = Vec::new();
    for ev in events.into_iter().rev() {
        if let Some(ref a) = actor_q {
            let actor_s = ev.actor.ip().map(|ip| ip.to_string()).unwrap_or_default().to_ascii_lowercase();
            if !actor_s.contains(a) {
                continue;
            }
        }
        if let Some(ref r) = reason_q
            && !ev.reason.to_ascii_lowercase().contains(r)
        {
            continue;
        }
        let mitre = classify_audit_mitre(&ev);
        if let Some(ref mid) = mitre_q
            && !mitre.iter().any(|m| m.id.to_ascii_uppercase().contains(mid))
        {
            continue;
        }
        matched.push(json!({ "event": ev, "mitre": mitre }));
        if matched.len() >= limit {
            break;
        }
    }
    serde_json::to_string_pretty(&json!({ "count": matched.len(), "events": matched })).map_err(internal_err)
}

fn tool_list_campaigns(cfg_path: &Path, cfg: &HaldirConfig, since_hours: u64, limit: usize) -> Result<String, (i64, String)> {
    let store = open_db(cfg_path, cfg)?;
    let db_label = resolve_sqlite_path_for_config(cfg_path, cfg).display().to_string();
    let opts = ReportOptions {
        config_path: Some(cfg_path.to_path_buf()),
        sqlite_path: None,
        actor_filter: None,
        format: ReportFormatArg::Json,
        since_hours,
        limit,
        output: None,
    };
    let report = build_forensic_report(&store, &db_label, &opts, now_unix_ms()).map_err(internal_err)?;
    let _ = store.close();
    serde_json::to_string_pretty(&json!({
        "count": report.coordinated_campaigns.len(),
        "campaigns": report.coordinated_campaigns,
    }))
    .map_err(internal_err)
}

fn tool_mitre_summary(cfg_path: &Path, cfg: &HaldirConfig, since_hours: u64) -> Result<String, (i64, String)> {
    let store = open_db(cfg_path, cfg)?;
    let db_label = resolve_sqlite_path_for_config(cfg_path, cfg).display().to_string();
    let opts = ReportOptions {
        config_path: Some(cfg_path.to_path_buf()),
        sqlite_path: None,
        actor_filter: None,
        format: ReportFormatArg::Json,
        since_hours,
        limit: 5_000,
        output: None,
    };
    let report = build_forensic_report(&store, &db_label, &opts, now_unix_ms()).map_err(internal_err)?;
    let _ = store.close();
    serde_json::to_string_pretty(&json!({
        "count": report.mitre_coverage.len(),
        "techniques": report.mitre_coverage,
    }))
    .map_err(internal_err)
}

fn tool_check_request(cfg_path: &Path, cfg: &HaldirConfig, args: &Value) -> Result<String, (i64, String)> {
    let uri = args.get("uri").and_then(Value::as_str)
        .ok_or_else(|| (ERR_INVALID_PARAMS, "missing required string parameter `uri`".to_owned()))?;
    let method = args.get("method").and_then(Value::as_str).unwrap_or("GET");
    let headers: Vec<String> = args.get("headers").and_then(Value::as_array)
        .map(|arr| arr.iter().filter_map(|v| v.as_str().map(str::to_owned)).collect())
        .unwrap_or_default();
    let body = args.get("body").and_then(Value::as_str).map(str::as_bytes);
    let ip: Option<IpAddr> = match args.get("ip").and_then(Value::as_str) {
        Some(raw) if !raw.trim().is_empty() => Some(
            raw.trim().parse().map_err(|_| (ERR_INVALID_PARAMS, format!("invalid `ip` `{raw}`")))?,
        ),
        _ => None,
    };
    let out = run_check_dry_run_full(cfg_path, cfg, method, uri, &headers, body, None, ip).map_err(internal_err)?;
    serde_json::to_string_pretty(&out).map_err(internal_err)
}

fn tool_stix_text(cfg_path: &Path, cfg: &HaldirConfig, limit: usize) -> Result<String, (i64, String)> {
    let store = open_db(cfg_path, cfg)?;
    let now_ms = now_unix_ms();
    let active = store.list_active_enforcements(now_ms, limit).map_err(internal_err)?;
    let audits = store.list_audit_events(limit).map_err(internal_err)?;
    let _ = store.close();
    Ok(render_stix2_from_records("haldir", now_ms, &active, &cfg.allowlist_cidrs, &audits))
}

fn internal_err<E: std::fmt::Display>(err: E) -> (i64, String) {
    (ERR_INTERNAL, err.to_string())
}
