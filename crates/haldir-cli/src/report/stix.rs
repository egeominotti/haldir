use std::fs;
use std::path::Path;

use haldir_core::{
    AuditRecord, EdlEntry, EnforcementAction, EnforcementCommand, HaldirConfig, StixBundleInput,
    render_stix_bundle,
};
use haldir_storage::SqliteStore;
use ipnet::IpNet;

use crate::config_lookup::locate_config;
use crate::error::CliError;

/// Opens `db_path`, reads active enforcements and bounded audit events, and renders a STIX 2.1 bundle.
pub(crate) fn render_stix2_for_db(
    db_path: &Path,
    explicit_config: Option<&Path>,
    now_ms: u64,
    limit: usize,
) -> Result<String, CliError> {
    let allowlist = locate_config(explicit_config)
        .ok()
        .and_then(|p| fs::read_to_string(p).ok())
        .and_then(|raw| HaldirConfig::from_toml(&raw).ok())
        .map(|cfg| cfg.allowlist_cidrs)
        .unwrap_or_default();
    let store = SqliteStore::open(db_path)?;
    let active_cmds = store.list_active_enforcements(now_ms, 100_000)?;
    let audits = store.list_audit_events(limit.min(50_000))?;
    let _ = store.close();
    Ok(render_stix2_from_records(
        &db_path.display().to_string(),
        now_ms,
        &active_cmds,
        &allowlist,
        &audits,
    ))
}

/// Renders a STIX 2.1 Bundle from active SQLite enforcement commands and audit events.
pub(crate) fn render_stix2_from_records(
    node_label: &str,
    now_ms: u64,
    active_cmds: &[EnforcementCommand],
    allowlist: &[IpNet],
    audit_events: &[AuditRecord],
) -> String {
    let entries: Vec<EdlEntry> = active_cmds
        .iter()
        .filter_map(|cmd| match &cmd.action {
            EnforcementAction::DropIp { ip, .. } => {
                Some(EdlEntry { net: IpNet::from(*ip), is_drop: true })
            }
            EnforcementAction::DropCidr { cidr, .. } => {
                Some(EdlEntry { net: *cidr, is_drop: true })
            }
            EnforcementAction::TarpitIp { actor, .. } => {
                actor.ip().map(|ip| EdlEntry { net: IpNet::from(ip), is_drop: false })
            }
            EnforcementAction::TarpitCidr { cidr, .. } => {
                Some(EdlEntry { net: *cidr, is_drop: false })
            }
            _ => None,
        })
        .collect();
    let (body, _, _) = render_stix_bundle(&StixBundleInput {
        node_label,
        now_ms,
        entries: &entries,
        allowlist,
        audit_events,
    });
    body
}
