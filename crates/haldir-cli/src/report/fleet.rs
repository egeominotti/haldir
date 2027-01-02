use std::collections::HashSet;
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use haldir_core::{AuditRecord, HaldirConfig};
use haldir_storage::SqliteStore;

use crate::cli::ReportFormatArg;
use crate::config_lookup::load_located_config;
use crate::error::CliError;
use crate::ops_cmd::config_with_resolved_database;
use crate::peer_anti_entropy::build_peer_mesh_client_for_config;
use crate::report::{ReportOptions, build_forensic_report_with_extra_audits, render_json, render_markdown};
use crate::secrets::load_secrets_for_config;

/// Generates a fleet-wide forensic report merging local SQLite WAL audit events with
/// authenticated `GET /_haldir/ingest/peer-audit` streams from all reachable mesh peers so
/// cross-server stolen canary hops (e.g. `node-A -> node-B`) correlate as `CRITICAL` campaigns.
/// Peers that did not answer are named on stderr and in the source line of the report.
pub async fn run_fleet_report(opts: ReportOptions) -> Result<String, CliError> {
    let (cfg_path, cfg) = load_located_config(opts.config_path.as_deref())?;
    let db_path = resolve_db_for_fleet(opts.sqlite_path.as_deref(), &cfg_path, &cfg);
    if !db_path.is_file() {
        return Err(CliError::Config(format!(
            "SQLite database not found at `{}`; run `haldir init` or pass `--sqlite-path`",
            db_path.display()
        )));
    }

    let mut remote_events: Vec<AuditRecord> = Vec::new();
    let (mut peers_included, mut skipped_total, mut missing) = (0usize, 0usize, Vec::new());
    if !cfg.enforce.peer_urls.is_empty() {
        let secrets = load_secrets_for_config(&config_with_resolved_database(&cfg_path, &cfg))?;
        if let Some(client) = build_peer_mesh_client_for_config(&cfg, &secrets)? {
            for peer_url in client.peer_urls() {
                match client.fetch_audit(&peer_url).await {
                    Ok(resp) => {
                        peers_included += 1;
                        if resp.skipped_events > 0 {
                            skipped_total += resp.skipped_events;
                            let _ = writeln!(
                                std::io::stderr(),
                                "warning: skipped {} newer-schema audit record(s) from mesh peer {}",
                                resp.skipped_events,
                                resp.origin_node_id
                            );
                        }
                        let tag = format!("[peer:{}] ", resp.origin_node_id);
                        for mut ev in resp.events {
                            if !ev.reason.starts_with("[peer:") {
                                ev.reason = format!("{tag}{}", ev.reason);
                            }
                            remote_events.push(ev);
                        }
                    }
                    Err(err) => {
                        // Not a log event: only the daemon has a log.
                        let _ = writeln!(std::io::stderr(), "warning: mesh peer {peer_url} is missing from this report: {err}");
                        missing.push(peer_url);
                    }
                }
            }
        }
    }

    let store = SqliteStore::open(&db_path)?;
    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
    let absent = if missing.is_empty() {
        String::new()
    } else {
        format!(", {} of {} did not answer: {}", missing.len(), missing.len() + peers_included, missing.join(", "))
    };
    let skipped = if skipped_total == 0 {
        String::new()
    } else {
        format!(", {skipped_total} newer-schema event(s) skipped")
    };
    let label = format!("{} (+{peers_included} mesh peer(s){absent}{skipped})", db_path.display());
    let deduped_remote = dedup_remote_audits(remote_events);
    let report = build_forensic_report_with_extra_audits(
        &store,
        &label,
        &opts,
        now_ms,
        deduped_remote.clone(),
    );
    let _ = store.close();
    let report = report?;

    let rendered = match opts.format {
        ReportFormatArg::Markdown => render_markdown(&report),
        ReportFormatArg::Json => render_json(&report)?,
        ReportFormatArg::Stix2 => {
            let store = SqliteStore::open(&db_path)?;
            let active_cmds = store.list_active_enforcements(now_ms, 100_000)?;
            let mut audits = store.list_audit_events(opts.limit)?;
            let _ = store.close();
            audits.extend(deduped_remote);
            super::stix::render_stix2_from_records(&label, now_ms, &active_cmds, &cfg.allowlist_cidrs, &audits)
        }
    };
    if let Some(out_path) = opts.output.as_deref() {
        if let Some(parent) = out_path.parent().filter(|p| !p.as_os_str().is_empty()) {
            fs::create_dir_all(parent).map_err(|err| CliError::io(parent, err))?;
        }
        fs::write(out_path, &rendered).map_err(|err| CliError::io(out_path, err))?;
    }
    Ok(rendered)
}

fn resolve_db_for_fleet(explicit_sqlite: Option<&Path>, cfg_path: &Path, cfg: &HaldirConfig) -> PathBuf {
    if let Some(p) = explicit_sqlite {
        return p.to_path_buf();
    }
    let p = PathBuf::from(&cfg.storage.sqlite_path);
    if p.is_absolute() {
        p
    } else {
        cfg_path
            .parent()
            .filter(|d| !d.as_os_str().is_empty())
            .unwrap_or(Path::new("."))
            .join(p)
    }
}

fn dedup_remote_audits(events: Vec<AuditRecord>) -> Vec<AuditRecord> {
    let mut seen = HashSet::with_capacity(events.len());
    let mut out = Vec::with_capacity(events.len());
    for ev in events {
        let key = (
            ev.timestamp_ms,
            ev.actor.clone(),
            ev.decision.clone(),
            ev.reason.clone(),
            ev.canary_id,
        );
        if seen.insert(key) {
            out.push(ev);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use haldir_core::{ActorClass, ActorKey, ContainmentState};

    use super::*;

    #[test]
    fn only_exact_copies_of_a_peer_event_are_dropped() {
        let event = |last: u8| AuditRecord {
            timestamp_ms: 1_800_000_000_000,
            actor: ActorKey::Ip([198, 51, 100, last].into()),
            actor_class: ActorClass::Scanner,
            containment: ContainmentState::Blocked,
            offense_count: 1,
            canary_id: None,
            canary_kind: None,
            action: None,
            decision: "deny_blocked".to_owned(),
            shadow_mode: false,
            reason: "[peer:a1b2] hard_canary_tripped".to_owned(),
        };
        let kept = dedup_remote_audits(vec![event(1), event(2), event(1)]);
        assert_eq!(kept, [event(1), event(2)], "two hosts of one scan are two attackers");
    }
}
