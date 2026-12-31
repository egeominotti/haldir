mod events;
pub mod fleet;
pub mod render;

use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use haldir_core::{
    ActorClass, ActorKey, AuditRecord, CanaryId, CanaryKind, ContainmentState, CoordinatedCampaign,
    EnforcementAction, EnforcementCommand, HaldirConfig, canonical_ip, correlate_linked_records,
};
use haldir_storage::SqliteStore;
use serde::Serialize;

use crate::cli::ReportFormatArg;
use crate::config_lookup::locate_config;
use crate::error::CliError;

pub use render::{render_json, render_markdown};
use render::{actor_class_label, canary_kind_label, containment_label, encode_hex, format_active_action, format_actor, format_canary_ref, format_utc_iso8601};

const MS_PER_HOUR: u64 = 3_600_000;

/// Options controlling forensic timeline aggregation and report rendering.
#[derive(Debug, Clone)]
pub struct ReportOptions {
    pub config_path: Option<PathBuf>,
    pub sqlite_path: Option<PathBuf>,
    pub actor_filter: Option<String>,
    pub format: ReportFormatArg,
    pub since_hours: u64,
    pub limit: usize,
    pub output: Option<PathBuf>,
}

/// Top-level forensic report with executive ROI summary and per-attacker kill chains.
#[derive(Debug, Clone, Serialize)]
pub struct ForensicReport {
    pub generated_at_ms: u64,
    pub sqlite_path: String,
    pub window_hours: u64,
    pub actor_filter: Option<String>,
    pub summary: ReportSummary,
    pub coordinated_campaigns: Vec<CoordinatedCampaign>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub passed_keys: Vec<crate::planted_keys::HandOver>,
    pub timelines: Vec<ActorTimeline>,
}

/// Aggregated perimeter ROI and storage health counters for SOC/CISO reporting.
#[derive(Debug, Clone, Serialize)]
pub struct ReportSummary {
    pub total_events: usize,
    pub unique_actors: usize,
    pub ai_agents_trapped: usize,
    pub scanners_contained: usize,
    pub human_attackers_contained: usize,
    pub tarpit_requests_absorbed: usize,
    pub credentials_revoked: usize,
    pub waf_bridge_events: usize,
    pub exploit_trap_events: usize,
    pub active_enforcements: usize,
    pub canaries_active: u64,
    pub canaries_revoked: u64,
    pub outbox_pending: u64,
    pub outbox_delivered: u64,
    pub outbox_dead_letter: u64,
    pub defender_llm_calls: u64,
    pub shadow_events: usize,
    pub coordinated_campaigns: usize,
    /// Saved events missing here because this version cannot read them.
    pub unreadable_events: usize,
    /// Set if the report does not reach back to the start of its window: events before this time are left out.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub complete_since_ms: Option<u64>,
}

/// Chronological kill-chain summary for a single tracked actor.
#[derive(Debug, Clone, Serialize)]
pub struct ActorTimeline {
    pub actor: String,
    pub actor_class: String,
    pub highest_containment: String,
    pub first_seen_ms: u64,
    pub last_seen_ms: u64,
    pub duration_secs: u64,
    pub event_count: usize,
    pub tarpit_steps: usize,
    pub max_offense_count: u32,
    pub canaries_tripped: Vec<String>,
    pub active_actions: Vec<String>,
    pub steps: Vec<TimelineStep>,
}

/// Single chronological audit event within an actor timeline.
#[derive(Debug, Clone, Serialize)]
pub struct TimelineStep {
    pub timestamp_ms: u64,
    pub timestamp_utc: String,
    pub decision: String,
    pub containment: String,
    pub canary_kind: Option<String>,
    pub reason: String,
    pub shadow_mode: bool,
}

struct ActorBucket {
    label: String,
    class: ActorClass,
    highest_containment: ContainmentState,
    max_offense_count: u32,
    tarpit_steps: usize,
    canary_ids: HashSet<CanaryId>,
    canaries_tripped: BTreeSet<String>,
    raw_steps: Vec<(u64, usize, AuditRecord)>,
}

/// Resolves the SQLite database, builds the forensic report, renders Markdown or JSON,
/// and writes to `opts.output` when set (always returning the rendered report string).
pub fn run_report(opts: ReportOptions) -> Result<String, CliError> {
    let db_path = resolve_sqlite_path(opts.sqlite_path.as_deref(), opts.config_path.as_deref())?;
    if !db_path.is_file() {
        return Err(CliError::Config(format!("SQLite database not found at `{}`; run `haldir init` or pass `--sqlite-path`", db_path.display())));
    }
    let store = SqliteStore::open(&db_path)?;
    let now_ms = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
    let report = build_forensic_report(&store, &db_path.display().to_string(), &opts, now_ms);
    let _ = store.close();
    let report = report?;
    let rendered = match opts.format { ReportFormatArg::Markdown => render_markdown(&report), ReportFormatArg::Json => render_json(&report)? };
    if let Some(out_path) = opts.output.as_deref() {
        if let Some(parent) = out_path.parent().filter(|p| !p.as_os_str().is_empty()) {
            fs::create_dir_all(parent).map_err(|err| CliError::io(parent, err))?;
        }
        fs::write(out_path, &rendered).map_err(|err| CliError::io(out_path, err))?;
    }
    Ok(rendered)
}

/// Aggregates bounded SQLite audit events, counts, and active enforcements into a report.
pub fn build_forensic_report(store: &SqliteStore, sqlite_label: &str, opts: &ReportOptions, now_ms: u64) -> Result<ForensicReport, CliError> {
    build_forensic_report_with_extra_audits(store, sqlite_label, opts, now_ms, Vec::new())
}

/// Aggregates local SQLite audit events plus optional federated peer audit records into a report.
pub fn build_forensic_report_with_extra_audits(
    store: &SqliteStore, sqlite_label: &str, opts: &ReportOptions, now_ms: u64, extra_audits: Vec<AuditRecord>,
) -> Result<ForensicReport, CliError> {
    let counts = store.count_rows()?;
    let active_cmds = store.list_active_enforcements(now_ms, 100_000)?;
    let cutoff_ms = (opts.since_hours > 0).then(|| now_ms.saturating_sub(opts.since_hours.saturating_mul(MS_PER_HOUR)));
    let actor_filter = opts.actor_filter.as_deref().map(str::trim).filter(|s| !s.is_empty()).map(str::to_owned);
    let filter_lower = actor_filter.as_deref().map(str::to_ascii_lowercase);
    let matches = |ev: &AuditRecord| {
        !cutoff_ms.is_some_and(|c| ev.timestamp_ms < c)
            && !filter_lower.as_ref().is_some_and(|f| {
                !format_actor(&canonical_actor(&ev.actor)).to_ascii_lowercase().contains(f)
            })
    };
    let is_filtered = cutoff_ms.is_some() || filter_lower.is_some();
    let saved = events::read_matching(store, counts.audit_events, opts.limit, cutoff_ms, is_filtered, matches)?;
    let (mut raw_audits, unreadable_events) = (saved.events, saved.unreadable);
    let all_uses = crate::planted_keys::merge_uses(saved.uses, crate::planted_keys::uses(extra_audits.iter()));
    raw_audits.extend(extra_audits.into_iter().filter(matches));
    let passed_keys = events::passed_keys(store, &all_uses, cutoff_ms, filter_lower.as_deref())?;
    let links: Vec<_> = passed_keys.iter().map(|one| (one.taken_by, one.used_by)).collect();
    let coordinated_campaigns = correlate_linked_records(&raw_audits, &links);
    let (mut total_events, mut shadow_events, mut waf_bridge_events, mut exploit_trap_events) = (0, 0, 0, 0);
    let (mut revoked_ids, mut revoked_untagged, mut buckets) = (HashSet::<CanaryId>::new(), 0usize, HashMap::<ActorKey, ActorBucket>::new());

    for (seq, ev) in raw_audits.into_iter().enumerate() {
        let key = canonical_actor(&ev.actor);
        let label = format_actor(&key);
        let (r_low, d_low) = (ev.reason.to_ascii_lowercase(), ev.decision.to_ascii_lowercase());
        total_events += 1;
        shadow_events += usize::from(ev.shadow_mode);
        waf_bridge_events += usize::from(r_low.contains("waf_alert") || r_low.contains("waf_bridge") || r_low.contains("zero_rule_waf") || d_low.contains("waf"));
        exploit_trap_events += usize::from(r_low.contains("exploit_trap") || r_low.contains("exploit:") || d_low.contains("exploit"));
        let canary_id = match ev.action { Some(EnforcementAction::RevokeCredential { canary_id, .. }) => Some(canary_id), _ => ev.canary_id };
        if is_credential_revocation(&ev, &d_low) {
            if let Some(id) = canary_id { revoked_ids.insert(id); } else { revoked_untagged += 1; }
        }
        let b = buckets.entry(key).or_insert_with(|| ActorBucket {
            label, class: ev.actor_class, highest_containment: ev.containment, max_offense_count: ev.offense_count,
            tarpit_steps: 0, canary_ids: HashSet::new(), canaries_tripped: BTreeSet::new(), raw_steps: Vec::new(),
        });
        if actor_class_rank(ev.actor_class) > actor_class_rank(b.class) { b.class = ev.actor_class; }
        if ev.containment.rank() > b.highest_containment.rank() { b.highest_containment = ev.containment; }
        b.max_offense_count = b.max_offense_count.max(ev.offense_count);
        b.tarpit_steps += usize::from(!ev.shadow_mode && d_low.contains("tarpit"));
        if let Some(id) = canary_id { b.canary_ids.insert(id); }
        if let Some(tag) = format_canary_ref(ev.canary_kind, ev.canary_id) { b.canaries_tripped.insert(tag); }
        b.raw_steps.push((ev.timestamp_ms, seq, ev));
    }

    let (mut ai_agents_trapped, mut scanners_contained, mut human_attackers_contained) = (0, 0, 0);
    let (mut tarpit_requests_absorbed, mut matched_canaries) = (0usize, HashSet::<CanaryId>::new());
    let mut timelines: Vec<ActorTimeline> = buckets.into_iter().map(|(key, mut b)| {
        b.raw_steps.sort_by_key(|(ts, seq, _)| (*ts, *seq));
        let (first_seen_ms, last_seen_ms) = (b.raw_steps.first().map_or(0, |s| s.0), b.raw_steps.last().map_or(0, |s| s.0));
        matched_canaries.extend(b.canary_ids.iter().copied());
        let active_actions: Vec<String> = active_cmds.iter().filter(|c| enforcement_matches_actor(c, &key, &b.canary_ids))
            .map(|c| format_active_action(c, now_ms)).collect::<BTreeSet<_>>().into_iter().collect();
        tarpit_requests_absorbed += b.tarpit_steps;
        let contained = b.highest_containment.rank() >= ContainmentState::DecoyStateful.rank() || b.tarpit_steps > 0;
        match b.class {
            ActorClass::AiAgent if b.highest_containment.rank() >= ContainmentState::Tarpitted.rank() || b.tarpit_steps > 0 => ai_agents_trapped += 1,
            ActorClass::Scanner if contained => scanners_contained += 1,
            ActorClass::HumanAttacker if contained => human_attackers_contained += 1,
            _ => {}
        }
        let steps: Vec<TimelineStep> = b.raw_steps.into_iter().map(|(_, _, ev)| TimelineStep {
            timestamp_ms: ev.timestamp_ms, timestamp_utc: format_utc_iso8601(ev.timestamp_ms), decision: ev.decision,
            containment: containment_label(ev.containment).to_owned(),
            canary_kind: ev.canary_kind.map(|k| canary_kind_label(k).to_owned()), reason: ev.reason, shadow_mode: ev.shadow_mode,
        }).collect();
        ActorTimeline {
            actor: b.label, actor_class: actor_class_label(b.class).to_owned(), highest_containment: containment_label(b.highest_containment).to_owned(),
            first_seen_ms, last_seen_ms, duration_secs: last_seen_ms.saturating_sub(first_seen_ms) / 1_000, event_count: steps.len(),
            tarpit_steps: b.tarpit_steps, max_offense_count: b.max_offense_count, canaries_tripped: b.canaries_tripped.into_iter().collect(), active_actions, steps,
        }
    }).collect();

    timelines.sort_by(|a, b| b.max_offense_count.cmp(&a.max_offense_count).then_with(|| b.event_count.cmp(&a.event_count)).then_with(|| b.last_seen_ms.cmp(&a.last_seen_ms)).then_with(|| a.actor.cmp(&b.actor)));
    let active_enforcements = match filter_lower.as_deref() {
        None => active_cmds.len(),
        Some(n) => active_cmds.iter().filter(|c| enforcement_matches_filter(c, n, &matched_canaries)).count(),
    };
    let summary = ReportSummary {
        total_events, unique_actors: timelines.len(), ai_agents_trapped, scanners_contained, human_attackers_contained,
        tarpit_requests_absorbed, credentials_revoked: revoked_ids.len().saturating_add(revoked_untagged), waf_bridge_events,
        exploit_trap_events, active_enforcements, canaries_active: counts.canaries_active,
        canaries_revoked: counts.canaries_total.saturating_sub(counts.canaries_active), outbox_pending: counts.outbox_pending,
        outbox_delivered: counts.outbox_delivered, outbox_dead_letter: counts.outbox_dead_letter, defender_llm_calls: counts.llm_calls,
        shadow_events, coordinated_campaigns: coordinated_campaigns.len(), unreadable_events, complete_since_ms: saved.complete_since_ms,
    };
    Ok(ForensicReport { generated_at_ms: now_ms, sqlite_path: sqlite_label.to_owned(), window_hours: opts.since_hours, actor_filter, summary, coordinated_campaigns, passed_keys, timelines })
}

fn resolve_sqlite_path(explicit_sqlite: Option<&Path>, explicit_config: Option<&Path>) -> Result<PathBuf, CliError> {
    if let Some(path) = explicit_sqlite { return Ok(path.to_path_buf()); }
    let cfg_path = locate_config(explicit_config)?;
    let raw = fs::read_to_string(&cfg_path).map_err(|err| CliError::io(&cfg_path, err))?;
    let parsed = HaldirConfig::from_toml(&raw).map_err(|e| CliError::Config(format!("invalid config `{}`: {e}", cfg_path.display())))?;
    let p = PathBuf::from(&parsed.storage.sqlite_path);
    Ok(if p.is_absolute() { p } else { cfg_path.parent().filter(|d| !d.as_os_str().is_empty()).unwrap_or(Path::new(".")).join(p) })
}

fn canonical_actor(actor: &ActorKey) -> ActorKey {
    match actor {
        ActorKey::Ip(ip) => ActorKey::Ip(canonical_ip(*ip)),
        ActorKey::Session { ip, fingerprint } => ActorKey::Session { ip: canonical_ip(*ip), fingerprint: *fingerprint },
        ActorKey::Workload { cluster, namespace, pod, pod_ip } => ActorKey::Workload { cluster: cluster.clone(), namespace: namespace.clone(), pod: pod.clone(), pod_ip: pod_ip.map(canonical_ip) },
    }
}

fn enforcement_matches_actor(cmd: &EnforcementCommand, actor: &ActorKey, canaries: &HashSet<CanaryId>) -> bool {
    match &cmd.action {
        EnforcementAction::DropIp { ip, .. } => actor.ip() == Some(canonical_ip(*ip)),
        EnforcementAction::DropCidr { cidr, .. } | EnforcementAction::TarpitCidr { cidr, .. } => {
            actor.ip().is_some_and(|ip| cidr.contains(&canonical_ip(ip)))
        }
        EnforcementAction::TarpitIp { actor: t, .. } => { let t = canonical_actor(t); t == *actor || matches!(t, ActorKey::Ip(ip) if actor.ip() == Some(ip)) }
        EnforcementAction::RevokeCredential { canary_id, .. } => canaries.contains(canary_id),
        EnforcementAction::IsolateWorkload { namespace, pod, .. } => matches!(actor, ActorKey::Workload { namespace: ns, pod: p, .. } if ns == namespace && p == pod),
        EnforcementAction::AuditOnly { .. } => false,
    }
}

fn enforcement_matches_filter(cmd: &EnforcementCommand, needle: &str, matched: &HashSet<CanaryId>) -> bool {
    match &cmd.action {
        EnforcementAction::DropIp { ip, .. } => canonical_ip(*ip).to_string().to_ascii_lowercase().contains(needle),
        EnforcementAction::DropCidr { cidr, .. } | EnforcementAction::TarpitCidr { cidr, .. } => {
            cidr.trunc().to_string().to_ascii_lowercase().contains(needle)
        }
        EnforcementAction::TarpitIp { actor, .. } => format_actor(actor).to_ascii_lowercase().contains(needle),
        EnforcementAction::RevokeCredential { canary_id, .. } => matched.contains(canary_id) || encode_hex(&canary_id.0).contains(needle),
        EnforcementAction::IsolateWorkload { namespace, pod, .. } => format!("pod:{namespace}/{pod}").to_ascii_lowercase().contains(needle),
        EnforcementAction::AuditOnly { .. } => false,
    }
}

fn is_credential_revocation(ev: &AuditRecord, decision_lower: &str) -> bool {
    !ev.shadow_mode && (matches!(ev.action, Some(EnforcementAction::RevokeCredential { .. })) || decision_lower.contains("revoke")
        || (matches!(ev.canary_kind, Some(CanaryKind::AwsAccessKey | CanaryKind::BearerToken | CanaryKind::ApiKey | CanaryKind::SshPubKey))
            && matches!(ev.containment, ContainmentState::Blocked | ContainmentState::Tarpitted)))
}

const fn actor_class_rank(c: ActorClass) -> u8 {
    match c { ActorClass::Unknown => 0, ActorClass::Benign => 1, ActorClass::Scanner => 2, ActorClass::HumanAttacker => 3, ActorClass::AiAgent => 4 }
}
