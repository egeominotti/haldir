//! Threat evaluation engine for `haldir watch`, reusing `haldir-core` canaries, exploit traps,
//! Zero-Rule WAF, and bounded per-IP guards without modifying any reverse proxy configuration.

use std::borrow::Cow;
use std::path::Path;

use haldir_core::{
    ActorClass, ActorKey, AdaptiveRateGuard, AuditRecord, CanaryEngine, CanaryId, CanaryKind,
    CanaryTripRecord, ContainmentState, EnforcementAction, EnforcementCommand, HaldirConfig,
    KeyRing, LoginAttemptGuard, LoginPathClass, ParsedAccessLog, ScriptProbeGuard, WafRequestView,
    classify_login_submission, detect_exploit_with_source_iter, inspect_request,
    is_clean_static_asset_request, is_inline_404_probe_path, normalize_path_cow,
    script_probe_path_hash, script_probe_slot,
};
use haldir_enforce::{BanTable, BanVerdict};
use haldir_http::know_given_aws_keys;
use haldir_storage::SqliteStore;

use crate::error::CliError;
use crate::runtime_wiring::now_unix_ms;
use crate::secrets::load_secrets_for_config;
use crate::watch_cmd::WatchSummary;

pub(crate) struct WatchDetector {
    node_secret: [u8; 32],
    canary_engine: CanaryEngine,
    ban_table: BanTable,
    rate_guard: AdaptiveRateGuard,
    script_guard: ScriptProbeGuard,
    not_found_guard: ScriptProbeGuard,
    login_guard: LoginAttemptGuard,
}

impl WatchDetector {
    pub(crate) fn new(config_path: &Path, cfg: &HaldirConfig) -> Self {
        let loaded = load_secrets_for_config(cfg).ok();
        let node_secret = loaded
            .as_ref()
            .map(|s| s.node_secret)
            .unwrap_or_else(|| *blake3::hash(config_path.to_string_lossy().as_bytes()).as_bytes());
        let ring = loaded
            .as_ref()
            .map(|s| s.keyring.clone())
            .unwrap_or_else(|| KeyRing::new(1, node_secret, Vec::new()));
        let mut canary_engine = CanaryEngine::new(ring, Vec::new());
        know_given_aws_keys(&mut canary_engine, &node_secret);
        Self {
            node_secret,
            canary_engine,
            ban_table: BanTable::new(cfg.allowlist_cidrs.clone()),
            rate_guard: AdaptiveRateGuard::with_max_tracked_ips(cfg.waf.rate_guard_max_tracked_ips),
            script_guard: ScriptProbeGuard::default(),
            not_found_guard: ScriptProbeGuard::default(),
            login_guard: LoginAttemptGuard::default(),
        }
    }

    pub(crate) fn evaluate_entry(
        &mut self,
        store: &SqliteStore,
        cfg: &HaldirConfig,
        log: &ParsedAccessLog,
        summary: &mut WatchSummary,
    ) -> Result<(), CliError> {
        if cfg.is_allowlisted(log.client_ip) {
            summary.allowlisted_skipped = summary.allowlisted_skipped.saturating_add(1);
            return Ok(());
        }
        let now_ms = log.ts_ms.unwrap_or_else(now_unix_ms);
        let actor = ActorKey::Ip(log.client_ip);
        if self.ban_table.check(&actor, None, now_ms) != BanVerdict::Allow {
            return Ok(());
        }

        let Some((reason, kind)) = self.detect_threat(cfg, log, now_ms) else {
            return Ok(());
        };
        summary.threats_detected = summary.threats_detected.saturating_add(1);

        let ttl = cfg.classifier.block_ttl_secs.max(60);
        let (action, containment, decision) = if cfg.shadow_mode {
            summary.shadow_audits = summary.shadow_audits.saturating_add(1);
            (
                EnforcementAction::AuditOnly { reason: reason.clone() },
                ContainmentState::Monitored,
                "watch_shadow_audit",
            )
        } else {
            summary.bans_enqueued = summary.bans_enqueued.saturating_add(1);
            (
                EnforcementAction::DropIp { ip: log.client_ip, ttl_secs: ttl },
                ContainmentState::Blocked,
                "watch_drop_ip",
            )
        };

        let digest = blake3::keyed_hash(&self.node_secret, reason.as_bytes());
        let mut id = [0u8; 8];
        id.copy_from_slice(&digest.as_bytes()[..8]);
        let epoch = now_ms / (ttl.saturating_mul(1_000).max(1));
        let cmd = EnforcementCommand::new(action.clone(), Some(CanaryId(id)), epoch, now_ms, ttl);
        let trip = CanaryTripRecord {
            timestamp_ms: now_ms,
            actor: actor.clone(),
            canary_id: CanaryId(id),
            kind,
            token_hash: *digest.as_bytes(),
            source: format!("watch:{reason}"),
            action: action.clone(),
            shadow_mode: cfg.shadow_mode,
        };
        let audit = AuditRecord {
            timestamp_ms: now_ms,
            actor,
            actor_class: ActorClass::HumanAttacker,
            containment,
            offense_count: 1,
            canary_id: Some(CanaryId(id)),
            canary_kind: Some(kind),
            action: Some(action),
            decision: decision.to_owned(),
            shadow_mode: cfg.shadow_mode,
            reason: format!("watch:{reason}"),
        };
        if !cfg.shadow_mode {
            self.ban_table.apply(&cmd, now_ms);
        }
        store.record_trip_and_enqueue_atomic(&trip, std::slice::from_ref(&cmd), &audit)?;
        Ok(())
    }

    fn detect_threat(
        &mut self,
        cfg: &HaldirConfig,
        log: &ParsedAccessLog,
        now_ms: u64,
    ) -> Option<(String, CanaryKind)> {
        let (raw_path, query) = split_uri(&log.uri);
        let canonical = normalize_path_cow(raw_path).unwrap_or(Cow::Borrowed("/"));
        let mut hdrs: Vec<(&str, &str)> = Vec::with_capacity(2);
        if let Some(ua) = log.user_agent.as_deref() {
            hdrs.push(("user-agent", ua));
        }
        if let Some(host) = log.host.as_deref() {
            hdrs.push(("host", host));
        }

        if let Some(matched) = self
            .canary_engine
            .scan_http_headers_and_uri_iter(canonical.as_ref(), query, hdrs.iter().copied())
        {
            return Some((format!("canary:{}", matched.kind.as_str()), matched.kind));
        }
        if cfg.http.exploit_traps
            && let Some((kind, _)) = detect_exploit_with_source_iter(&log.uri, hdrs.iter().copied())
        {
            return Some((format!("exploit_trap:{}", kind.as_str()), CanaryKind::Route));
        }
        if !cfg.waf.enabled {
            return None;
        }
        let view = WafRequestView {
            method: &log.method,
            path: raw_path,
            query,
            headers: &hdrs,
            body: None,
            is_http10: false,
        };
        if let Some(finding) = inspect_request(&cfg.waf, &view) {
            return Some((format!("waf:{}", finding.kind.as_str()), CanaryKind::SemanticNonce));
        }
        if is_clean_static_asset_request(&log.method, raw_path, query) {
            return None;
        }
        if self.rate_guard.check_and_record(log.client_ip, now_ms, cfg.waf.rate_limit_rpm) {
            return Some(("waf:adaptive_rate_limit".to_owned(), CanaryKind::SemanticNonce));
        }
        if let Some(slot) = script_probe_slot(raw_path, None)
            && self.script_guard.check_and_record(log.client_ip, slot, now_ms, cfg.waf.script_probe_threshold)
        {
            return Some(("waf:script_probe_flood".to_owned(), CanaryKind::SemanticNonce));
        }
        if log.status == 404
            && is_inline_404_probe_path(raw_path)
            && self.not_found_guard.check_and_record(
                log.client_ip,
                script_probe_path_hash(raw_path),
                now_ms,
                cfg.waf.script_probe_threshold,
            )
        {
            return Some(("waf:not_found_probe_flood".to_owned(), CanaryKind::SemanticNonce));
        }
        if let Some(class) = classify_login_submission(&cfg.waf, &log.method, raw_path) {
            let count = self.login_guard.record(class, log.client_ip, now_ms);
            if class == LoginPathClass::Enforced
                && cfg.waf.login_attempt_limit > 0
                && count > cfg.waf.login_attempt_limit
            {
                return Some(("waf:login_brute_force".to_owned(), CanaryKind::SemanticNonce));
            }
        }
        None
    }
}

fn split_uri(uri: &str) -> (&str, Option<&str>) {
    let no_hash = uri.split('#').next().unwrap_or(uri);
    match no_hash.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (no_hash, None),
    }
}
