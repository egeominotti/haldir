//! What one interaction with a decoy leaves behind: log, metric, ban and database rows.

use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};

use haldir_core::{
    ActorClass, ActorKey, AuditRecord, CanaryId, CanaryKind, CanaryTripRecord, ContainmentState,
    EnforcementAction, EnforcementCommand, ReaderKeys, canonical_ip, drop_action_for_ip, reader_key_ids,
    tarpit_action_for_actor,
};
use haldir_enforce::{BanVerdict, save_trip};
use haldir_storage::TripToSave;
use tracing::warn;

use crate::persist::{DecoyState, now_unix_ms};

/// Which key an event is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Key {
    /// The visitor has seen none. The event carries the number that stands for the service.
    None,
    /// The visitor was shown their keys, this one among them.
    Shown(CanaryKind),
    /// The visitor used their API key as a password.
    Used,
}

impl Key {
    /// Looks into the answer itself, so that an event never says more or less than the visitor saw.
    pub(crate) fn shown_in(answer: &str, keys: &ReaderKeys) -> Self {
        if answer.contains(&keys.aws_key_id) || answer.contains(&keys.aws_secret) {
            Self::Shown(CanaryKind::AwsAccessKey)
        } else if answer.contains(&keys.bearer) {
            Self::Shown(CanaryKind::BearerToken)
        } else if answer.contains(&keys.api_key) {
            Self::Shown(CanaryKind::ApiKey)
        } else {
            Self::None
        }
    }

    /// Number and kind of the key, and the numbers of all keys that this visitor now has.
    fn of(self, state: &DecoyState, service: &str, visitor: IpAddr) -> (CanaryId, CanaryKind, Vec<CanaryId>) {
        let ids = reader_key_ids(&state.node_secret, visitor);
        let [aws, bearer, api_key] = ids;
        match self {
            Self::None => (state.canaries.id_of(service), CanaryKind::AwsAccessKey, Vec::new()),
            Self::Shown(CanaryKind::ApiKey) => (api_key, CanaryKind::ApiKey, ids.to_vec()),
            Self::Shown(CanaryKind::BearerToken) => (bearer, CanaryKind::BearerToken, ids.to_vec()),
            Self::Shown(_) => (aws, CanaryKind::AwsAccessKey, ids.to_vec()),
            Self::Used => (api_key, CanaryKind::ApiKey, Vec::new()),
        }
    }
}

/// Records telemetry, flat SIEM log, optional BanTable enforcement, and atomic SQLite WAL
/// persistence for a network decoy service interaction.
pub(crate) async fn record_decoy_event(
    state: &DecoyState,
    service: &'static str,
    client_ip: IpAddr,
    detail: &str,
    key: Key,
    enforce_now: bool,
) {
    let canon_ip = canonical_ip(client_ip);
    let (canary_id, canary_kind, given_keys) = key.of(state, service, canon_ip);
    let actor = ActorKey::Ip(canon_ip);
    let now_ms = now_unix_ms();
    let clean_detail = sanitize_detail_token(detail);
    let reason = format!("decoy_service:{service}:{clean_detail}");

    metrics::counter!("haldir_decoy_service_events_total", "service" => service).increment(1);
    warn!(
        event = "decoy_service_interaction", service, client_ip = %canon_ip, detail = clean_detail.as_str(),
        "network decoy service accessed"
    );

    let policy = state.policy();
    let shadow_mode = policy.shadow_mode;
    let may_enforce = enforce_now && !policy.is_allowlisted(canon_ip) && !shadow_mode;
    // Nothing tells the decoys which client is behind a proxy, so this address stands for all of them.
    let is_proxy = policy.trusted_proxies.iter().any(|net| net.contains(&canon_ip));
    if may_enforce && is_proxy { warn_unnamed_client(service, canon_ip, now_ms); }
    let should_enforce = may_enforce && !is_proxy;
    let before = state.ban_table.check(&actor, None, now_ms);
    let (action, containment, cmds) = if should_enforce {
        let already_seen = state.mark_or_was_seen(crate::server::network_key(canon_ip, &policy)) || before != BanVerdict::Allow;
        let (act, cont, ttl_secs) = if already_seen {
            let ttl = policy.classifier.block_ttl_secs;
            (drop_action_for_ip(canon_ip, ttl, &policy), ContainmentState::Blocked, ttl)
        } else {
            let ttl = policy.classifier.tarpit_ttl_secs;
            (tarpit_action_for_actor(&actor, ttl, &policy), ContainmentState::Tarpitted, ttl)
        };
        let epoch_window = now_ms / ttl_secs.saturating_mul(1_000).max(60_000);
        let cmd = EnforcementCommand::new(act.clone(), Some(canary_id), epoch_window, now_ms, ttl_secs);
        state.ban_table.apply_batch(std::slice::from_ref(&cmd), now_ms);
        (act, cont, vec![cmd])
    } else {
        (EnforcementAction::AuditOnly { reason: reason.clone() }, ContainmentState::Monitored, Vec::new())
    };

    let Some(store) = state.store.as_ref() else { return };
    // Without a packet filter a banned client still gets here. Its ban is saved already, unless it has
    // just become a stronger one.
    let is_saved = before != BanVerdict::Allow && state.ban_table.check(&actor, None, now_ms) == before;
    if should_enforce && is_saved && !state.ban_table.may_save_event(canon_ip, now_ms) {
        return;
    }
    let token_hash = *blake3::hash(format!("{reason}:{canon_ip}").as_bytes()).as_bytes();
    let trip = CanaryTripRecord {
        timestamp_ms: now_ms, actor: actor.clone(), canary_id, kind: canary_kind,
        token_hash, source: reason.clone(), action: action.clone(), shadow_mode,
    };
    let audit = AuditRecord {
        timestamp_ms: now_ms, actor, actor_class: ActorClass::Unknown, containment,
        offense_count: u32::from(!cmds.is_empty()), canary_id: Some(canary_id),
        canary_kind: Some(canary_kind), action: Some(action),
        decision: "decoy_service".to_owned(), shadow_mode, reason,
    };
    let trip = TripToSave { trip, cmds, audit, offense: None, request: None, given_keys };
    let _ = save_trip(&state.ban_table, store, trip, None).await;
}

/// Says once a minute that a client was not banned because only the address of its proxy is known.
fn warn_unnamed_client(service: &'static str, proxy: IpAddr, now_ms: u64) {
    static LAST_MINUTE: AtomicU64 = AtomicU64::new(0);
    let minute = now_ms / 60_000;
    if LAST_MINUTE.swap(minute, Ordering::Relaxed) != minute {
        warn!(
            service, peer = %proxy,
            "a decoy was used through an address of trusted_proxies, which stands for many visitors: it is recorded and nobody is banned. Forward the port of the decoy so that the address of the client is kept, or take this address out of trusted_proxies if no proxy is there"
        );
    }
}

fn sanitize_detail_token(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | ':' | '.' | '/'))
        .take(64)
        .collect();
    if cleaned.is_empty() { "interaction".to_owned() } else { cleaned }
}
