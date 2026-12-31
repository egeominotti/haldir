//! Planted keys that one visitor took and another one used. A decoy gives each reader keys of their own, so the two belong
//! together. A key that an operator planted may have been found by anybody, and says nothing.

use std::net::IpAddr;

use haldir_core::{AuditRecord, CanaryId, CanaryKind, canonical_ip};
use haldir_storage::Taker;
use serde::Serialize;

use crate::top::attackers::is_contact;
use crate::top::wording::{bare_code, key_name};

/// The first time that an address used a planted key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyUse {
    pub key: CanaryId,
    pub kind: CanaryKind,
    pub by: IpAddr,
    pub at_ms: u64,
}

/// One planted key on its way from who took it to somebody else.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HandOver {
    /// `API key`.
    pub what: &'static str,
    pub taken_by: IpAddr,
    pub taken_ms: u64,
    pub used_by: IpAddr,
    pub used_ms: u64,
}

/// One for each key and address, the first use of all first.
pub fn uses<'a>(events: impl Iterator<Item = &'a AuditRecord>) -> Vec<KeyUse> {
    dedup_uses(events.filter_map(use_of).collect())
}

/// Combines two sets of key uses (e.g. local SQLite + federated peer audits), keeping the
/// earliest use per `(key, address)`.
pub fn merge_uses(mut a: Vec<KeyUse>, b: Vec<KeyUse>) -> Vec<KeyUse> {
    a.extend(b);
    dedup_uses(a)
}

fn dedup_uses(mut found: Vec<KeyUse>) -> Vec<KeyUse> {
    found.sort_by_key(|one| (one.key.0, one.by, one.at_ms));
    found.dedup_by_key(|one| (one.key, one.by));
    found.sort_by_key(|one| one.at_ms);
    found
}

pub fn keys_in(uses: &[KeyUse]) -> Vec<CanaryId> {
    let mut keys: Vec<CanaryId> = uses.iter().map(|one| one.key).collect();
    keys.sort_by_key(|key| key.0);
    keys.dedup();
    keys
}

pub fn hand_overs<'a>(uses: &[KeyUse], takers: impl Iterator<Item = &'a Taker> + Clone) -> Vec<HandOver> {
    let passed = uses.iter().filter_map(|one| {
        let taker = takers.clone().find(|taker| taker.key == one.key)?;
        let taken_by = canonical_ip(taker.actor.ip()?);
        // Each reader has keys of their own, so it was them. The event that says so can be a later one, and nobody uses a key first.
        let taken_ms = taker.at_ms.min(one.at_ms);
        (taken_by != one.by).then(|| HandOver { what: key_name(one.kind), taken_by, taken_ms, used_by: one.by, used_ms: one.at_ms })
    });
    passed.collect()
}

/// Reading a decoy that holds the key is not using it.
fn use_of(event: &AuditRecord) -> Option<KeyUse> {
    use CanaryKind::{ApiKey, AwsAccessKey, BearerToken, SshPubKey};
    let code = bare_code(&event.reason);
    let is_use = matches!(code, "hard_canary_tripped" | "hard_canary" | "planted_key_used_while_banned" | "sealed_archive_opened")
        || code.starts_with("external_canary_ingest");
    // Many visitors come through a proxy that does not say who they are, and a pod stands for the system that reported a key
    // without saying who used it.
    let is_known = is_contact(event) && !is_unnamed_proxy_client(&event.reason);
    let kind = event.canary_kind.filter(|kind| matches!(kind, ApiKey | AwsAccessKey | BearerToken | SshPubKey))?;
    let by = match &event.actor {
        haldir_core::ActorKey::Workload { .. } => return None,
        known => canonical_ip(known.ip()?),
    };
    (is_use && is_known).then_some(KeyUse { key: event.canary_id?, kind, by, at_ms: event.timestamp_ms })
}

fn is_unnamed_proxy_client(reason: &str) -> bool {
    let mut s = reason
        .strip_prefix("[peer:")
        .and_then(|rest| rest.split_once("] "))
        .map_or(reason, |(_, own)| own);
    while let Some(rest) = s.strip_prefix("shadow_").or_else(|| s.strip_prefix("allowlisted_")) {
        s = rest;
    }
    s.starts_with("unnamed_client_of_proxy_")
}
