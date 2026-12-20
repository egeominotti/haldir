use std::collections::HashMap;

use haldir_core::{ActorKey, EnforcementAction, EnforcementCommand, canonical_ip};

use super::{BanSnapshot, BanVerdict, RuleEntry, WorkloadKey, is_allowlisted};

pub(super) fn prune_expired(snapshot: &mut BanSnapshot, now_ms: u64) {
    snapshot
        .revoked_credentials
        .retain(|_, expires_at_ms| now_ms < *expires_at_ms);
    snapshot
        .ip_rules
        .retain(|_, entry| entry.is_active(now_ms));
    snapshot
        .session_rules
        .retain(|_, entry| entry.is_active(now_ms));
    snapshot
        .workload_rules
        .retain(|_, entry| entry.is_active(now_ms));
}

fn finite_expiry_ms(created_at_ms: u64, ttl_secs: u64) -> u64 {
    created_at_ms.saturating_add(ttl_secs.saturating_mul(1_000))
}

fn merge_rule(existing: Option<RuleEntry>, incoming: RuleEntry) -> RuleEntry {
    let Some(prev) = existing else {
        return incoming;
    };
    // Stale/retried directives must never overwrite a newer reclassification or shorten TTL.
    if incoming.created_at_ms < prev.created_at_ms {
        return prev;
    }
    if incoming.created_at_ms > prev.created_at_ms {
        return RuleEntry {
            verdict: incoming.verdict,
            expires_at_ms: incoming.expires_at_ms.max(prev.expires_at_ms),
            created_at_ms: incoming.created_at_ms,
        };
    }
    // Equal timestamp: preserve Tarpit precedence over Drop and never shorten active TTL.
    let verdict = if prev.verdict == BanVerdict::Tarpit || incoming.verdict == BanVerdict::Tarpit {
        BanVerdict::Tarpit
    } else {
        incoming.verdict
    };
    RuleEntry {
        verdict,
        expires_at_ms: incoming.expires_at_ms.max(prev.expires_at_ms),
        created_at_ms: incoming.created_at_ms,
    }
}

fn upsert_rule<K: Eq + std::hash::Hash>(
    map: &mut HashMap<K, RuleEntry>,
    key: K,
    incoming: RuleEntry,
) {
    let merged = merge_rule(map.get(&key).copied(), incoming);
    map.insert(key, merged);
}

fn remove_if_not_older<K: Eq + std::hash::Hash>(
    map: &mut HashMap<K, RuleEntry>,
    key: &K,
    cmd_created_at_ms: u64,
) {
    if map
        .get(key)
        .is_some_and(|existing| cmd_created_at_ms >= existing.created_at_ms)
    {
        map.remove(key);
    }
}

pub(super) fn apply_to_snapshot(
    snapshot: &mut BanSnapshot,
    cmd: &EnforcementCommand,
    now_ms: u64,
) {
    match &cmd.action {
        EnforcementAction::DropIp { ip, ttl_secs } => {
            let canon = canonical_ip(*ip);
            if is_allowlisted(&snapshot.allowlist, canon) {
                return;
            }
            let effective_ttl = if *ttl_secs > 0 { *ttl_secs } else { cmd.ttl_secs };
            if effective_ttl == 0 {
                remove_if_not_older(&mut snapshot.ip_rules, &canon, cmd.created_at_ms);
                return;
            }
            let expires_at_ms = finite_expiry_ms(cmd.created_at_ms, effective_ttl);
            if now_ms < expires_at_ms {
                upsert_rule(
                    &mut snapshot.ip_rules,
                    canon,
                    RuleEntry {
                        verdict: BanVerdict::Drop,
                        expires_at_ms,
                        created_at_ms: cmd.created_at_ms,
                    },
                );
            }
        }
        EnforcementAction::TarpitIp { actor, ttl_secs } => {
            if let Some(ip) = actor.ip()
                && is_allowlisted(&snapshot.allowlist, ip)
            {
                return;
            }
            let effective_ttl = if *ttl_secs > 0 { *ttl_secs } else { cmd.ttl_secs };
            let expires_at_ms = finite_expiry_ms(cmd.created_at_ms, effective_ttl);
            let rule = RuleEntry {
                verdict: BanVerdict::Tarpit,
                expires_at_ms,
                created_at_ms: cmd.created_at_ms,
            };
            match actor {
                ActorKey::Ip(ip) => {
                    let canon = canonical_ip(*ip);
                    if effective_ttl == 0 || now_ms >= expires_at_ms {
                        remove_if_not_older(&mut snapshot.ip_rules, &canon, cmd.created_at_ms);
                    } else {
                        // Mid-epoch AI reclassification: TarpitIp overrides an earlier DropIp.
                        upsert_rule(&mut snapshot.ip_rules, canon, rule);
                    }
                }
                ActorKey::Session { ip, fingerprint } => {
                    let key = (canonical_ip(*ip), *fingerprint);
                    if effective_ttl == 0 || now_ms >= expires_at_ms {
                        remove_if_not_older(&mut snapshot.session_rules, &key, cmd.created_at_ms);
                    } else {
                        upsert_rule(&mut snapshot.session_rules, key, rule);
                    }
                }
                ActorKey::Workload {
                    cluster,
                    namespace,
                    pod,
                    ..
                } => {
                    let key = WorkloadKey {
                        cluster: cluster.clone(),
                        namespace: namespace.clone(),
                        pod: pod.clone(),
                    };
                    if effective_ttl == 0 || now_ms >= expires_at_ms {
                        remove_if_not_older(&mut snapshot.workload_rules, &key, cmd.created_at_ms);
                    } else {
                        upsert_rule(&mut snapshot.workload_rules, key, rule);
                    }
                }
            }
        }
        EnforcementAction::RevokeCredential { token_hash, .. } => {
            let expires_at_ms = if cmd.ttl_secs == 0 {
                u64::MAX
            } else {
                finite_expiry_ms(cmd.created_at_ms, cmd.ttl_secs)
            };
            if now_ms < expires_at_ms {
                snapshot
                    .revoked_credentials
                    .entry(*token_hash)
                    .and_modify(|existing| *existing = (*existing).max(expires_at_ms))
                    .or_insert(expires_at_ms);
            }
        }
        EnforcementAction::IsolateWorkload {
            cluster,
            namespace,
            pod,
            pod_ip,
        } => {
            if let Some(ip) = pod_ip
                && is_allowlisted(&snapshot.allowlist, *ip)
            {
                return;
            }
            let expires_at_ms = if cmd.ttl_secs == 0 {
                u64::MAX
            } else {
                finite_expiry_ms(cmd.created_at_ms, cmd.ttl_secs)
            };
            if now_ms < expires_at_ms {
                upsert_rule(
                    &mut snapshot.workload_rules,
                    WorkloadKey {
                        cluster: cluster.clone(),
                        namespace: namespace.clone(),
                        pod: pod.clone(),
                    },
                    RuleEntry {
                        verdict: BanVerdict::Drop,
                        expires_at_ms,
                        created_at_ms: cmd.created_at_ms,
                    },
                );
            }
        }
        EnforcementAction::AuditOnly { .. } => {}
    }
}
