use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;

use haldir_core::{ActorKey, EnforcementAction, EnforcementCommand, canonical_ip};
use ipnet::IpNet;

use super::ops::{canonicalize_net, is_allowlisted};
use super::{BanSnapshot, BanVerdict, RuleEntry, WorkloadKey};

const REVOKED_CRED_PRUNE_THRESHOLD: usize = 64;

pub(super) fn is_superseded_by_unban(snapshot: &BanSnapshot, canon_ip: IpAddr, created_at_ms: u64) -> bool {
    snapshot
        .unbanned_ips
        .get(&canon_ip)
        .is_some_and(|&ts| created_at_ms <= ts)
}

pub(super) fn is_cidr_superseded_by_unban(snapshot: &BanSnapshot, canon_cidr: IpNet, created_at_ms: u64) -> bool {
    snapshot
        .unbanned_cidrs
        .get(&canon_cidr)
        .is_some_and(|&ts| created_at_ms <= ts)
}

fn is_cidr_fully_allowlisted(allowlist: &[IpNet], canon_cidr: IpNet) -> bool {
    allowlist.iter().any(|net| net.contains(&canon_cidr))
}

pub(super) fn finite_expiry_ms(created_at_ms: u64, ttl_secs: u64) -> u64 {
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

fn make_room_for_new_key<K: Eq + std::hash::Hash + Clone>(
    map: &mut HashMap<K, RuleEntry>, max_entries: usize, now_ms: u64,
) {
    if map.len() < max_entries { return; }
    map.retain(|_, entry| entry.is_active(now_ms));
    while map.len() >= max_entries {
        let Some(victim) = map.iter().min_by_key(|(_, e)| (e.expires_at_ms, e.created_at_ms)).map(|(k, _)| k.clone()) else { break };
        map.remove(&victim);
    }
}

fn upsert_rule<K: Eq + std::hash::Hash + Clone>(
    map: &mut Arc<HashMap<K, RuleEntry>>, key: K, incoming: RuleEntry, now_ms: u64, max_entries: usize,
) -> bool {
    let raw_existing = map.get(&key).copied();
    let existing = raw_existing.filter(|entry| entry.is_active(now_ms));
    let merged = merge_rule(existing, incoming);
    if raw_existing == Some(merged) { return false; }
    let inner = Arc::make_mut(map);
    if existing.is_none() {
        if raw_existing.is_some() {
            inner.remove(&key);
        }
        make_room_for_new_key(inner, max_entries, now_ms);
    }
    inner.insert(key, merged);
    true
}

fn remove_if_not_older<K: Eq + std::hash::Hash + Clone>(
    map: &mut Arc<HashMap<K, RuleEntry>>, key: &K, cmd_created_at_ms: u64,
) -> bool {
    if map.get(key).is_some_and(|e| cmd_created_at_ms >= e.created_at_ms) {
        Arc::make_mut(map).remove(key);
        return true;
    }
    false
}

fn upsert_revoked_credential(
    map: &mut Arc<HashMap<[u8; 32], u64>>, token_hash: [u8; 32], expires_at_ms: u64, now_ms: u64, max_entries: usize,
) -> bool {
    if now_ms >= expires_at_ms {
        return false;
    }
    let raw_existing = map.get(&token_hash).copied();
    if raw_existing.is_some_and(|exp| exp >= expires_at_ms) {
        return false;
    }
    let inner = Arc::make_mut(map);
    if inner.len() >= REVOKED_CRED_PRUNE_THRESHOLD { inner.retain(|_, exp| now_ms < *exp); }
    if !raw_existing.is_some_and(|exp| now_ms < exp) {
        if raw_existing.is_some() {
            inner.remove(&token_hash);
        }
        if inner.len() >= max_entries {
            inner.retain(|_, exp| now_ms < *exp);
            while inner.len() >= max_entries {
                let Some(victim) = inner.iter().min_by_key(|(_, exp)| **exp).map(|(k, _)| *k) else { break };
                inner.remove(&victim);
            }
        }
    }
    let merged = raw_existing.filter(|&exp| now_ms < exp).map_or(expires_at_ms, |p| p.max(expires_at_ms));
    inner.insert(token_hash, merged);
    true
}

fn apply_cidr_rule(
    snapshot: &mut BanSnapshot, cidr: IpNet, ttl_secs: u64, cmd: &EnforcementCommand,
    verdict: BanVerdict, now_ms: u64, max_entries: usize,
) -> bool {
    let canon = canonicalize_net(cidr).trunc();
    if is_cidr_fully_allowlisted(&snapshot.allowlist, canon) || is_cidr_superseded_by_unban(snapshot, canon, cmd.created_at_ms) {
        return false;
    }
    let effective_ttl = if ttl_secs > 0 { ttl_secs } else { cmd.ttl_secs };
    if effective_ttl == 0 {
        return remove_if_not_older(&mut snapshot.cidr_rules, &canon, cmd.created_at_ms);
    }
    let expires_at_ms = finite_expiry_ms(cmd.created_at_ms, effective_ttl);
    if now_ms < expires_at_ms {
        let rule = RuleEntry { verdict, expires_at_ms, created_at_ms: cmd.created_at_ms };
        return upsert_rule(&mut snapshot.cidr_rules, canon, rule, now_ms, max_entries);
    }
    false
}

pub(super) fn apply_to_snapshot(
    snapshot: &mut BanSnapshot,
    cmd: &EnforcementCommand,
    now_ms: u64,
    max_entries: usize,
) -> bool {
    match &cmd.action {
        EnforcementAction::DropIp { ip, ttl_secs } => {
            let canon = canonical_ip(*ip);
            if is_allowlisted(&snapshot.allowlist, canon) || is_superseded_by_unban(snapshot, canon, cmd.created_at_ms) {
                return false;
            }
            let effective_ttl = if *ttl_secs > 0 { *ttl_secs } else { cmd.ttl_secs };
            if effective_ttl == 0 {
                return remove_if_not_older(&mut snapshot.ip_rules, &canon, cmd.created_at_ms);
            }
            let expires_at_ms = finite_expiry_ms(cmd.created_at_ms, effective_ttl);
            if now_ms < expires_at_ms {
                let rule = RuleEntry { verdict: BanVerdict::Drop, expires_at_ms, created_at_ms: cmd.created_at_ms };
                return upsert_rule(&mut snapshot.ip_rules, canon, rule, now_ms, max_entries);
            }
            false
        }
        EnforcementAction::DropCidr { cidr, ttl_secs } => {
            apply_cidr_rule(snapshot, *cidr, *ttl_secs, cmd, BanVerdict::Drop, now_ms, max_entries)
        }
        EnforcementAction::TarpitCidr { cidr, ttl_secs } => {
            apply_cidr_rule(snapshot, *cidr, *ttl_secs, cmd, BanVerdict::Tarpit, now_ms, max_entries)
        }
        EnforcementAction::TarpitIp { actor, ttl_secs } => {
            if let Some(ip) = actor.ip() {
                let canon = canonical_ip(ip);
                if is_allowlisted(&snapshot.allowlist, canon)
                    || is_superseded_by_unban(snapshot, canon, cmd.created_at_ms)
                {
                    return false;
                }
            }
            let effective_ttl = if *ttl_secs > 0 { *ttl_secs } else { cmd.ttl_secs };
            let expires_at_ms = finite_expiry_ms(cmd.created_at_ms, effective_ttl);
            if effective_ttl > 0 && now_ms >= expires_at_ms {
                return false;
            }
            let rule = RuleEntry {
                verdict: BanVerdict::Tarpit,
                expires_at_ms,
                created_at_ms: cmd.created_at_ms,
            };
            match actor {
                ActorKey::Ip(ip) => {
                    let canon = canonical_ip(*ip);
                    if effective_ttl == 0 {
                        remove_if_not_older(&mut snapshot.ip_rules, &canon, cmd.created_at_ms)
                    } else {
                        // Mid-epoch AI reclassification: TarpitIp overrides an earlier DropIp.
                        upsert_rule(&mut snapshot.ip_rules, canon, rule, now_ms, max_entries)
                    }
                }
                ActorKey::Session { ip, fingerprint } => {
                    let key = (canonical_ip(*ip), *fingerprint);
                    if effective_ttl == 0 {
                        remove_if_not_older(&mut snapshot.session_rules, &key, cmd.created_at_ms)
                    } else {
                        upsert_rule(&mut snapshot.session_rules, key, rule, now_ms, max_entries)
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
                    if effective_ttl == 0 {
                        remove_if_not_older(&mut snapshot.workload_rules, &key, cmd.created_at_ms)
                    } else {
                        upsert_rule(
                            &mut snapshot.workload_rules,
                            key,
                            rule,
                            now_ms,
                            max_entries,
                        )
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
            upsert_revoked_credential(
                &mut snapshot.revoked_credentials,
                *token_hash,
                expires_at_ms,
                now_ms,
                max_entries,
            )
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
                return false;
            }
            let expires_at_ms = if cmd.ttl_secs == 0 {
                u64::MAX
            } else {
                finite_expiry_ms(cmd.created_at_ms, cmd.ttl_secs)
            };
            if now_ms < expires_at_ms {
                return upsert_rule(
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
                    now_ms,
                    max_entries,
                );
            }
            false
        }
        EnforcementAction::AuditOnly { .. } => false,
    }
}
