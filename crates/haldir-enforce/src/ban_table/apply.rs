use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;

use haldir_core::{ActorKey, EnforcementAction, EnforcementCommand, canonical_ip};
use ipnet::{IpNet, Ipv4Net};

use super::{BanSnapshot, BanVerdict, RuleEntry, WorkloadKey};

/// Returns `true` if `ip` (after canonicalizing `::ffff:a.b.c.d` to IPv4) matches `allowlist`.
pub(crate) fn is_allowlisted(allowlist: &[IpNet], ip: IpAddr) -> bool {
    let canonical = canonical_ip(ip);
    allowlist.iter().any(|net| net.contains(&canonical))
}

pub(crate) fn canonicalize_net(net: IpNet) -> IpNet {
    match net {
        IpNet::V6(v6) if v6.prefix_len() >= 96 => {
            if let Some(v4) = v6.network().to_ipv4_mapped()
                && let Ok(v4_net) = Ipv4Net::new(v4, v6.prefix_len() - 96)
            {
                return IpNet::V4(v4_net);
            }
            IpNet::V6(v6)
        }
        other => other,
    }
}

fn prune_rule_map<K: Eq + std::hash::Hash + Clone>(
    map: &mut Arc<HashMap<K, RuleEntry>>,
    now_ms: u64,
) -> bool {
    if !map.values().any(|entry| !entry.is_active(now_ms)) {
        return false;
    }
    Arc::make_mut(map).retain(|_, entry| entry.is_active(now_ms));
    true
}

pub(super) fn prune_expired(snapshot: &mut BanSnapshot, now_ms: u64) -> bool {
    let mut changed = false;
    if snapshot
        .revoked_credentials
        .values()
        .any(|&expires_at_ms| now_ms >= expires_at_ms)
    {
        Arc::make_mut(&mut snapshot.revoked_credentials)
            .retain(|_, expires_at_ms| now_ms < *expires_at_ms);
        changed = true;
    }
    changed |= prune_rule_map(&mut snapshot.ip_rules, now_ms);
    changed |= prune_rule_map(&mut snapshot.session_rules, now_ms);
    changed |= prune_rule_map(&mut snapshot.workload_rules, now_ms);
    changed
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

fn make_room_for_new_key<K: Eq + std::hash::Hash + Clone>(
    map: &mut HashMap<K, RuleEntry>,
    max_entries: usize,
    now_ms: u64,
) {
    if map.len() < max_entries {
        return;
    }
    map.retain(|_, entry| entry.is_active(now_ms));
    while map.len() >= max_entries {
        let Some(victim) = map
            .iter()
            .min_by_key(|(_, entry)| (entry.expires_at_ms, entry.created_at_ms))
            .map(|(k, _)| k.clone())
        else {
            break;
        };
        map.remove(&victim);
    }
}

fn upsert_rule<K: Eq + std::hash::Hash + Clone>(
    map: &mut Arc<HashMap<K, RuleEntry>>,
    key: K,
    incoming: RuleEntry,
    now_ms: u64,
    max_entries: usize,
) -> bool {
    let raw_existing = map.get(&key).copied();
    let existing = raw_existing.filter(|entry| entry.is_active(now_ms));
    let merged = merge_rule(existing, incoming);
    if raw_existing == Some(merged) {
        return false;
    }
    let inner = Arc::make_mut(map);
    if existing.is_none() {
        // Remove stale expired entry for this key if present before enforcing capacity.
        inner.remove(&key);
        make_room_for_new_key(inner, max_entries, now_ms);
    }
    inner.insert(key, merged);
    true
}

fn remove_if_not_older<K: Eq + std::hash::Hash + Clone>(
    map: &mut Arc<HashMap<K, RuleEntry>>,
    key: &K,
    cmd_created_at_ms: u64,
) -> bool {
    if map
        .get(key)
        .is_some_and(|existing| cmd_created_at_ms >= existing.created_at_ms)
    {
        Arc::make_mut(map).remove(key);
        return true;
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
            if is_allowlisted(&snapshot.allowlist, canon) {
                return false;
            }
            let effective_ttl = if *ttl_secs > 0 { *ttl_secs } else { cmd.ttl_secs };
            if effective_ttl == 0 {
                return remove_if_not_older(&mut snapshot.ip_rules, &canon, cmd.created_at_ms);
            }
            let expires_at_ms = finite_expiry_ms(cmd.created_at_ms, effective_ttl);
            if now_ms < expires_at_ms {
                return upsert_rule(
                    &mut snapshot.ip_rules,
                    canon,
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
        EnforcementAction::TarpitIp { actor, ttl_secs } => {
            if let Some(ip) = actor.ip()
                && is_allowlisted(&snapshot.allowlist, ip)
            {
                return false;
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
                        remove_if_not_older(&mut snapshot.ip_rules, &canon, cmd.created_at_ms)
                    } else {
                        // Mid-epoch AI reclassification: TarpitIp overrides an earlier DropIp.
                        upsert_rule(&mut snapshot.ip_rules, canon, rule, now_ms, max_entries)
                    }
                }
                ActorKey::Session { ip, fingerprint } => {
                    let key = (canonical_ip(*ip), *fingerprint);
                    if effective_ttl == 0 || now_ms >= expires_at_ms {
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
                    if effective_ttl == 0 || now_ms >= expires_at_ms {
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
            if now_ms < expires_at_ms {
                if snapshot
                    .revoked_credentials
                    .get(token_hash)
                    .is_some_and(|&existing| existing >= expires_at_ms)
                {
                    return false;
                }
                Arc::make_mut(&mut snapshot.revoked_credentials)
                    .entry(*token_hash)
                    .and_modify(|existing| *existing = (*existing).max(expires_at_ms))
                    .or_insert(expires_at_ms);
                return true;
            }
            false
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
