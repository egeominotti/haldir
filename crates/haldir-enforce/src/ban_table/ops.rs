use std::net::IpAddr;
use std::sync::{Arc, PoisonError};

use haldir_core::canonical_ip;

use crate::encode_hex_lower;

use super::{BanTable, BanVerdict};

/// Snapshot description of an active rule currently enforced by [`BanTable`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActiveBanInfo {
    pub kind: String,
    pub target: String,
    pub verdict: String,
    pub expires_at_ms: u64,
}

impl BanTable {
    /// Atomically removes any IP-level ban and all session-level bans associated with
    /// canonical `ip`. Returns the total number of removed entries.
    pub fn unban_ip(&self, ip: IpAddr) -> usize {
        let _write_guard = self.write_mu.lock().unwrap_or_else(PoisonError::into_inner);
        let canon = canonical_ip(ip);
        let current = self.state.load();

        let has_ip = current.ip_rules.contains_key(&canon);
        let has_sessions = current
            .session_rules
            .keys()
            .any(|(rule_ip, _)| *rule_ip == canon);
        if !has_ip && !has_sessions {
            return 0;
        }

        let mut next = (**current).clone();
        let mut removed = 0usize;
        if has_ip && Arc::make_mut(&mut next.ip_rules).remove(&canon).is_some() {
            removed += 1;
        }
        if has_sessions {
            let sessions = Arc::make_mut(&mut next.session_rules);
            let before = sessions.len();
            sessions.retain(|(rule_ip, _), _| *rule_ip != canon);
            removed += before.saturating_sub(sessions.len());
        }
        self.state.store(Arc::new(next));
        removed
    }

    /// Returns a deterministic snapshot of all non-expired rules currently active at `now_ms`
    /// across `ip_rules`, `session_rules`, `workload_rules`, and `revoked_credentials`.
    pub fn list_active(&self, now_ms: u64) -> Vec<ActiveBanInfo> {
        let snapshot = self.state.load();
        let mut out = Vec::new();

        for (ip, entry) in snapshot.ip_rules.iter() {
            if entry.is_active(now_ms) {
                out.push(ActiveBanInfo {
                    kind: "ip".to_owned(),
                    target: ip.to_string(),
                    verdict: verdict_label(entry.verdict).to_owned(),
                    expires_at_ms: entry.expires_at_ms,
                });
            }
        }

        for ((ip, fingerprint), entry) in snapshot.session_rules.iter() {
            if entry.is_active(now_ms) {
                out.push(ActiveBanInfo {
                    kind: "session".to_owned(),
                    target: format!(
                        "{ip} (session:{})",
                        encode_hex_lower(&fingerprint[..4])
                    ),
                    verdict: verdict_label(entry.verdict).to_owned(),
                    expires_at_ms: entry.expires_at_ms,
                });
            }
        }

        for (workload, entry) in snapshot.workload_rules.iter() {
            if entry.is_active(now_ms) {
                out.push(ActiveBanInfo {
                    kind: "workload".to_owned(),
                    target: format!(
                        "{}/{}/{}",
                        workload.cluster, workload.namespace, workload.pod
                    ),
                    verdict: verdict_label(entry.verdict).to_owned(),
                    expires_at_ms: entry.expires_at_ms,
                });
            }
        }

        for (token_hash, &expires_at_ms) in snapshot.revoked_credentials.iter() {
            if now_ms < expires_at_ms {
                out.push(ActiveBanInfo {
                    kind: "credential".to_owned(),
                    target: encode_hex_lower(token_hash),
                    verdict: "drop".to_owned(),
                    expires_at_ms,
                });
            }
        }

        out.sort_by(|a, b| {
            a.expires_at_ms
                .cmp(&b.expires_at_ms)
                .then_with(|| a.kind.cmp(&b.kind))
                .then_with(|| a.target.cmp(&b.target))
        });
        out
    }
}

const fn verdict_label(verdict: BanVerdict) -> &'static str {
    match verdict {
        BanVerdict::Allow => "allow",
        BanVerdict::Drop => "drop",
        BanVerdict::Tarpit => "tarpit",
    }
}
