use std::net::IpAddr;

use ipnet::{IpNet, Ipv4Net};
use serde::{Deserialize, Serialize};

use crate::actor::canonical_ip;
use crate::enforcement::{AuditRecord, EnforcementCommand};

use super::peer::{
    PEER_SYNC_VERSION, PeerSyncEnvelope, bound_peer_ban_lifetime, canonicalize_peer_action,
    is_peer_sync_action_permitted,
};

/// Canonical path for federated cluster unban (`POST`).
pub const PEER_UNBAN_PATH: &str = "/_haldir/ingest/peer-unban";
/// Canonical path for boot-time and periodic anti-entropy ban snapshot pull (`GET`).
pub const PEER_SNAPSHOT_PATH: &str = "/_haldir/ingest/peer-snapshot";
/// Canonical path for authenticated fleet peer health & certificate expiry telemetry (`GET`).
pub const PEER_HEALTH_PATH: &str = "/_haldir/ingest/peer-health";
/// Canonical path for bounded fleet audit export used by `haldir report --fleet` (`GET`).
pub const PEER_AUDIT_PATH: &str = "/_haldir/ingest/peer-audit";

/// Hard upper bound on active bans returned per anti-entropy snapshot response.
pub const MAX_PEER_SNAPSHOT_BANS: usize = 1_000;
/// Hard upper bound on recent audit records returned per fleet audit response.
pub const MAX_PEER_AUDIT_EVENTS: usize = 2_000;

/// Target selector for a federated cluster unban request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PeerUnbanTarget {
    Ip(IpAddr),
    Cidr(IpNet),
}

/// Signed wire envelope for federated cluster unban (`POST /_haldir/ingest/peer-unban`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeerUnbanRequest {
    pub version: u8,
    pub origin_node_id: String,
    pub target: PeerUnbanTarget,
    pub timestamp_ms: u64,
}

/// Signed response payload for anti-entropy catch-up (`GET /_haldir/ingest/peer-snapshot`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeerSnapshotResponse {
    pub version: u8,
    pub origin_node_id: String,
    pub generated_at_ms: u64,
    pub active_bans: Vec<PeerSyncEnvelope>,
}

/// Authenticated peer health and certificate expiry telemetry (`GET /_haldir/ingest/peer-health`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeerHealthResponse {
    pub version: u8,
    pub node_id: String,
    pub haldir_version: String,
    pub uptime_secs: u64,
    pub active_bans: usize,
    pub outbox_pending: u64,
    pub outbox_delivered: u64,
    pub outbox_dead_letter: u64,
    pub landlock_enforced: bool,
    pub peer_cert_days_remaining: Option<i64>,
    pub anti_entropy_secs: u64,
    pub self_heal_enabled: bool,
}

/// Bounded recent audit stream exported for cross-server `haldir report --fleet` correlation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeerAuditResponse {
    pub version: u8,
    pub origin_node_id: String,
    pub generated_at_ms: u64,
    pub events: Vec<AuditRecord>,
    /// Records skipped by a forward-compatible reader (e.g. unknown future variants); never serialized.
    #[serde(skip)]
    pub skipped_events: usize,
}

/// Normalizes an X.509 certificate serial hex byte slice into a zero-allocation stack buffer
/// `(buf, len)` (uppercase ASCII hex, no colons/whitespace/`0x`/leading zeros).
fn normalize_cert_serial_bytes(raw: &[u8]) -> Option<([u8; 64], usize)> {
    let trimmed = raw.trim_ascii();
    let stripped = trimmed
        .strip_prefix(b"0x")
        .or_else(|| trimmed.strip_prefix(b"0X"))
        .unwrap_or(trimmed);
    let mut buf = [0u8; 64];
    let mut len = 0usize;
    let mut total_hex = 0usize;
    for &b in stripped {
        if b == b':' || b.is_ascii_whitespace() {
            continue;
        }
        if !b.is_ascii_hexdigit() || total_hex >= 64 {
            return None;
        }
        total_hex += 1;
        let up = b.to_ascii_uppercase();
        if len == 0 && up == b'0' {
            continue;
        }
        buf[len] = up;
        len += 1;
    }
    if total_hex == 0 {
        return None;
    }
    if len == 0 {
        buf[0] = b'0';
        len = 1;
    }
    Some((buf, len))
}

/// Normalizes an X.509 certificate serial hex string by removing whitespace, colons, optional
/// `0x`/`0X` prefix, and leading zeroes, validating non-empty ASCII hex (`<= 64` hex digits),
/// and uppercasing. Returns `None` on invalid input.
pub fn normalize_cert_serial_hex(raw: &str) -> Option<String> {
    let (buf, len) = normalize_cert_serial_bytes(raw.as_bytes())?;
    std::str::from_utf8(&buf[..len]).ok().map(str::to_owned)
}

/// Returns `true` iff `serial_hex` matches any revoked certificate serial in `revoked_serials`
/// after canonical hex normalization (case-insensitive, colon/leading-zero invariant).
pub fn is_peer_cert_serial_revoked(serial_hex: &str, revoked_serials: &[String]) -> bool {
    let Some((t_buf, t_len)) = normalize_cert_serial_bytes(serial_hex.as_bytes()) else {
        return false;
    };
    revoked_serials.iter().any(|entry| {
        normalize_cert_serial_bytes(entry.as_bytes())
            .is_some_and(|(r_buf, r_len)| r_len == t_len && r_buf[..r_len] == t_buf[..t_len])
    })
}

/// Returns `true` iff `origin_node_id` matches any revoked node ID in `revoked_node_ids`
/// (trimmed, ASCII case-insensitive).
pub fn is_peer_node_revoked(origin_node_id: &str, revoked_node_ids: &[String]) -> bool {
    let candidate = origin_node_id.trim_ascii();
    if candidate.is_empty() {
        return false;
    }
    revoked_node_ids
        .iter()
        .any(|rev| !rev.trim_ascii().is_empty() && rev.trim_ascii().eq_ignore_ascii_case(candidate))
}

/// Canonicalizes a [`PeerUnbanTarget`] by unwrapping IPv4-mapped IPv6 addresses and truncating CIDRs.
pub fn canonicalize_peer_unban_target(target: &PeerUnbanTarget) -> PeerUnbanTarget {
    match target {
        PeerUnbanTarget::Ip(ip) => PeerUnbanTarget::Ip(canonical_ip(*ip)),
        PeerUnbanTarget::Cidr(cidr) => PeerUnbanTarget::Cidr(canonicalize_cidr_net(*cidr)),
    }
}

/// Pure anti-entropy admission filter validating a peer snapshot envelope against version,
/// self-origin loop suppression, node revocation, creation time and TTL, action allowlist, and
/// receiver `allowlist_cidrs` (`InvAllowlistProtected`).
pub fn filter_snapshot_envelope(
    env: &PeerSyncEnvelope,
    self_node_id: &str,
    revoked_node_ids: &[String],
    allowlist: &[IpNet],
    max_ttl_secs: u64,
    now_ms: u64,
) -> Option<EnforcementCommand> {
    if env.version != PEER_SYNC_VERSION {
        return None;
    }
    let origin = env.origin_node_id.trim_ascii();
    if origin.is_empty() || origin.eq_ignore_ascii_case(self_node_id.trim_ascii()) {
        return None;
    }
    let allowed = !is_peer_node_revoked(origin, revoked_node_ids);
    if !allowed {
        return None;
    }
    let action = canonicalize_peer_action(&env.action, max_ttl_secs)?;
    let (created_at_ms, ttl_secs) =
        bound_peer_ban_lifetime(env.created_at_ms, env.ttl_secs, max_ttl_secs, now_ms)?;
    let expires_at_ms = created_at_ms.saturating_add(ttl_secs.saturating_mul(1_000));
    if now_ms >= expires_at_ms {
        return None;
    }
    if !is_peer_sync_action_permitted(&action, allowlist) {
        return None;
    }
    let idempotency_key = parse_hex_32(&env.idempotency_key_hex)?;
    Some(EnforcementCommand {
        idempotency_key,
        action,
        created_at_ms,
        ttl_secs,
    })
}

fn canonicalize_cidr_net(cidr: IpNet) -> IpNet {
    match cidr {
        IpNet::V6(v6) if v6.prefix_len() >= 96 => {
            if let Some(v4) = v6.network().to_ipv4_mapped()
                && let Ok(v4_net) = Ipv4Net::new(v4, v6.prefix_len() - 96)
            {
                return IpNet::V4(v4_net);
            }
            IpNet::V6(v6.trunc())
        }
        other => other.trunc(),
    }
}

fn parse_hex_32(input: &str) -> Option<[u8; 32]> {
    let bytes = input.trim().as_bytes();
    if bytes.len() != 64 { return None; }
    let mut out = [0u8; 32];
    for (idx, slot) in out.iter_mut().enumerate() {
        *slot = (hex_nibble(*bytes.get(idx * 2)?)? << 4) | hex_nibble(*bytes.get(idx * 2 + 1)?)?;
    }
    Some(out)
}

const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[cfg(kani)]
mod kani_proofs {
    use std::net::{IpAddr, Ipv4Addr};

    use ipnet::{IpNet, Ipv4Net};

    use super::*;
    use crate::canary::CanaryId;
    use crate::enforcement::EnforcementAction;

    /// Proves revocation canonicalization (cert serials & node IDs) and anti-entropy snapshot
    /// admission safety: revoked peers, self-loops, expired and future-dated bans, node-local
    /// actions, and allowlisted targets are NEVER admitted.
    #[kani::proof]
    #[kani::unwind(34)]
    fn verify_peer_revocation_and_anti_entropy_safety() {
        const LO: &[u8; 16] = b"0123456789abcdef";
        const HI: &[u8; 16] = b"0123456789ABCDEF";
        let (b0, b1): (u8, u8) = (kani::any(), kani::any());
        kani::assume(b0 != 0);
        let lower_buf = [
            LO[usize::from(b0 >> 4)], LO[usize::from(b0 & 0x0f)],
            LO[usize::from(b1 >> 4)], LO[usize::from(b1 & 0x0f)],
        ];
        let upper_buf = [
            b'0', b'0', b':',
            HI[usize::from(b0 >> 4)], HI[usize::from(b0 & 0x0f)], b':',
            HI[usize::from(b1 >> 4)], HI[usize::from(b1 & 0x0f)],
        ];
        let (Some((b_lo, l_lo)), Some((b_hi, l_hi))) = (
            normalize_cert_serial_bytes(&lower_buf),
            normalize_cert_serial_bytes(&upper_buf),
        ) else {
            assert!(false);
            return;
        };
        assert_eq!(l_lo, l_hi);
        assert_eq!(&b_lo[..l_lo], &b_hi[..l_hi]);
        assert!(normalize_cert_serial_bytes(b"not-hex!").is_none());

        let revoked_nodes = vec!["DEADbeef01234567".to_owned()];
        assert!(is_peer_node_revoked("deadbeef01234567", &revoked_nodes));
        let Ok(allow_v4) = Ipv4Net::new(Ipv4Addr::new(10, 0, 0, 0), 8) else { return };
        let allowlist = [IpNet::V4(allow_v4)];
        let mk = |origin: &str, action: EnforcementAction, ttl_secs: u64| PeerSyncEnvelope {
            version: PEER_SYNC_VERSION, origin_node_id: origin.to_owned(),
            idempotency_key_hex: "ab".repeat(32), action, created_at_ms: 1_000, ttl_secs,
        };
        let pub_drop = EnforcementAction::DropIp { ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 9)), ttl_secs: 600 };
        // The ban that every case below spoils in one respect is itself admitted.
        assert!(filter_snapshot_envelope(&mk("goodpeer00000002", pub_drop.clone(), 600), "selfnode00000001", &revoked_nodes, &allowlist, 3600, 2_000).is_some());
        assert!(filter_snapshot_envelope(&mk("deadbeef01234567", pub_drop.clone(), 600), "selfnode00000001", &revoked_nodes, &allowlist, 3600, 2_000).is_none());
        let (o1, o2): (u8, u8) = (kani::any(), kani::any());
        let allow_drop = EnforcementAction::DropIp { ip: IpAddr::V6(Ipv4Addr::new(10, o1, o2, 1).to_ipv6_mapped()), ttl_secs: 600 };
        assert!(filter_snapshot_envelope(&mk("goodpeer00000002", allow_drop, 600), "selfnode00000001", &revoked_nodes, &allowlist, 3600, 2_000).is_none());
        assert!(filter_snapshot_envelope(&mk("goodpeer00000002", pub_drop.clone(), 10), "selfnode00000001", &revoked_nodes, &allowlist, 3600, 11_000).is_none());
        let future = PeerSyncEnvelope { created_at_ms: 400_000, ..mk("goodpeer00000002", pub_drop, 600) };
        assert!(filter_snapshot_envelope(&future, "selfnode00000001", &revoked_nodes, &allowlist, 3600, 2_000).is_none());
        let local_act = EnforcementAction::RevokeCredential { canary_id: CanaryId([1; 8]), token_hash: [2; 32] };
        assert!(filter_snapshot_envelope(&mk("goodpeer00000002", local_act, 600), "selfnode00000001", &revoked_nodes, &allowlist, 3600, 2_000).is_none());
    }
}
