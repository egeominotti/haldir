use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use crate::actor::canonical_ip;
use crate::canary::{CanaryId, CanaryKind};
use crate::enforcement::AuditRecord;

const CAMPAIGN_ID_DOMAIN: &[u8] = b"haldir-campaign-id-v1\0";

/// Deception or detection surface that produced a correlated security audit record.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KillChainLayer {
    HttpCanary,
    ZeroRuleWaf,
    InternalApiDecoy,
    SshHoneypot,
    DecoyService,
    EdgeSentinel,
    KernelTetragon,
}

impl KillChainLayer {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::HttpCanary => "http_canary",
            Self::ZeroRuleWaf => "zero_rule_waf",
            Self::InternalApiDecoy => "internal_api_decoy",
            Self::SshHoneypot => "ssh_honeypot",
            Self::DecoyService => "decoy_service",
            Self::EdgeSentinel => "edge_sentinel",
            Self::KernelTetragon => "kernel_tetragon",
        }
    }
}

/// Attacker progression stage inferred deterministically from an audit event.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KillChainStage {
    Recon,
    Exploitation,
    CredentialHarvest,
    LateralMovement,
    KernelPostExploit,
}

impl KillChainStage {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Recon => "recon",
            Self::Exploitation => "exploitation",
            Self::CredentialHarvest => "credential_harvest",
            Self::LateralMovement => "lateral_movement",
            Self::KernelPostExploit => "kernel_post_exploit",
        }
    }
}

/// Multi-layer or cross-IP coordinated intrusion campaign linked across audit events.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoordinatedCampaign {
    pub campaign_id: String,
    pub severity: String,
    pub actor_ips: Vec<String>,
    pub layers: Vec<KillChainLayer>,
    pub stages: Vec<KillChainStage>,
    pub linked_canary_ids: Vec<String>,
    pub event_count: usize,
    pub first_seen_ms: u64,
    pub last_seen_ms: u64,
    pub summary: String,
}

/// Deterministically maps an [`AuditRecord`] to its `(KillChainLayer, KillChainStage)`.
pub fn classify_audit_event(ev: &AuditRecord) -> (KillChainLayer, KillChainStage) {
    let reason = ev.reason.to_ascii_lowercase();
    let decision = ev.decision.to_ascii_lowercase();
    let has = |xs: &[&str]| xs.iter().any(|n| reason.contains(n) || decision.contains(n));

    if has(&["tetragon", "kernel", "kprobe"]) {
        return (KillChainLayer::KernelTetragon, KillChainStage::KernelPostExploit);
    }
    if has(&["decoy_service:"]) {
        return (KillChainLayer::DecoyService, KillChainStage::CredentialHarvest);
    }
    if has(&["internal_api:"]) {
        return (KillChainLayer::InternalApiDecoy, KillChainStage::Recon);
    }
    if has(&["edge_sentinel:"]) {
        return (KillChainLayer::EdgeSentinel, KillChainStage::Recon);
    }
    if ev.canary_kind == Some(CanaryKind::SshPubKey) {
        return (KillChainLayer::SshHoneypot, KillChainStage::CredentialHarvest);
    }
    if has(&["lateral_movement", "ssh", "shell_command"]) {
        return (KillChainLayer::SshHoneypot, KillChainStage::LateralMovement);
    }
    if has(&["response_dlp:"]) {
        return (KillChainLayer::ZeroRuleWaf, KillChainStage::CredentialHarvest);
    }
    if has(&["zero_rule_waf:", "waf_detection:", "waf_alert:", "exploit_trap:"]) {
        return (KillChainLayer::ZeroRuleWaf, KillChainStage::Exploitation);
    }
    let stage = match ev.canary_kind {
        Some(CanaryKind::AwsAccessKey | CanaryKind::BearerToken | CanaryKind::ApiKey | CanaryKind::SshPubKey) => KillChainStage::CredentialHarvest,
        _ => KillChainStage::Recon,
    };
    (KillChainLayer::HttpCanary, stage)
}

/// Correlates audit events into deterministic [`CoordinatedCampaign`] clusters linked by
/// shared canonical IP or shared cryptographic `canary_id` (cross-IP stolen canary replay).
pub fn correlate_audit_records(records: &[AuditRecord]) -> Vec<CoordinatedCampaign> {
    if records.is_empty() {
        return Vec::new();
    }
    let classified: Vec<(KillChainLayer, KillChainStage)> =
        records.iter().map(classify_audit_event).collect();
    let mut dsu = DisjointSet::new(records.len());
    let mut ip_first: HashMap<IpAddr, usize> = HashMap::new();
    let mut canary_hits: HashMap<CanaryId, (KillChainLayer, bool, Vec<usize>)> = HashMap::new();

    for (idx, ev) in records.iter().enumerate() {
        if let Some(ip) = ev.actor.ip().map(canonical_ip) {
            if let Some(&prev) = ip_first.get(&ip) { dsu.union(prev, idx); } else { ip_first.insert(ip, idx); }
        }
        let layer = classified.get(idx).map_or(KillChainLayer::HttpCanary, |c| c.0);
        if layer != KillChainLayer::ZeroRuleWaf
            && let Some(id) = ev.canary_id
        {
            let entry = canary_hits.entry(id).or_insert_with(|| (layer, false, Vec::new()));
            if entry.0 != layer {
                entry.1 = true;
            }
            entry.2.push(idx);
        }
    }
    for (_, multi_layer, idxs) in canary_hits.into_values() {
        if multi_layer
            && let Some(&first) = idxs.first()
        {
            for &other in idxs.iter().skip(1) {
                dsu.union(first, other);
            }
        }
    }

    let mut components: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    for idx in 0..records.len() { components.entry(dsu.find(idx)).or_default().push(idx); }
    let mut campaigns: Vec<CoordinatedCampaign> = components
        .into_values()
        .filter_map(|indices| build_campaign(records, &classified, &indices))
        .collect();
    campaigns.sort_by(|a, b| {
        severity_rank(&b.severity)
            .cmp(&severity_rank(&a.severity))
            .then_with(|| b.layers.len().cmp(&a.layers.len()))
            .then_with(|| b.event_count.cmp(&a.event_count))
            .then_with(|| a.campaign_id.cmp(&b.campaign_id))
    });
    campaigns
}

fn build_campaign(
    records: &[AuditRecord],
    classified: &[(KillChainLayer, KillChainStage)],
    indices: &[usize],
) -> Option<CoordinatedCampaign> {
    let (mut ip_set, mut layer_set, mut stage_set, mut canary_set) =
        (BTreeSet::new(), BTreeSet::new(), BTreeSet::new(), BTreeSet::new());
    let (mut first_seen_ms, mut last_seen_ms) = (u64::MAX, 0u64);

    for &idx in indices {
        let Some(ev) = records.get(idx) else { continue };
        let (layer, stage) = classified.get(idx).copied().unwrap_or_else(|| classify_audit_event(ev));
        if let Some(ip) = ev.actor.ip().map(canonical_ip) { ip_set.insert(ip.to_string()); }
        if layer != KillChainLayer::ZeroRuleWaf
            && let Some(id) = ev.canary_id
        {
            canary_set.insert(encode_hex_lower(&id.0));
        }
        layer_set.insert(layer);
        stage_set.insert(stage);
        first_seen_ms = first_seen_ms.min(ev.timestamp_ms);
        last_seen_ms = last_seen_ms.max(ev.timestamp_ms);
    }

    let kernel_chain = stage_set.contains(&KillChainStage::KernelPostExploit) && stage_set.len() >= 2;
    if layer_set.len() < 2 && !kernel_chain {
        return None;
    }

    let actor_ips: Vec<String> = ip_set.into_iter().collect();
    let layers: Vec<KillChainLayer> = layer_set.into_iter().collect();
    let stages: Vec<KillChainStage> = stage_set.into_iter().collect();
    let linked_canary_ids: Vec<String> = canary_set.into_iter().collect();
    let is_critical = layers.len() >= 3
        || actor_ips.len() >= 2
        || (layers.contains(&KillChainLayer::KernelTetragon) && layers.len() >= 2);
    let severity = if is_critical { "critical" } else { "high" }.to_owned();
    let campaign_id = compute_campaign_id(&actor_ips, &layers, &linked_canary_ids);
    let summary = build_summary(&actor_ips, &layers, &linked_canary_ids, indices.len());

    Some(CoordinatedCampaign {
        campaign_id, severity, actor_ips, layers, stages, linked_canary_ids,
        event_count: indices.len(),
        first_seen_ms: if first_seen_ms == u64::MAX { 0 } else { first_seen_ms },
        last_seen_ms,
        summary,
    })
}

struct DisjointSet { parent: Vec<usize>, rank: Vec<u8> }

impl DisjointSet {
    fn new(len: usize) -> Self { Self { parent: (0..len).collect(), rank: vec![0; len] } }

    fn find(&mut self, mut x: usize) -> usize {
        while let Some(&p) = self.parent.get(x) {
            if p == x { break; }
            if let Some(&gp) = self.parent.get(p) && let Some(slot) = self.parent.get_mut(x) {
                *slot = gp;
            }
            x = p;
        }
        x
    }

    fn union(&mut self, a: usize, b: usize) {
        let (ra, rb) = (self.find(a), self.find(b));
        if ra == rb { return; }
        let (ra_rank, rb_rank) = (self.rank.get(ra).copied().unwrap_or(0), self.rank.get(rb).copied().unwrap_or(0));
        if ra_rank < rb_rank {
            if let Some(slot) = self.parent.get_mut(ra) { *slot = rb; }
        } else {
            if let Some(slot) = self.parent.get_mut(rb) { *slot = ra; }
            if ra_rank == rb_rank && let Some(slot) = self.rank.get_mut(ra) {
                *slot = slot.saturating_add(1);
            }
        }
    }
}

fn severity_rank(severity: &str) -> u8 {
    match severity { "critical" => 2, "high" => 1, _ => 0 }
}

fn hash_items(hasher: &mut blake3::Hasher, items: &[&str]) {
    hasher.update(&(items.len() as u64).to_le_bytes());
    for s in items {
        hasher.update(&(s.len() as u64).to_le_bytes());
        hasher.update(s.as_bytes());
    }
}

fn compute_campaign_id(ips: &[String], layers: &[KillChainLayer], canaries: &[String]) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(CAMPAIGN_ID_DOMAIN);
    let ip_refs: Vec<&str> = ips.iter().map(String::as_str).collect();
    let layer_refs: Vec<&str> = layers.iter().map(|l| l.as_str()).collect();
    hash_items(&mut hasher, &ip_refs);
    hash_items(&mut hasher, &layer_refs);
    if ips.is_empty() {
        let canary_refs: Vec<&str> = canaries.iter().map(String::as_str).collect();
        hash_items(&mut hasher, &canary_refs);
    }
    encode_hex_lower(hasher.finalize().as_bytes().get(..8).unwrap_or(&[]))
}

fn build_summary(ips: &[String], layers: &[KillChainLayer], canaries: &[String], n: usize) -> String {
    let chain = layers.iter().map(|l| l.as_str()).collect::<Vec<_>>().join(" -> ");
    if ips.len() >= 2 {
        format!("cross-IP coordinated campaign across {} actors and {} layers ({chain}) linked by {} canary(s) ({n} events)", ips.len(), layers.len(), canaries.len())
    } else if let Some(ip) = ips.first() {
        format!("multi-layer campaign from {ip} across {} layers ({chain}) ({n} events)", layers.len())
    } else {
        format!("multi-layer workload campaign across {} layers ({chain}) ({n} events)", layers.len())
    }
}

fn encode_hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for &b in bytes {
        if let Some(&hi) = HEX.get(usize::from(b >> 4)) { out.push(char::from(hi)); }
        if let Some(&lo) = HEX.get(usize::from(b & 0x0f)) { out.push(char::from(lo)); }
    }
    out
}
