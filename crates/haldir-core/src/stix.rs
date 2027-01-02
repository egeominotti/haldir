//! Pure Sans-IO STIX 2.1 Bundle exporter for Haldir threat intelligence & MITRE mappings.
//!
//! Emits deterministic, allowlist-filtered STIX 2.1 JSON (`identity`, `indicator`,
//! `attack-pattern`, `relationship`) directly ingestible by MISP, OpenCTI, Microsoft Sentinel,
//! Splunk, and Elastic SIEM.

use std::collections::BTreeSet;
use std::fmt::Write as _;

use ipnet::IpNet;
use serde_json::{Value, json};

use crate::actor::canonical_net;
use crate::edl::{EdlEntry, EdlFamily, EdlVerdictFilter, edl_entry_permitted};
use crate::enforcement::AuditRecord;
use crate::mitre::{MitreFramework, MitreRef, classify_audit_mitre};

const STIX_ID_DOMAIN: &[u8] = b"haldir-stix21-uuid-v1\0";

/// Pure Sans-IO inputs to render a deterministic STIX 2.1 Bundle.
pub struct StixBundleInput<'a> {
    pub node_label: &'a str,
    pub now_ms: u64,
    pub entries: &'a [EdlEntry],
    pub allowlist: &'a [IpNet],
    pub audit_events: &'a [AuditRecord],
}

/// Renders a deterministic, allowlist-safe STIX 2.1 Bundle JSON document, an 8-byte BLAKE3 ETag
/// digest, and the exact count of emitted `indicator` objects.
pub fn render_stix_bundle(input: &StixBundleInput<'_>) -> (String, [u8; 8], usize) {
    let created = format_stix_timestamp(input.now_ms);
    let identity_id = stix_uuid("identity", &format!("haldir-node:{}", input.node_label));
    let mut objects: Vec<Value> = Vec::new();
    objects.push(json!({
        "type": "identity",
        "spec_version": "2.1",
        "id": identity_id,
        "created": created,
        "modified": created,
        "name": format!("Haldir ({})", input.node_label),
        "identity_class": "system",
    }));

    // Collect deduplicated, allowlist-filtered indicators.
    let mut permitted: Vec<(IpNet, bool)> = input
        .entries
        .iter()
        .filter_map(|&entry| {
            edl_entry_permitted(entry, input.allowlist, EdlFamily::All, EdlVerdictFilter::All)
                .map(|net| (net, entry.is_drop))
        })
        .collect();
    permitted.sort_unstable_by(|a, b| a.0.to_string().cmp(&b.0.to_string()).then_with(|| b.1.cmp(&a.1)));
    permitted.dedup_by(|a, b| a.0 == b.0);

    // Collect MITRE ATT&CK / ATLAS techniques from audit events, keyed by canonical IP as well as global.
    let mut global_mitre: BTreeSet<MitreRef> = BTreeSet::new();
    let mut per_net_mitre: Vec<(IpNet, Vec<MitreRef>)> = Vec::new();
    for ev in input.audit_events {
        let techs: Vec<MitreRef> = classify_audit_mitre(ev)
            .into_iter()
            .filter(|r| matches!(r.framework, MitreFramework::Attack | MitreFramework::Atlas))
            .collect();
        for t in &techs {
            global_mitre.insert(t.clone());
        }
        if let Some(ip) = ev.actor.ip() {
            let net = canonical_net(IpNet::from(ip)).trunc();
            per_net_mitre.push((net, techs));
        }
    }

    // Emit STIX 2.1 attack-pattern objects for every observed ATT&CK/ATLAS technique.
    let mut ap_ids: Vec<(MitreRef, String)> = Vec::new();
    for tech in &global_mitre {
        let ap_id = stix_uuid("attack-pattern", &format!("{}:{}", tech.framework.as_str(), tech.id));
        let source_name = if tech.framework == MitreFramework::Atlas { "mitre-atlas" } else { "mitre-attack" };
        let url = if tech.framework == MitreFramework::Atlas {
            format!("https://atlas.mitre.org/techniques/{}", tech.id)
        } else {
            format!("https://attack.mitre.org/techniques/{}", tech.id.replace('.', "/"))
        };
        objects.push(json!({
            "type": "attack-pattern",
            "spec_version": "2.1",
            "id": ap_id,
            "created": created,
            "modified": created,
            "created_by_ref": identity_id,
            "name": format!("{} ({})", tech.name, tech.id),
            "external_references": [{
                "source_name": source_name,
                "external_id": tech.id,
                "url": url,
            }],
            "kill_chain_phases": [{
                "kill_chain_name": source_name,
                "phase_name": tech.tactic.to_ascii_lowercase().replace(' ', "-"),
            }],
        }));
        ap_ids.push((tech.clone(), ap_id));
    }

    // Emit STIX 2.1 indicator objects and `indicates` relationships to matched attack patterns.
    let indicator_count = permitted.len();
    for (net, is_drop) in &permitted {
        let pattern = stix_network_pattern(*net);
        let ind_id = stix_uuid("indicator", &pattern);
        let verdict = if *is_drop { "drop" } else { "tarpit" };
        objects.push(json!({
            "type": "indicator",
            "spec_version": "2.1",
            "id": ind_id,
            "created": created,
            "modified": created,
            "created_by_ref": identity_id,
            "name": format!("Haldir {verdict}: {net}"),
            "indicator_types": ["malicious-activity"],
            "pattern": pattern,
            "pattern_type": "stix",
            "valid_from": created,
            "confidence": if *is_drop { 90 } else { 80 },
            "labels": ["haldir", verdict],
        }));

        let mut linked: BTreeSet<String> = BTreeSet::new();
        for (ev_net, techs) in &per_net_mitre {
            if net.contains(&ev_net.addr()) {
                for tech in techs {
                    if let Some((_, ap_id)) = ap_ids.iter().find(|(t, _)| t == tech) {
                        linked.insert(ap_id.clone());
                    }
                }
            }
        }
        for ap_id in linked {
            let rel_id = stix_uuid("relationship", &format!("{ind_id}:indicates:{ap_id}"));
            objects.push(json!({
                "type": "relationship",
                "spec_version": "2.1",
                "id": rel_id,
                "created": created,
                "modified": created,
                "created_by_ref": identity_id,
                "relationship_type": "indicates",
                "source_ref": ind_id,
                "target_ref": ap_id,
            }));
        }
    }

    let bundle_seed = format!("bundle:{}:{indicator_count}:{}", input.node_label, ap_ids.len());
    let bundle = json!({
        "type": "bundle",
        "id": stix_uuid("bundle", &bundle_seed),
        "spec_version": "2.1",
        "objects": objects,
    });
    let body = serde_json::to_string_pretty(&bundle).unwrap_or_else(|_| "{\"type\":\"bundle\",\"spec_version\":\"2.1\",\"objects\":[]}".to_owned()) + "\n";

    // ETag hashes only stable indicator/pattern content (excluding `now_ms` timestamps) so `If-None-Match` caches cleanly.
    let mut etag_hasher = blake3::Hasher::new();
    etag_hasher.update(STIX_ID_DOMAIN);
    for (net, is_drop) in &permitted {
        etag_hasher.update(net.to_string().as_bytes());
        etag_hasher.update(&[u8::from(*is_drop)]);
    }
    for (tech, _) in &ap_ids {
        etag_hasher.update(tech.id.as_bytes());
    }
    let digest = etag_hasher.finalize();
    let mut etag = [0u8; 8];
    etag.copy_from_slice(&digest.as_bytes()[..8]);
    (body, etag, indicator_count)
}

fn stix_network_pattern(net: IpNet) -> String {
    match net {
        IpNet::V4(v4) if v4.prefix_len() == 32 => format!("[ipv4-addr:value = '{}']", v4.addr()),
        IpNet::V4(v4) => format!("[ipv4-addr:value ISSUBSET '{}']", v4.trunc()),
        IpNet::V6(v6) if v6.prefix_len() == 128 => format!("[ipv6-addr:value = '{}']", v6.addr()),
        IpNet::V6(v6) => format!("[ipv6-addr:value ISSUBSET '{}']", v6.trunc()),
    }
}

/// Deterministic RFC-4122 v5-formatted STIX 2.1 object UUID derived via BLAKE3.
fn stix_uuid(stix_type: &str, seed: &str) -> String {
    let mut h = blake3::Hasher::new();
    h.update(STIX_ID_DOMAIN);
    h.update(stix_type.as_bytes());
    h.update(&[0]);
    h.update(seed.as_bytes());
    let mut b = [0u8; 16];
    b.copy_from_slice(&h.finalize().as_bytes()[..16]);
    b[6] = (b[6] & 0x0f) | 0x50;
    b[8] = (b[8] & 0x3f) | 0x80;
    let mut out = String::with_capacity(stix_type.len() + 38);
    let _ = write!(
        out,
        "{stix_type}--{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7], b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]
    );
    out
}

fn format_stix_timestamp(unix_ms: u64) -> String {
    let total_secs = unix_ms / 1_000;
    let ms = unix_ms % 1_000;
    let day_secs = total_secs % 86_400;
    let z = (total_secs / 86_400).min(3_652_059) as i64 + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(m <= 2);
    format!(
        "{year:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}.{ms:03}Z",
        day_secs / 3_600,
        (day_secs % 3_600) / 60,
        day_secs % 60
    )
}
