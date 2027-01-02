use std::collections::BTreeMap;
use std::fmt::Write as _;

use haldir_core::{AuditRecord, MitreFramework, MitreRef, classify_audit_mitre};
use serde::Serialize;

/// Aggregated MITRE ATT&CK, ATLAS, or D3FEND technique count across a forensic report window.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MitreCoverageEntry {
    pub id: String,
    pub name: String,
    pub tactic: String,
    pub framework: MitreFramework,
    pub event_count: usize,
}

/// Counts every MITRE ATT&CK, ATLAS, and D3FEND technique observed across `records`.
pub(crate) fn summarize_mitre_coverage(records: &[AuditRecord]) -> Vec<MitreCoverageEntry> {
    let mut counts: BTreeMap<MitreRef, usize> = BTreeMap::new();
    for ev in records {
        for tech in classify_audit_mitre(ev) {
            *counts.entry(tech).or_insert(0) += 1;
        }
    }
    let mut out: Vec<MitreCoverageEntry> = counts
        .into_iter()
        .map(|(tech, event_count)| MitreCoverageEntry {
            id: tech.id.into_owned(),
            name: tech.name.into_owned(),
            tactic: tech.tactic.into_owned(),
            framework: tech.framework,
            event_count,
        })
        .collect();
    out.sort_by(|a, b| b.event_count.cmp(&a.event_count).then_with(|| a.id.cmp(&b.id)));
    out
}

/// Appends the Markdown MITRE ATT&CK / ATLAS & D3FEND Coverage table when techniques exist.
pub(crate) fn write_mitre_section(out: &mut String, coverage: &[MitreCoverageEntry]) {
    if coverage.is_empty() {
        return;
    }
    let _ = writeln!(out, "## MITRE ATT&CK, ATLAS & D3FEND Coverage\n");
    let _ = writeln!(out, "| Framework | Technique ID | Technique | Tactic | Events |");
    let _ = writeln!(out, "| --- | --- | --- | --- | ---: |");
    for entry in coverage {
        let _ = writeln!(
            out,
            "| `{}` | `{}` | {} | {} | {} |",
            entry.framework.as_str(),
            entry.id,
            entry.name,
            entry.tactic,
            entry.event_count,
        );
    }
    let _ = writeln!(out);
}
