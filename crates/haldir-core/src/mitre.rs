//! Pure Sans-IO MITRE ATT&CK, MITRE ATLAS (Adversarial ML / AI Agents), and MITRE D3FEND
//! taxonomy classifier for Haldir detections, campaigns, OCSF alerts, STIX 2.1, and reports.

use std::borrow::Cow;
use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::canary::CanaryKind;
use crate::classifier::ActorClass;
use crate::correlator::{KillChainLayer, KillChainStage, classify_audit_event};
use crate::enforcement::{AuditRecord, EnforcementAction};

/// Threat or defense framework catalog backing a [`MitreRef`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MitreFramework {
    Attack,
    Atlas,
    D3fend,
}

impl MitreFramework {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Attack => "mitre_attack",
            Self::Atlas => "mitre_atlas",
            Self::D3fend => "mitre_d3fend",
        }
    }
}

/// Canonical MITRE ATT&CK, ATLAS, or D3FEND technique reference.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct MitreRef {
    pub id: Cow<'static, str>,
    pub name: Cow<'static, str>,
    pub tactic: Cow<'static, str>,
    pub framework: MitreFramework,
}

impl MitreRef {
    pub const fn borrowed(
        id: &'static str,
        name: &'static str,
        tactic: &'static str,
        framework: MitreFramework,
    ) -> Self {
        Self {
            id: Cow::Borrowed(id),
            name: Cow::Borrowed(name),
            tactic: Cow::Borrowed(tactic),
            framework,
        }
    }
}

// MITRE ATT&CK Enterprise techniques
pub const T1190: MitreRef = MitreRef::borrowed("T1190", "Exploit Public-Facing Application", "Initial Access", MitreFramework::Attack);
pub const T1595_002: MitreRef = MitreRef::borrowed("T1595.002", "Vulnerability Scanning", "Reconnaissance", MitreFramework::Attack);
pub const T1595_003: MitreRef = MitreRef::borrowed("T1595.003", "Wordlist Scanning", "Reconnaissance", MitreFramework::Attack);
pub const T1505_003: MitreRef = MitreRef::borrowed("T1505.003", "Web Shell", "Persistence", MitreFramework::Attack);
pub const T1552_001: MitreRef = MitreRef::borrowed("T1552.001", "Credentials In Files", "Credential Access", MitreFramework::Attack);
pub const T1110: MitreRef = MitreRef::borrowed("T1110", "Brute Force", "Credential Access", MitreFramework::Attack);
pub const T1059: MitreRef = MitreRef::borrowed("T1059", "Command and Scripting Interpreter", "Execution", MitreFramework::Attack);
pub const T1059_004: MitreRef = MitreRef::borrowed("T1059.004", "Unix Shell", "Execution", MitreFramework::Attack);
pub const T1021_004: MitreRef = MitreRef::borrowed("T1021.004", "SSH", "Lateral Movement", MitreFramework::Attack);
pub const T1046: MitreRef = MitreRef::borrowed("T1046", "Network Service Discovery", "Discovery", MitreFramework::Attack);
pub const T1071_001: MitreRef = MitreRef::borrowed("T1071.001", "Web Protocols", "Command and Control", MitreFramework::Attack);
pub const T1041: MitreRef = MitreRef::borrowed("T1041", "Exfiltration Over C2 Channel", "Exfiltration", MitreFramework::Attack);
pub const T1068: MitreRef = MitreRef::borrowed("T1068", "Exploitation for Privilege Escalation", "Privilege Escalation", MitreFramework::Attack);
pub const T1055: MitreRef = MitreRef::borrowed("T1055", "Process Injection", "Defense Evasion", MitreFramework::Attack);
pub const T1574_006: MitreRef = MitreRef::borrowed("T1574.006", "Dynamic Linker Hijacking", "Persistence", MitreFramework::Attack);
pub const T1548_003: MitreRef = MitreRef::borrowed("T1548.003", "Sudo and Sudo Caching", "Privilege Escalation", MitreFramework::Attack);
pub const T1053_003: MitreRef = MitreRef::borrowed("T1053.003", "Cron", "Persistence", MitreFramework::Attack);
pub const T1543_002: MitreRef = MitreRef::borrowed("T1543.002", "Systemd Service", "Persistence", MitreFramework::Attack);
pub const T1572: MitreRef = MitreRef::borrowed("T1572", "Protocol Tunneling", "Command and Control", MitreFramework::Attack);

// MITRE ATLAS techniques (AI / LLM & Autonomous Agent threats)
pub const AML_T0051: MitreRef = MitreRef::borrowed("AML.T0051", "LLM Prompt Injection", "Execution", MitreFramework::Atlas);
pub const AML_T0054: MitreRef = MitreRef::borrowed("AML.T0054", "LLM Jailbreak", "Defense Evasion", MitreFramework::Atlas);
pub const AML_T0040: MitreRef = MitreRef::borrowed("AML.T0040", "Automated AI Recon & Inference", "Reconnaissance", MitreFramework::Atlas);

// MITRE D3FEND defensive countermeasures
pub const D3_DTP: MitreRef = MitreRef::borrowed("D3-DTP", "Decoy Network Resource", "Deceive", MitreFramework::D3fend);
pub const D3_DC: MitreRef = MitreRef::borrowed("D3-DC", "Decoy Credentials", "Deceive", MitreFramework::D3fend);
pub const D3_ITF: MitreRef = MitreRef::borrowed("D3-ITF", "Inbound Traffic Filtering", "Isolate", MitreFramework::D3fend);
pub const D3_NTA: MitreRef = MitreRef::borrowed("D3-NTA", "Network Traffic Analysis", "Detect", MitreFramework::D3fend);

/// Deterministically classifies a Haldir [`AuditRecord`] into deduplicated MITRE ATT&CK,
/// MITRE ATLAS, and MITRE D3FEND references.
pub fn classify_audit_mitre(ev: &AuditRecord) -> Vec<MitreRef> {
    let mut set = BTreeSet::new();
    let (layer, stage) = classify_audit_event(ev);
    let r = ev.reason.to_ascii_lowercase();
    let d = ev.decision.to_ascii_lowercase();

    classify_reason_specifics(&r, &d, &mut set);
    classify_canary_kind(ev.canary_kind, &mut set);
    classify_layer_and_stage(layer, stage, &mut set);

    if ev.actor_class == ActorClass::AiAgent {
        set.insert(AML_T0040);
        set.insert(D3_DTP);
    }
    if d.contains("tarpit") {
        set.insert(D3_DTP);
    }
    if d.contains("block") || d.contains("drop") {
        set.insert(D3_ITF);
    }
    set.into_iter().collect()
}

/// Maps an outbound [`EnforcementAction`] (and optional reason string) to MITRE references
/// for OCSF 1.1.0 `attacks[]` enrichment.
pub fn classify_action_mitre(action: &EnforcementAction, reason: Option<&str>) -> Vec<MitreRef> {
    let mut set = BTreeSet::new();
    if let Some(raw) = reason {
        classify_reason_specifics(&raw.to_ascii_lowercase(), "", &mut set);
    }
    match action {
        EnforcementAction::DropIp { .. } | EnforcementAction::DropCidr { .. } => {
            set.insert(T1190);
            set.insert(D3_ITF);
        }
        EnforcementAction::TarpitIp { .. } | EnforcementAction::TarpitCidr { .. } => {
            set.insert(T1595_002);
            set.insert(AML_T0040);
            set.insert(D3_DTP);
        }
        EnforcementAction::RevokeCredential { .. } => {
            set.insert(T1552_001);
            set.insert(D3_DC);
        }
        EnforcementAction::IsolateWorkload { .. } => {
            set.insert(T1068);
            set.insert(D3_ITF);
        }
        EnforcementAction::AuditOnly { reason: r } => {
            classify_reason_specifics(&r.to_ascii_lowercase(), "audit", &mut set);
            set.insert(D3_NTA);
        }
    }
    set.into_iter().collect()
}

/// Maps a multi-layer campaign's `(layers, stages)` summary into MITRE references.
pub fn classify_campaign_mitre(
    layers: &[KillChainLayer],
    stages: &[KillChainStage],
) -> Vec<MitreRef> {
    let mut set = BTreeSet::new();
    for &layer in layers {
        for &stage in stages {
            classify_layer_and_stage(layer, stage, &mut set);
        }
    }
    set.into_iter().collect()
}

fn classify_reason_specifics(r: &str, d: &str, out: &mut BTreeSet<MitreRef>) {
    if r.contains("webshell") || r.contains("script_probe") {
        out.insert(T1505_003);
        out.insert(T1595_003);
    }
    if r.contains("secret_file") || r.contains("env") || r.contains("git") || r.contains("htpasswd") {
        out.insert(T1552_001);
        out.insert(D3_DC);
    }
    if r.contains("log4shell") || r.contains("jndi") || r.contains("sqli") || r.contains("xss")
        || r.contains("ssti") || r.contains("xxe") || r.contains("nosqli") || r.contains("php_wrapper")
        || r.contains("ssrf") || r.contains("oast") || r.contains("path_traversal")
    {
        out.insert(T1190);
        out.insert(D3_ITF);
    }
    if r.contains("shellshock") || r.contains("command_injection") || r.contains("shell") {
        out.insert(T1059);
    }
    if r.contains("login") || r.contains("brute") {
        out.insert(T1110);
    }
    if r.contains("response_dlp") {
        out.insert(T1041);
        out.insert(D3_NTA);
    }
    if r.contains("prompt_injection") || r.contains("unicode_instruction") || r.contains("mcp_tool_poisoning") || r.contains("ai_guard") {
        out.insert(AML_T0051);
        out.insert(AML_T0054);
        out.insert(D3_ITF);
    }
    if r.contains("beacon") {
        out.insert(T1595_002);
        out.insert(AML_T0040);
        out.insert(D3_NTA);
    }
    if r.contains("suspicious_user_agent") || r.contains("c2") {
        out.insert(T1071_001);
    }
    if r.contains("not_found_probe") || r.contains("rate_limit") {
        out.insert(T1595_003);
    }
    if r.contains("ld_so_preload") || r.contains("ld.so.preload") {
        out.insert(T1574_006);
    }
    if r.contains("sudoers") {
        out.insert(T1548_003);
    }
    if r.contains("cron") {
        out.insert(T1053_003);
    }
    if r.contains("systemd") {
        out.insert(T1543_002);
    }
    if r.contains("ptrace") {
        out.insert(T1055);
    }
    if r.contains("setuid") || r.contains("privesc") {
        out.insert(T1068);
    }
    if r.contains("egress") || r.contains("tunnel") || r.contains("reverse_shell") {
        out.insert(T1572);
        out.insert(T1059_004);
    }
    if r.contains("ssh") || r.contains("lateral") || d.contains("ssh") {
        out.insert(T1021_004);
        out.insert(T1059_004);
    }
}

fn classify_canary_kind(kind: Option<CanaryKind>, out: &mut BTreeSet<MitreRef>) {
    match kind {
        Some(CanaryKind::McpBaitTool) => {
            out.insert(AML_T0051);
            out.insert(AML_T0040);
            out.insert(D3_DTP);
        }
        Some(CanaryKind::SemanticNonce | CanaryKind::Route) => {
            out.insert(T1595_002);
            out.insert(D3_DTP);
        }
        Some(CanaryKind::AwsAccessKey | CanaryKind::BearerToken | CanaryKind::ApiKey | CanaryKind::SshPubKey) => {
            out.insert(T1552_001);
            out.insert(D3_DC);
        }
        None => {}
    }
}

fn classify_layer_and_stage(layer: KillChainLayer, stage: KillChainStage, out: &mut BTreeSet<MitreRef>) {
    match layer {
        KillChainLayer::HttpCanary => {
            out.insert(T1595_002);
            out.insert(D3_DTP);
        }
        KillChainLayer::ZeroRuleWaf => {
            out.insert(T1190);
            out.insert(D3_ITF);
        }
        KillChainLayer::InternalApiDecoy => {
            out.insert(T1046);
            out.insert(D3_DTP);
        }
        KillChainLayer::SshHoneypot => {
            out.insert(T1021_004);
            out.insert(D3_DTP);
        }
        KillChainLayer::DecoyService => {
            out.insert(T1046);
            out.insert(T1552_001);
            out.insert(D3_DTP);
        }
        KillChainLayer::EdgeSentinel => {
            out.insert(T1595_002);
            out.insert(D3_NTA);
        }
        KillChainLayer::KernelTetragon => {
            out.insert(T1068);
            out.insert(D3_NTA);
        }
    }
    match stage {
        KillChainStage::Recon => { out.insert(T1595_002); }
        KillChainStage::Exploitation => { out.insert(T1190); }
        KillChainStage::CredentialHarvest => { out.insert(T1552_001); }
        KillChainStage::LateralMovement => { out.insert(T1021_004); }
        KillChainStage::KernelPostExploit => { out.insert(T1068); }
    }
}
