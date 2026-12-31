//! Operator-friendly wording for kernel (Tetragon) audit events.

use haldir_core::{AuditRecord, EnforcementAction};

use super::wording::{Proof, Said};

fn said(short: &str, sentence: impl Into<String>, proof: Proof) -> Said {
    Said { short: short.to_owned(), sentence: sentence.into(), proof }
}

/// Describes `kernel_canary_tripped` / `kernel_canary` events using parenthesized `rule=` / `hook=`
/// metadata and whether the event was detect-only (`AuditOnly`) or enforcing.
pub(super) fn describe_kernel(event: &AuditRecord, code: &str) -> Said {
    let meta = code
        .split_once('(')
        .map(|(_, rest)| rest.trim_end_matches(')').trim())
        .unwrap_or("");
    let hook = field_value(meta, "hook");
    let rule = field_value(meta, "rule");
    let detect_only = is_detect_only(event, hook, rule);
    let suffix = if detect_only { ". Nothing was blocked for that" } else { "" };

    match hook {
        Some(h) if h.contains("bprm_check") || h.contains("execve") => said(
            "unexpected program",
            format!("ran an unexpected program watched by the kernel{suffix}"),
            Proof::Pattern,
        ),
        Some(h) if h.contains("tcp_connect") || h.contains("tcp_v4_connect") || h.contains("tcp_v6_connect") => {
            said(
                "outbound connection",
                format!("opened an outbound network connection watched by the kernel{suffix}"),
                Proof::Pattern,
            )
        }
        Some(h) if h.contains("ptrace") => said(
            "process ptrace",
            format!("tried to attach to another process with ptrace{suffix}"),
            Proof::Pattern,
        ),
        Some(h) if h.contains("setuid") || h.contains("setresuid") || h.contains("setgid") || h.contains("commit_creds") => {
            said(
                "privilege change",
                format!("tried to change process privileges in the kernel{suffix}"),
                Proof::Pattern,
            )
        }
        Some(h) if h.contains("memfd_create") => said(
            "in-memory program",
            format!("created an in-memory executable via memfd{suffix}"),
            Proof::Pattern,
        ),
        Some(h) if h.contains("file_open") || h.contains("inode_") => {
            if detect_only && rule.is_some_and(|r| !r.contains("canary")) {
                said(
                    "kernel rule",
                    "matched a detect-only kernel rule. Nothing was blocked for that",
                    Proof::Pattern,
                )
            } else {
                watched_file()
            }
        }
        Some(_) => said(
            "kernel rule",
            format!("matched a kernel security rule{suffix}"),
            Proof::Pattern,
        ),
        None if detect_only => said(
            "kernel rule",
            "matched a detect-only kernel rule. Nothing was blocked for that",
            Proof::Pattern,
        ),
        None if rule.is_some_and(|r| !r.contains("canary")) => said(
            "kernel rule",
            "matched a kernel security rule",
            Proof::Pattern,
        ),
        None => watched_file(),
    }
}

fn watched_file() -> Said {
    said(
        "watched file",
        "ran a program that touched a file under watch in the kernel",
        Proof::Trap,
    )
}

fn is_detect_only(event: &AuditRecord, hook: Option<&str>, rule: Option<&str>) -> bool {
    match &event.action {
        Some(EnforcementAction::AuditOnly { reason }) if reason.starts_with("kernel_policy_detected:") => true,
        Some(EnforcementAction::AuditOnly { .. }) => hook.is_some() || rule.is_some(),
        _ => false,
    }
}

fn field_value<'a>(meta: &'a str, key: &str) -> Option<&'a str> {
    let prefix = format!("{key}=");
    meta.split_whitespace()
        .find_map(|tok| tok.strip_prefix(&prefix))
        .map(|val| val.trim_end_matches([')', ',', ';']))
        .filter(|val| !val.is_empty())
}
