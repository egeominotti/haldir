#![deny(unsafe_code)]
//! Every code that Haldir saves has words for the operator, and a new one is never hidden.

mod top_support;

use haldir_cli::top::timefmt::{format_minute, format_span};
use haldir_cli::top::wording::{Proof, Said, describe};
use haldir_core::{ALL_EXPLOIT_TRAP_KINDS, CanaryKind, WafFindingKind};
use top_support::*;

fn say(reason: &str, path: Option<&str>) -> Said {
    describe(&trip(1, "203.0.113.7", reason).audit(), path)
}

/// A code is `snake_case`; words for people are not.
fn is_words(said: &Said) -> bool {
    !said.short.contains('_') && !said.sentence.contains('_') && said.proof != Proof::Unknown
}

#[test]
fn every_exploit_trap_has_words() {
    for kind in ALL_EXPLOIT_TRAP_KINDS {
        let said = say(&format!("exploit_trap:{}", kind.as_str()), None);
        assert!(is_words(&said), "{}: {said:?}", kind.as_str());
    }
}

#[test]
fn every_attack_that_the_firewall_recognises_has_words() {
    use WafFindingKind::*;
    for kind in [
        SyntacticSqli, SyntacticXss, SyntacticShell, SyntacticXxe, SyntacticSsti, SyntacticNosqli, ProtocolAnomaly,
        AdaptiveRateLimit, ScriptProbeFlood, NotFoundProbeFlood, LoginBruteForce,
    ] {
        let said = say(&format!("zero_rule_waf:{}:detail:query", kind.as_str()), None);
        assert!(is_words(&said), "{}: {said:?}", kind.as_str());
    }
}

#[test]
fn every_planted_key_has_words() {
    use CanaryKind::*;
    for kind in [SemanticNonce, ApiKey, BearerToken, AwsAccessKey, SshPubKey, McpBaitTool, Route] {
        let event = trip(1, "203.0.113.7", "hard_canary_tripped").canary(1, kind).audit();
        assert!(is_words(&describe(&event, None)), "{kind:?}");
    }
}

#[test]
fn every_other_reason_has_words() {
    for reason in [
        "semantic_canary_tripped", "external_canary_ingest:falco:rule", "waf_alert:coraza:sqli:942100:/login",
        "internal_api:/admin/api/users", "decoy_service:redis:AUTH", "response_dlp:unix_passwd",
        "edge_sentinel:stealth_ai_agent:conf=0.91", "lateral_movement:ssh_pivot", "kernel_canary_tripped",
        "scanner_heuristic_drop", "decoy_probe", "honeypot_check_probe", "decoy_probe_active_containment",
        "honeypot_check_probe_active_containment", "peer_sync:node-b", "peer_anti_entropy:node-b",
        "planted_key_used_while_banned", "sealed_archive_taken", "sealed_archive_opened", "decoy_read:openapi", "decoy_read:in_tarpit",
    ] {
        assert!(is_words(&say(reason, None)), "{reason}: {:?}", say(reason, None));
    }
    assert!(!say("operator_ban_cidr:api", None).sentence.contains('_'));
    // Who reads a decoy in the tarpit was stopped before.
    let read = |what: &str| say(&format!("decoy_read:{what}"), Some("/.env")).sentence;
    assert!(read("openapi").contains("Nothing was blocked for that") && read("in_tarpit").contains("tarpit"));
    assert!(!read("in_tarpit").contains("Nothing was blocked"), "{}", read("in_tarpit"));
    // A page of another site sent the visitor, who did nothing.
    assert_eq!(say("semantic_canary_from_another_site", None).proof, Proof::Unknown);
}

#[test]
fn a_prefix_does_not_hide_the_words() {
    let plain = say("exploit_trap:log4shell_jndi", None);
    for prefix in ["shadow_", "allowlisted_", "unnamed_client_of_proxy_", "[peer:node-b] "] {
        assert_eq!(say(&format!("{prefix}exploit_trap:log4shell_jndi"), None), plain, "{prefix}");
    }
}

#[test]
fn an_unknown_code_is_shown_as_it_is() {
    let said = say("brand_new_trap:detail", None);
    assert_eq!((said.short.as_str(), said.sentence.as_str()), ("brand_new_trap:detail", "brand_new_trap:detail"));
    assert_eq!(say("exploit_trap:brand_new", None).sentence, "tried brand_new");
}

#[test]
fn the_path_is_named_and_cannot_move_the_cursor_of_the_terminal() {
    let said = say("exploit_trap:secret_file_probe", Some("/.env\u{1b}[2J\u{202e}"));
    assert_eq!(said.sentence.matches("/.env").count(), 1, "{said:?}");
    assert!(!said.sentence.chars().chain(said.short.chars()).any(|c| c.is_control() || c == '\u{202e}'), "{said:?}");
}

#[test]
fn times_are_said_as_people_say_them() {
    let spans = [(40_000, "40 s"), (3_120_000, "52 min"), (4_800_000, "1 h 20 min"), (82_800_000, "23 h"), (260_000_000, "3 days")];
    for (ms, text) in spans {
        assert_eq!(format_span(ms), text);
    }
    let noon = 1_800_014_400_000; // 2027-01-15 12:00 UTC
    assert_eq!(format_minute(noon, noon), "12:00");
    assert_eq!(format_minute(noon - 86_400_000, noon), "01-14 12:00");
    assert_eq!(format_minute(1_700_000_010_000, noon), "2023-11-14 22:13", "month and day alone would mislead");
}
