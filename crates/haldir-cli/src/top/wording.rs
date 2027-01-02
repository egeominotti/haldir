//! What the codes of a saved event mean, in words an operator understands without the manual.

use haldir_core::{AuditRecord, CanaryKind};

use super::sanitize::clean_text;

/// How much an event proves about whoever caused it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Proof {
    /// People never see the trap.
    Trap,
    /// The request looks like an attack.
    Pattern,
    /// Many people behind one address can reach the limit.
    Volume,
    /// The guess of a model.
    Estimate,
    /// Another system or node says so.
    Reported(String),
    /// Nothing at all, or no words for this code.
    Unknown,
}

impl Proof {
    pub fn text(&self) -> String {
        match self {
            Self::Trap => "strong: people do not see this trap".to_owned(),
            Self::Pattern => "good: it looks like an attack. If this may be a customer, check the request".to_owned(),
            Self::Volume => "weak: many people behind one address can reach this limit together".to_owned(),
            Self::Estimate => "weak: a model guessed it from the timing of the requests".to_owned(),
            Self::Reported(by) => format!("as good as {by}, which reported it"),
            Self::Unknown => String::new(),
        }
    }
}

/// One event in words.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Said {
    /// Two or three words for a list: `hidden link`.
    pub short: String,
    /// What the attacker did, to be read after their address: `opened a hidden link`.
    pub sentence: String,
    pub proof: Proof,
}

fn said(short: &str, sentence: impl Into<String>, proof: Proof) -> Said {
    Said { short: short.to_owned(), sentence: sentence.into(), proof }
}

/// The code without what was put in front of it: the node of a peer, shadow mode, the allowlist.
pub(crate) fn bare_code(reason: &str) -> &str {
    let own = reason.strip_prefix("[peer:").and_then(|rest| rest.split_once("] ")).map_or(reason, |(_, own)| own);
    ["shadow_", "allowlisted_", "unnamed_client_of_proxy_"]
        .into_iter()
        .find_map(|prefix| own.strip_prefix(prefix))
        .unwrap_or(own)
}

/// A code without words is shown as it is. Everything that comes from outside is cleaned.
pub fn describe(event: &AuditRecord, path: Option<&str>) -> Said {
    let reason = clean_text(&event.reason);
    let code = bare_code(&reason);
    let path = path.map(clean_text);
    let path = path.as_deref();
    let on = path.map(|path| format!(" on {path}")).unwrap_or_default();
    let (family, detail) = code.split_once(':').unwrap_or((code, ""));
    let mut details = detail.split(':');
    let first = details.next().unwrap_or_default();
    // The kernel puts the rule in brackets behind the code.
    match family.split(" (").next().unwrap_or(family) {
        "semantic_canary_tripped" | "semantic_canary" => {
            said("hidden link", "opened a hidden link that no page shows to people", Proof::Trap)
        }
        "semantic_canary_from_another_site" => said(
            "hidden link, sent by another site",
            "was sent to a hidden link by a page of another site, so it did nothing wrong",
            Proof::Unknown,
        ),
        "hard_canary_tripped" | "hard_canary" => planted(event.canary_kind, path),
        "planted_key_used_while_banned" => {
            let used = planted(event.canary_kind, path);
            Said { sentence: format!("{} while it was banned", used.sentence), ..used }
        }
        "sealed_archive_taken" => said(
            "fake database copy",
            "downloaded the encrypted copy of a database that Haldir invented",
            Proof::Trap,
        ),
        "sealed_archive_opened" => said(
            "opened the fake copy",
            format!("used a fake {} that stands only in the encrypted copy of the invented database, so somebody has opened it", event.canary_kind.map_or("token", key_name)),
            Proof::Trap,
        ),
        "decoy_read" if first == "in_tarpit" => {
            said(path.unwrap_or("decoy"), format!("read a decoy with fake keys{on} while it was in the tarpit"), Proof::Pattern)
        }
        "decoy_read" => said(
            path.unwrap_or("decoy"),
            format!("read a decoy with fake keys{on}. Nothing was blocked for that"),
            Proof::Pattern,
        ),
        "external_canary_ingest" => {
            said("planted key", format!("used a planted key, as {first} reported"), Proof::Trap)
        }
        "exploit_trap" => exploit(first, path, &on),
        "zero_rule_waf" => attack(first, &on),
        "waf_alert" => {
            let what = details.next().unwrap_or("attack");
            let sentence = format!("was reported by {first} for {what}{on}");
            Said { short: format!("{what} ({first})"), sentence, proof: Proof::Reported(first.to_owned()) }
        }
        "internal_api" => said("fake internal API", format!("read the fake internal API {detail}"), Proof::Trap),
        "decoy_service" => {
            let service = service_name(first);
            let sentence = format!("connected to the fake {service}, which no real program uses");
            Said { short: format!("fake {service}"), sentence, proof: Proof::Trap }
        }
        "response_dlp" => {
            let leak = leak_name(first);
            let sentence = format!("got your site to answer with {leak}{on}. Haldir held the answer back");
            Said { short: "data leak".to_owned(), sentence, proof: Proof::Pattern }
        }
        "edge_sentinel" => {
            let class = class_name(first);
            let sure = details
                .find_map(|part| part.strip_prefix("conf="))
                .and_then(|share| share.parse::<f64>().ok())
                .map(|share| format!(", {:.0}% sure", share * 100.0))
                .unwrap_or_default();
            said(&format!("{class}, by its timing"), format!("behaved like {class}{sure}"), Proof::Estimate)
        }
        "lateral_movement" => said("moves in the shell", lateral(first), Proof::Trap),
        "kernel_canary_tripped" | "kernel_canary" => super::wording_kernel::describe_kernel(event, code),
        "scanner_heuristic_drop" => {
            said("scan of decoys", "asked for many decoy pages in a short time", Proof::Pattern)
        }
        "decoy_probe" => said("decoy page", format!("asked for a decoy page{on}"), Proof::Pattern),
        "honeypot_check_probe" => {
            said("honeypot test", "tested whether this is a honeypot", Proof::Trap)
        }
        "decoy_probe_active_containment" | "honeypot_check_probe_active_containment" => {
            said("came back", "came back while it was held", Proof::Pattern)
        }
        "peer_sync" | "peer_anti_entropy" => said(
            "ban from another node",
            format!("was banned by the node {first}, which shared the ban"),
            Proof::Reported(format!("the node {first}")),
        ),
        "operator_ban_cidr" => said("operator", "was banned by an operator", Proof::Unknown),
        _ => said(code, code, Proof::Unknown),
    }
}

fn planted(kind: Option<CanaryKind>, path: Option<&str>) -> Said {
    let key = |name: &str| {
        said(&format!("fake {name}"), format!("used a fake {name} that Haldir had planted"), Proof::Trap)
    };
    match kind {
        Some(CanaryKind::Route) => said(
            path.unwrap_or("trap page"),
            format!("asked for {}, which exists only as a trap", path.unwrap_or("a page")),
            Proof::Trap,
        ),
        Some(CanaryKind::McpBaitTool) => {
            said("bait tool", "called a tool that exists only to catch AI agents", Proof::Trap)
        }
        kind => key(kind.map_or("token", key_name)),
    }
}

/// What a planted key pretends to be.
pub(crate) const fn key_name(kind: CanaryKind) -> &'static str {
    match kind {
        CanaryKind::BearerToken => "access token",
        CanaryKind::ApiKey => "API key",
        CanaryKind::AwsAccessKey => "AWS key",
        CanaryKind::SshPubKey => "SSH key",
        _ => "token",
    }
}

fn exploit(tag: &str, path: Option<&str>, on: &str) -> Said {
    match tag {
        "secret_file_probe" => said(
            path.unwrap_or("secret file"),
            format!("asked for {}, where secrets are kept, and got a decoy", path.unwrap_or("a file")),
            Proof::Pattern,
        ),
        "webshell_probe" => said(
            path.unwrap_or("backdoor"),
            format!("looked for a backdoor that others left{on}"),
            Proof::Pattern,
        ),
        "ssrf_cloud_metadata" => said(
            "cloud keys",
            format!("tried to read the keys of the cloud server through your site{on}"),
            Proof::Pattern,
        ),
        other => said(exploit_name(other), format!("tried {}{on}", exploit_name(other)), Proof::Pattern),
    }
}

pub(crate) fn exploit_name(tag: &str) -> &str {
    match tag {
        "secret_file_probe" => "secret files",
        "webshell_probe" => "backdoors that others left",
        "ssrf_cloud_metadata" => "keys of the cloud server",
        "log4shell_jndi" => "Log4Shell",
        "shellshock" => "Shellshock",
        "php_wrapper" => "PHP file inclusion",
        "structural_sqli" => "SQL injection",
        "command_injection_gadget" => "command injection",
        "path_traversal_lfi" => "path traversal",
        "ssti_template" => "template injection",
        "xxe_entity" => "XML entity injection",
        "oast_callback_probe" => "out-of-band callback (OAST)",
        other => other,
    }
}

fn attack(kind: &str, on: &str) -> Said {
    let tried = |name: &str| said(name, format!("tried {name}{on}"), Proof::Pattern);
    match kind {
        "syntactic_sqli" => tried("SQL injection"),
        "syntactic_xss" => tried("script injection (XSS)"),
        "syntactic_shell" => tried("command injection"),
        "syntactic_xxe" => tried("XML entity injection"),
        "syntactic_ssti" => tried("template injection"),
        "syntactic_nosqli" => tried("NoSQL injection"),
        "protocol_anomaly" => {
            said("malformed request", format!("sent a malformed request{on}"), Proof::Pattern)
        }
        "adaptive_rate_limit" => {
            said("too many requests", "sent more requests than the limit allows", Proof::Volume)
        }
        "script_probe_flood" => {
            said("scan for scripts", "asked for many different scripts, like a scanner", Proof::Pattern)
        }
        "not_found_probe_flood" => {
            said("scan for pages", "asked for many pages that do not exist, like a scanner", Proof::Pattern)
        }
        "login_brute_force" => {
            said("too many logins", format!("tried to log in too many times{on}"), Proof::Volume)
        }
        "suspicious_user_agent" => tried("an offensive scanner or C2 User-Agent"),
        "prompt_injection" => tried("LLM prompt injection"),
        "unicode_instruction_smuggling" => tried("hidden Unicode instruction smuggling"),
        "mcp_tool_poisoning" => tried("MCP tool poisoning"),
        other => tried(other),
    }
}

fn service_name(service: &str) -> &str {
    match service {
        "redis" => "Redis",
        "mysql" => "MySQL",
        "postgres" | "postgresql" => "PostgreSQL",
        "elastic" | "elasticsearch" => "Elasticsearch",
        other => other,
    }
}

fn leak_name(kind: &str) -> &str {
    match kind {
        "unix_passwd" => "a list of system users",
        "unix_shadow" => "a list of password hashes",
        "private_key_pem" => "a private key",
        "app_config_secret" => "a configuration file with secrets",
        "proc_environ" => "the settings of a running program",
        "command_output" => "the output of a system command",
        other => other,
    }
}

fn class_name(class: &str) -> &str {
    match class {
        "stealth_ai_agent" => "a hidden AI agent",
        "evasive_scraper" => "a scraper",
        "slow_attack" => "a slow attack",
        "benign_human" => "a person",
        other => other,
    }
}

fn lateral(signal: &str) -> String {
    let what = match signal {
        "ssh_pivot" => "tried to reach other machines over SSH",
        "db_pivot" => "tried to reach a database",
        "redis_pivot" => "tried to reach a Redis server",
        "net_pivot" => "tried to open network connections",
        "sudo_enum" => "looked for administrator rights",
        "credential_harvest" => "collected keys and passwords",
        other => return format!("used the fake shell: {other}"),
    };
    format!("{what} from the fake shell")
}
