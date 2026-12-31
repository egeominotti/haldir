use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr};
use std::path::Path;

use haldir_core::{
    ActorKey, ActorState, CanaryEngine, CanaryId, CanaryKind, CanaryMatch, CoreEffect,
    HaldirConfig, KeyRing, Observation, VirtualTimestamp, WafMode, WafRequestView, canonical_ip,
    derive_stealth_bait_prefix, detect_exploit_with_source, evaluate, inspect_request, inspect_response_leak, is_outdated_bait, normalize_path,
};
use haldir_http::{is_wp_users_enum_request, know_given_aws_keys};
use haldir_storage::SqliteStore;
use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use serde::Serialize;

use crate::error::CliError;
use crate::ops_cmd::resolve_sqlite_path_for_config;
use crate::rehydrate::print_unreadable_canaries;
use crate::runtime_wiring::now_unix_ms;
use crate::secrets::{encode_hex_lower, load_keyring_for_config};

/// Structured output emitted by `haldir check`.
#[derive(Debug, Clone, Serialize)]
pub struct CheckDryRunOutput {
    pub decision: &'static str,
    pub uri: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub normalized_path: Option<String>,
    pub client_ip: String,
    pub allowlisted: bool,
    pub shadow_mode: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub matched: Option<String>,
    pub detail: String,
}

/// Evaluates an HTTP URI, headers, and optional client IP offline against `haldir.toml`
/// and its SQLite canary registry without starting listeners or mutating state.
pub fn run_check_dry_run(
    config_path: &Path,
    cfg: &HaldirConfig,
    uri: &str,
    raw_headers: &[String],
    ip: Option<IpAddr>,
) -> Result<CheckDryRunOutput, CliError> {
    run_check_dry_run_with_body(config_path, cfg, "GET", uri, raw_headers, None, ip)
}

/// Evaluates an HTTP method, URI, headers, optional body, and client IP offline against
/// `haldir.toml` (allowlist, canonicalizer, canaries, exploit traps, and Zero-Rule WAF).
pub fn run_check_dry_run_with_body(
    config_path: &Path, cfg: &HaldirConfig, method: &str, uri: &str,
    raw_headers: &[String], body: Option<&[u8]>, ip: Option<IpAddr>,
) -> Result<CheckDryRunOutput, CliError> {
    run_check_dry_run_full(config_path, cfg, method, uri, raw_headers, body, None, ip)
}

/// Evaluates an HTTP request and optional upstream response body offline against `haldir.toml`
/// (allowlist, canonicalizer, canaries, exploit traps, Zero-Rule WAF, and Response DLP).
#[allow(clippy::too_many_arguments)]
pub fn run_check_dry_run_full(
    config_path: &Path, cfg: &HaldirConfig, method: &str, uri: &str,
    raw_headers: &[String], body: Option<&[u8]>, response_body: Option<&[u8]>, ip: Option<IpAddr>,
) -> Result<CheckDryRunOutput, CliError> {
    let parsed_headers = parse_cli_headers(raw_headers)?;
    let client_ip = canonical_ip(ip.unwrap_or(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10))));
    let (raw_path, query) = split_uri_path_query(uri);

    if cfg.is_allowlisted(client_ip) {
        return Ok(CheckDryRunOutput {
            decision: "allowlisted",
            uri: uri.to_owned(),
            normalized_path: normalize_path(raw_path).ok().map(|p| p.as_str().to_owned()),
            client_ip: client_ip.to_string(),
            allowlisted: true,
            shadow_mode: cfg.shadow_mode,
            matched: Some("allowlist_cidrs".to_owned()),
            detail: format!("client IP {client_ip} matches configured allowlist_cidrs"),
        });
    }

    let canonical = match normalize_path(raw_path) {
        Ok(path) => path,
        Err(err) => {
            return Ok(CheckDryRunOutput {
                decision: "bad_request",
                uri: uri.to_owned(),
                normalized_path: None,
                client_ip: client_ip.to_string(),
                allowlisted: false,
                shadow_mode: cfg.shadow_mode,
                matched: Some(format!("canonical_error:{err}")),
                detail: format!("path rejected by canonicalizer: {err}"),
            });
        }
    };

    let db_path = resolve_sqlite_path_for_config(config_path, cfg);
    let mut resolved_cfg = cfg.clone();
    resolved_cfg.storage.sqlite_path = db_path.to_string_lossy().into_owned();
    let (keyring, node_secret) = match load_keyring_for_config(&resolved_cfg) {
        Ok(found) => found,
        Err(CliError::Secret(_)) => (KeyRing::new(cfg.canary.active_key_version, [0u8; 32], Vec::new()), [0u8; 32]),
        Err(err) => return Err(err),
    };
    let canaries = if db_path.is_file() {
        let store = SqliteStore::open(&db_path)?;
        let (rows, unreadable) = store.load_canaries()?;
        store.close()?;
        print_unreadable_canaries(unreadable);
        rows
    } else {
        Vec::new()
    };
    let mut engine = CanaryEngine::new(keyring, canaries);
    know_given_aws_keys(&mut engine, &node_secret);
    let now_ms = now_unix_ms();
    let bait_prefix = derive_stealth_bait_prefix(&node_secret, cfg.http.bait_path_prefix.as_deref());
    let is_gone = |found: &CanaryMatch| found.kind == CanaryKind::SemanticNonce && is_outdated_bait(&node_secret, &bait_prefix, canonical.as_str());

    let found = engine
        .scan_http_headers_and_uri(&canonical, query, &parsed_headers)
        .and_then(|m| {
            if is_gone(&m) {
                let root = normalize_path("/").ok()?;
                engine.scan_http_headers_and_uri(&root, query, &parsed_headers)
            } else {
                Some(m)
            }
        });
    if let Some(m) = found {
        let (_, effects) = evaluate(
            ActorState::new(ActorKey::Ip(client_ip)), Observation::CanaryTripped(m.clone()),
            VirtualTimestamp(now_ms), cfg,
        );
        let matched = format!("canary:{}:{}:{}", canary_kind_label(m.kind), encode_hex_lower(&m.canary_id.0), m.source);
        return Ok(build_check_out(decision_from_effects(&effects), uri, Some(canonical.as_str()), client_ip, cfg.shadow_mode, Some(matched.clone()), format!("matched {matched}")));
    }

    if cfg.http.wp_users_decoy
        && !cfg.shadow_mode
        && is_wp_users_enum_request(method, canonical.as_str(), query, &header_map(&parsed_headers))
    {
        return Ok(build_check_out(
            "tarpit", uri, Some(canonical.as_str()), client_ip, cfg.shadow_mode,
            Some("wp_users_decoy".to_owned()),
            "unauthenticated WordPress user enumeration (http.wp_users_decoy); standalone and inline modes answer with a synthetic user list".to_owned(),
        ));
    }

    if cfg.http.exploit_traps {
        let hdr_refs: Vec<(&str, &str)> = parsed_headers.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
        if let Some((kind, from_user_agent)) = detect_exploit_with_source(uri, &hdr_refs).or_else(|| {
            raw_path.contains('#').then(|| detect_exploit_with_source(canonical.as_str(), &hdr_refs)).flatten()
        }) {
            let synth = CanaryMatch {
                canary_id: CanaryId([0u8; 8]), kind: CanaryKind::SemanticNonce,
                token_hash: [0u8; 32], source: format!("exploit_trap:{}", kind.as_str()),
            };
            let (_, effects) = evaluate(
                ActorState::new(ActorKey::Ip(client_ip)), Observation::CanaryTripped(synth),
                VirtualTimestamp(now_ms), cfg,
            );
            return Ok(build_check_out(
                decision_from_effects(&effects), uri, Some(canonical.as_str()), client_ip, cfg.shadow_mode,
                Some(format!("exploit_trap:{}", kind.as_str())),
                format!("matched exploit trap `{}` (from_user_agent={from_user_agent})", kind.as_str()),
            ));
        }
    }

    if cfg.waf.enabled {
        let hdr_refs: Vec<(&str, &str)> = parsed_headers.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
        let view = WafRequestView { method, path: canonical.as_str(), query, headers: &hdr_refs, body, is_http10: false };
        if let Some(finding) = inspect_request(&cfg.waf, &view) {
            let decision = waf_mode_decision(cfg.shadow_mode, cfg.waf.mode);
            let matched = format!("zero_rule_waf:{}:{}", finding.kind.as_str(), finding.fingerprint);
            return Ok(build_check_out(
                decision, uri, Some(canonical.as_str()), client_ip, cfg.shadow_mode, Some(matched),
                format!("matched Zero-Rule WAF `{}` (`{}` in {}, mode={})", finding.kind.as_str(), finding.fingerprint, finding.location, cfg.waf.mode.as_str()),
            ));
        }
    }

    if cfg.waf.response_dlp_enabled
        && let Some(resp_bytes) = response_body
        && let Some(leak) = inspect_response_leak(resp_bytes)
    {
        let decision = waf_mode_decision(cfg.shadow_mode, cfg.waf.response_dlp_mode);
        let matched = format!("response_dlp:{}:{}", leak.kind.as_str(), leak.fingerprint);
        return Ok(build_check_out(
            decision, uri, Some(canonical.as_str()), client_ip, cfg.shadow_mode, Some(matched),
            format!("matched Response DLP `{}` (`{}`, mode={})", leak.kind.as_str(), leak.fingerprint, cfg.waf.response_dlp_mode.as_str()),
        ));
    }

    Ok(build_check_out(
        "allow", uri, Some(canonical.as_str()), client_ip, cfg.shadow_mode, None,
        "no canary, exploit trap, WAF, or Response DLP finding matched".to_owned(),
    ))
}

fn build_check_out(
    decision: &'static str, uri: &str, norm: Option<&str>, client_ip: IpAddr,
    shadow_mode: bool, matched: Option<String>, detail: String,
) -> CheckDryRunOutput {
    CheckDryRunOutput {
        decision, uri: uri.to_owned(), normalized_path: norm.map(str::to_owned),
        client_ip: client_ip.to_string(), allowlisted: false, shadow_mode, matched, detail,
    }
}

const fn waf_mode_decision(shadow_mode: bool, mode: WafMode) -> &'static str {
    if shadow_mode { return "allow"; }
    match mode { WafMode::Detect => "allow", WafMode::Tarpit => "tarpit", WafMode::Block => "block" }
}

/// Formats `haldir check` output for terminal display.
pub fn format_check_output(out: &CheckDryRunOutput) -> String {
    let mut text = format!("decision: {}\nuri: {}\n", out.decision, out.uri);
    if let Some(norm) = out.normalized_path.as_deref() { let _ = writeln!(text, "normalized_path: {norm}"); }
    let _ = writeln!(text, "client_ip: {}", out.client_ip);
    if let Some(matched) = out.matched.as_deref() { let _ = writeln!(text, "matched: {matched}"); }
    let _ = writeln!(text, "detail: {}", out.detail);
    text
}

fn parse_cli_headers(raw_headers: &[String]) -> Result<Vec<(String, String)>, CliError> {
    let mut out = Vec::with_capacity(raw_headers.len());
    for raw in raw_headers {
        let Some((name, val)) = raw.split_once(':') else {
            return Err(CliError::Config(format!("invalid --header `{raw}`: expected `Name: Value` format")));
        };
        let key = name.trim();
        if key.is_empty() {
            return Err(CliError::Config(format!("invalid --header `{raw}`: header name must not be empty")));
        }
        out.push((key.to_owned(), val.trim().to_owned()));
    }
    Ok(out)
}

/// Headers that HTTP does not allow are left out: the running server never sees them.
fn header_map(headers: &[(String, String)]) -> HeaderMap {
    headers
        .iter()
        .filter_map(|(name, value)| {
            Some((HeaderName::from_bytes(name.as_bytes()).ok()?, HeaderValue::from_bytes(value.as_bytes()).ok()?))
        })
        .collect()
}

/// Splits a raw URI into `(raw_path, optional_raw_query)` without discarding `#...` fragments,
/// matching `haldir-http`'s live forward-auth inspection.
fn split_uri_path_query(raw: &str) -> (&str, Option<&str>) {
    let trimmed = strip_http_origin(raw);
    match trimmed.split_once('?') {
        Some((p, q)) => (if p.is_empty() { "/" } else { p }, Some(q)),
        None => (if trimmed.is_empty() { "/" } else { trimmed }, None),
    }
}

fn strip_http_origin(raw: &str) -> &str {
    let after_scheme = if raw.get(..7).is_some_and(|s| s.eq_ignore_ascii_case("http://")) {
        raw.get(7..)
    } else if raw.get(..8).is_some_and(|s| s.eq_ignore_ascii_case("https://")) {
        raw.get(8..)
    } else {
        None
    };
    match after_scheme {
        Some(rest) => rest.find(['/', '?', '#']).and_then(|idx| rest.get(idx..)).unwrap_or("/"),
        None => raw,
    }
}

fn decision_from_effects(effects: &[CoreEffect]) -> &'static str {
    for effect in effects {
        match effect {
            CoreEffect::ServeTarpit => return "tarpit",
            CoreEffect::DenyBlocked => return "block",
            _ => {}
        }
    }
    "allow"
}

const fn canary_kind_label(kind: CanaryKind) -> &'static str {
    match kind {
        CanaryKind::Route => "route", CanaryKind::BearerToken => "bearer_token",
        CanaryKind::ApiKey => "api_key", CanaryKind::AwsAccessKey => "aws_access_key",
        CanaryKind::SshPubKey => "ssh_pub_key", CanaryKind::SemanticNonce => "semantic_nonce",
        CanaryKind::McpBaitTool => "mcp_bait_tool",
    }
}
