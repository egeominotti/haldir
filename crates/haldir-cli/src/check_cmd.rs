use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr};
use std::path::Path;

use haldir_core::{
    ActorKey, ActorState, CanaryEngine, CanaryId, CanaryKind, CanaryMatch, CoreEffect,
    HaldirConfig, KeyRing, Observation, VirtualTimestamp, WafMode, WafRequestView, canonical_ip,
    detect_exploit_with_source, evaluate, inspect_request, normalize_path,
};
use haldir_storage::SqliteStore;
use serde::Serialize;

use crate::error::CliError;
use crate::ops_cmd::resolve_sqlite_path_for_config;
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
    config_path: &Path,
    cfg: &HaldirConfig,
    method: &str,
    uri: &str,
    raw_headers: &[String],
    body: Option<&[u8]>,
    ip: Option<IpAddr>,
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
    let keyring = match load_keyring_for_config(&resolved_cfg) {
        Ok((kr, _)) => kr,
        Err(CliError::Secret(_)) => {
            KeyRing::new(cfg.canary.active_key_version, [0u8; 32], Vec::new())
        }
        Err(err) => return Err(err),
    };
    let canaries = if db_path.is_file() {
        let store = SqliteStore::open(&db_path)?;
        let rows = store.load_all_canaries()?;
        store.close()?;
        rows
    } else {
        Vec::new()
    };
    let engine = CanaryEngine::new(keyring, canaries);
    let now_ms = now_unix_ms();

    if let Some(m) = engine.scan_http_headers_and_uri(&canonical, query, &parsed_headers) {
        let (_, effects) = evaluate(
            ActorState::new(ActorKey::Ip(client_ip)),
            Observation::CanaryTripped(m.clone()),
            VirtualTimestamp(now_ms),
            cfg,
        );
        let decision = decision_from_effects(&effects);
        let matched = format!(
            "canary:{}:{}:{}",
            canary_kind_label(m.kind),
            encode_hex_lower(&m.canary_id.0),
            m.source
        );
        return Ok(CheckDryRunOutput {
            decision,
            uri: uri.to_owned(),
            normalized_path: Some(canonical.as_str().to_owned()),
            client_ip: client_ip.to_string(),
            allowlisted: false,
            shadow_mode: cfg.shadow_mode,
            matched: Some(matched.clone()),
            detail: format!("matched {matched}"),
        });
    }

    if cfg.http.exploit_traps {
        let hdr_refs: Vec<(&str, &str)> = parsed_headers
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        if let Some((kind, from_user_agent)) = detect_exploit_with_source(uri, &hdr_refs) {
            let synth = CanaryMatch {
                canary_id: CanaryId([0u8; 8]),
                kind: CanaryKind::SemanticNonce,
                token_hash: [0u8; 32],
                source: format!("exploit_trap:{}", kind.as_str()),
            };
            let (_, effects) = evaluate(
                ActorState::new(ActorKey::Ip(client_ip)),
                Observation::CanaryTripped(synth),
                VirtualTimestamp(now_ms),
                cfg,
            );
            let decision = decision_from_effects(&effects);
            let matched = format!("exploit_trap:{}", kind.as_str());
            return Ok(CheckDryRunOutput {
                decision,
                uri: uri.to_owned(),
                normalized_path: Some(canonical.as_str().to_owned()),
                client_ip: client_ip.to_string(),
                allowlisted: false,
                shadow_mode: cfg.shadow_mode,
                matched: Some(matched),
                detail: format!(
                    "matched exploit trap `{}` (from_user_agent={from_user_agent})",
                    kind.as_str()
                ),
            });
        }
    }

    if cfg.waf.enabled {
        let hdr_refs: Vec<(&str, &str)> = parsed_headers
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        let view = WafRequestView {
            method,
            path: canonical.as_str(),
            query,
            headers: &hdr_refs,
            body,
            is_http10: false,
        };
        if let Some(finding) = inspect_request(&cfg.waf, &view) {
            let decision = if cfg.shadow_mode {
                "allow"
            } else {
                match cfg.waf.mode {
                    WafMode::Detect => "allow",
                    WafMode::Tarpit => "tarpit",
                    WafMode::Block => "block",
                }
            };
            let matched = format!("zero_rule_waf:{}:{}", finding.kind.as_str(), finding.fingerprint);
            return Ok(CheckDryRunOutput {
                decision,
                uri: uri.to_owned(),
                normalized_path: Some(canonical.as_str().to_owned()),
                client_ip: client_ip.to_string(),
                allowlisted: false,
                shadow_mode: cfg.shadow_mode,
                matched: Some(matched),
                detail: format!(
                    "matched Zero-Rule WAF `{}` (`{}` in {}, mode={})",
                    finding.kind.as_str(),
                    finding.fingerprint,
                    finding.location,
                    cfg.waf.mode.as_str()
                ),
            });
        }
    }

    Ok(CheckDryRunOutput {
        decision: "allow",
        uri: uri.to_owned(),
        normalized_path: Some(canonical.as_str().to_owned()),
        client_ip: client_ip.to_string(),
        allowlisted: false,
        shadow_mode: cfg.shadow_mode,
        matched: None,
        detail: "no canary, exploit trap, or WAF finding matched".to_owned(),
    })
}

/// Formats `haldir check` output for terminal display.
pub fn format_check_output(out: &CheckDryRunOutput) -> String {
    let mut text = format!("decision: {}\nuri: {}\n", out.decision, out.uri);
    if let Some(norm) = out.normalized_path.as_deref() {
        let _ = writeln!(text, "normalized_path: {norm}");
    }
    let _ = writeln!(text, "client_ip: {}", out.client_ip);
    if let Some(matched) = out.matched.as_deref() {
        let _ = writeln!(text, "matched: {matched}");
    }
    let _ = writeln!(text, "detail: {}", out.detail);
    text
}

fn parse_cli_headers(raw_headers: &[String]) -> Result<Vec<(String, String)>, CliError> {
    let mut out = Vec::with_capacity(raw_headers.len());
    for raw in raw_headers {
        let Some((name, val)) = raw.split_once(':') else {
            return Err(CliError::Config(format!(
                "invalid --header `{raw}`: expected `Name: Value` format"
            )));
        };
        let key = name.trim();
        if key.is_empty() {
            return Err(CliError::Config(format!(
                "invalid --header `{raw}`: header name must not be empty"
            )));
        }
        out.push((key.to_owned(), val.trim().to_owned()));
    }
    Ok(out)
}

fn split_uri_path_query(raw: &str) -> (&str, Option<&str>) {
    let trimmed = if let Some(after_scheme) = raw
        .strip_prefix("http://")
        .or_else(|| raw.strip_prefix("https://"))
    {
        after_scheme
            .find('/')
            .map_or("/", |idx| after_scheme.get(idx..).unwrap_or("/"))
    } else {
        raw
    };
    let no_frag = trimmed.split('#').next().unwrap_or(trimmed);
    match no_frag.split_once('?') {
        Some((p, q)) => (if p.is_empty() { "/" } else { p }, Some(q)),
        None => (if no_frag.is_empty() { "/" } else { no_frag }, None),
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
        CanaryKind::Route => "route",
        CanaryKind::BearerToken => "bearer_token",
        CanaryKind::ApiKey => "api_key",
        CanaryKind::AwsAccessKey => "aws_access_key",
        CanaryKind::SshPubKey => "ssh_pub_key",
        CanaryKind::SemanticNonce => "semantic_nonce",
        CanaryKind::McpBaitTool => "mcp_bait_tool",
    }
}
