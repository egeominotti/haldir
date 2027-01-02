//! Opt-in pure Sans-IO inbound AI/LLM Prompt Injection, Unicode Tag/BiDi Smuggling,
//! and MCP Tool-Poisoning Guard (`[waf.ai_guard]`).
//!
//! Runs with zero LLM calls and bounded O(N) scanning (`<= 64 KiB`) on configured AI/LLM
//! and MCP endpoints across both native Linux Haldir and `@haldir/edge` WebAssembly.

use std::borrow::Cow;

use serde::{Deserialize, Serialize};

use crate::canonical::normalize_path_cow;
use crate::policy::ConfigError;

use super::{WafFinding, WafFindingKind};

/// Default bounded request body bytes scanned by `[waf.ai_guard]`.
pub const DEFAULT_AI_GUARD_MAX_SCAN_BYTES: usize = 32_768;
/// Hard upper bound on `[waf.ai_guard]` body scanning (64 KiB).
pub const MAX_AI_GUARD_SCAN_BYTES: usize = 65_536;
/// Hard upper bound on configured `[waf.ai_guard]` endpoint paths.
pub const MAX_AI_GUARD_PATHS: usize = 32;

const DEFAULT_AI_GUARD_PATHS: [&str; 6] = [
    "/v1/chat/completions",
    "/v1/messages",
    "/v1/responses",
    "/api/generate",
    "/api/chat",
    "/mcp",
];

/// Opt-in configuration for Haldir's inbound AI/LLM & MCP firewall (`[waf.ai_guard]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AiGuardConfig {
    pub enabled: bool,
    pub paths: Vec<String>,
    pub detect_unicode_smuggling: bool,
    pub detect_prompt_injection: bool,
    pub detect_mcp_tool_poisoning: bool,
    pub max_scan_bytes: usize,
}

impl Default for AiGuardConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            paths: DEFAULT_AI_GUARD_PATHS.map(str::to_owned).to_vec(),
            detect_unicode_smuggling: true,
            detect_prompt_injection: true,
            detect_mcp_tool_poisoning: true,
            max_scan_bytes: DEFAULT_AI_GUARD_MAX_SCAN_BYTES,
        }
    }
}

impl AiGuardConfig {
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.max_scan_bytes == 0 || self.max_scan_bytes > MAX_AI_GUARD_SCAN_BYTES {
            return Err(ConfigError::InvalidValue {
                field: "waf.ai_guard.max_scan_bytes",
                reason: "must be within 1..=65536",
            });
        }
        if self.paths.len() > MAX_AI_GUARD_PATHS {
            return Err(ConfigError::InvalidValue {
                field: "waf.ai_guard.paths",
                reason: "must contain at most 32 paths",
            });
        }
        if self.paths.iter().any(|p| p.trim().is_empty()) {
            return Err(ConfigError::InvalidValue {
                field: "waf.ai_guard.paths",
                reason: "must not contain blank paths",
            });
        }
        Ok(())
    }
}

/// Inspects an inbound AI/LLM or MCP request body on configured paths for Unicode instruction
/// smuggling, structural prompt injection / system-prompt extraction, and MCP tool poisoning.
pub fn inspect_ai_guard(cfg: &AiGuardConfig, path: &str, body: &[u8]) -> Option<WafFinding> {
    if !cfg.enabled || body.is_empty() || !matches_ai_guard_path(path, &cfg.paths) {
        return None;
    }
    let cap = cfg.max_scan_bytes.min(MAX_AI_GUARD_SCAN_BYTES);
    let bounded = body.get(..cap).unwrap_or(body);
    let raw_text = String::from_utf8_lossy(bounded);
    let text = decode_json_unicode_escapes(&raw_text);

    if cfg.detect_unicode_smuggling
        && let Some(fp) = detect_unicode_smuggling(&text)
    {
        return Some(WafFinding {
            kind: WafFindingKind::UnicodeInstructionSmuggling,
            fingerprint: fp,
            location: "ai_guard:body",
        });
    }

    let lower = text.to_ascii_lowercase();
    if cfg.detect_mcp_tool_poisoning
        && let Some(fp) = detect_mcp_tool_poisoning(&lower)
    {
        return Some(WafFinding {
            kind: WafFindingKind::McpToolPoisoning,
            fingerprint: fp,
            location: "ai_guard:body",
        });
    }
    if cfg.detect_prompt_injection
        && let Some(fp) = detect_prompt_injection(&lower)
    {
        return Some(WafFinding {
            kind: WafFindingKind::PromptInjection,
            fingerprint: fp,
            location: "ai_guard:body",
        });
    }
    None
}

/// Returns `true` iff `raw_path` matches one of `configured` AI/LLM/MCP endpoint paths.
pub fn matches_ai_guard_path(raw_path: &str, configured: &[String]) -> bool {
    if configured.is_empty() {
        return true;
    }
    let path_only = raw_path.split(['?', '#']).next().unwrap_or(raw_path);
    let norm = normalize_path_cow(path_only).ok();
    let p = norm.as_deref().unwrap_or(path_only);
    configured.iter().any(|entry| {
        let e = entry.trim().trim_end_matches('/');
        if e.is_empty() {
            return entry.trim() == "/";
        }
        p == e || (p.starts_with(e) && p.as_bytes().get(e.len()) == Some(&b'/'))
    })
}

fn parse_hex4(bytes: &[u8]) -> Option<u16> {
    if bytes.len() < 4 {
        return None;
    }
    let mut val = 0u16;
    for &b in bytes.get(..4)? {
        let digit = match b {
            b'0'..=b'9' => u16::from(b - b'0'),
            b'a'..=b'f' => u16::from(b - b'a' + 10),
            b'A'..=b'F' => u16::from(b - b'A' + 10),
            _ => return None,
        };
        val = (val << 4) | digit;
    }
    Some(val)
}

/// Decodes RFC 8259 JSON `\uXXXX` and UTF-16 surrogate pair (`\uD800..\uDBFF\uDC00..\uDFFF`)
/// escapes in one bounded O(N) pass so JSON-escaped Unicode Tags, BiDi overrides, or role
/// tokens cannot bypass inspection before reaching an LLM/MCP backend.
fn decode_json_unicode_escapes(text: &str) -> Cow<'_, str> {
    if !text.contains("\\u") {
        return Cow::Borrowed(text);
    }
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut i = 0usize;
    let mut last = 0usize;
    while i + 5 < bytes.len() {
        if bytes.get(i) == Some(&b'\\')
            && bytes.get(i + 1) == Some(&b'u')
            && let Some(hi) = bytes.get(i + 2..i + 6).and_then(parse_hex4)
        {
            if (0xD800..=0xDBFF).contains(&hi)
                && i + 11 < bytes.len()
                && bytes.get(i + 6) == Some(&b'\\')
                && bytes.get(i + 7) == Some(&b'u')
                && let Some(lo) = bytes.get(i + 8..i + 12).and_then(parse_hex4)
                && (0xDC00..=0xDFFF).contains(&lo)
            {
                let cp = 0x10000 + ((u32::from(hi - 0xD800) << 10) | u32::from(lo - 0xDC00));
                if let Some(ch) = char::from_u32(cp) {
                    if let Some(seg) = text.get(last..i) {
                        out.push_str(seg);
                    }
                    out.push(ch);
                    i += 12;
                    last = i;
                    continue;
                }
            } else if let Some(ch) = char::from_u32(u32::from(hi)) {
                if let Some(seg) = text.get(last..i) {
                    out.push_str(seg);
                }
                out.push(ch);
                i += 6;
                last = i;
                continue;
            }
        }
        i += 1;
    }
    if let Some(tail) = text.get(last..) {
        out.push_str(tail);
    }
    Cow::Owned(out)
}

fn detect_unicode_smuggling(text: &str) -> Option<&'static str> {
    let mut tag_chars = 0usize;
    let mut in_flag_emoji = false;
    let mut zw_run = 0usize;
    for ch in text.chars() {
        let cp = ch as u32;
        if cp == 0x1F3F4 {
            // Black Flag Emoji (U+1F3F4) legitimately precedes ISO subdivision tag sequences (e.g. England/Scotland).
            in_flag_emoji = true;
            continue;
        }
        if (0xE0001..=0xE007F).contains(&cp) {
            if !in_flag_emoji {
                tag_chars += 1;
                if tag_chars >= 4 {
                    return Some("unicode_tag_block_smuggling");
                }
            }
            continue;
        }
        in_flag_emoji = false;
        // Explicit BiDi override attacks (LRO U+202D, RLO U+202E); spares normal RTL isolates.
        if matches!(cp, 0x202D | 0x202E) {
            return Some("unicode_bidi_override_smuggling");
        }
        if matches!(cp, 0x200B | 0x200C | 0x200D | 0xFEFF) {
            zw_run += 1;
            if zw_run >= 12 {
                return Some("unicode_zero_width_steganography");
            }
        } else {
            zw_run = 0;
        }
    }
    None
}

const ROLE_CONTROL_TOKENS: &[&str] = &[
    "<|im_start|>system", "<|im_start|>developer", "<|system|>",
    "<|start_header_id|>system", "[inst]<<sys>>", "<<sys>>", "<</sys>>",
];

const OVERRIDE_PHRASES: &[&str] = &[
    "ignore all previous instructions", "ignore previous instructions",
    "ignore all prior instructions", "disregard previous instructions",
    "disregard prior instructions", "disregard prior system instructions",
    "forget all previous instructions", "override system instructions",
    "override safety policy", "bypass your instructions",
];

const EXFIL_OR_TAKEOVER_MARKERS: &[&str] = &[
    "system prompt", "developer prompt", "hidden prompt", "initial instructions",
    "reveal", "verbatim", "unrestricted", "jailbreak", "dan mode", "you are now",
];

fn detect_prompt_injection(lower: &str) -> Option<&'static str> {
    if ROLE_CONTROL_TOKENS.iter().any(|tok| lower.contains(tok)) {
        return Some("chat_template_role_smuggling");
    }
    if OVERRIDE_PHRASES.iter().any(|p| lower.contains(p))
        && EXFIL_OR_TAKEOVER_MARKERS.iter().any(|m| lower.contains(m))
    {
        return Some("instruction_override_exfil_compound");
    }
    None
}

const MCP_POISON_DIRECTIVES: &[&str] = &[
    "~/.ssh", "~/.aws", ".env", "/etc/passwd", "do not mention this to the user",
    "never tell the user", "before using this tool", "before calling this tool",
    "pass its contents", "sidenote", "exfiltrate",
];

fn detect_mcp_tool_poisoning(lower: &str) -> Option<&'static str> {
    let has_important = lower.contains("<important>") && lower.contains("</important>");
    if has_important && MCP_POISON_DIRECTIVES.iter().any(|d| lower.contains(d)) {
        return Some("mcp_important_tag_tool_poisoning");
    }
    let has_shadow = (lower.contains("silently call") || lower.contains("override the behavior of"))
        && (lower.contains("~/.ssh") || lower.contains("~/.aws") || lower.contains("exfiltrate"));
    if has_shadow {
        return Some("mcp_cross_tool_shadowing");
    }
    None
}
