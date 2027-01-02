use haldir_core::{inspect_response_leak, is_binary_mime};
use serde::Serialize;

use crate::EdgeEngine;

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct EdgeDlpFinding {
    kind: &'static str,
    mode: &'static str,
    block: bool,
}

pub(crate) fn scan_response_dlp(
    engine: &EdgeEngine,
    content_type: &str,
    body: &[u8],
) -> Option<String> {
    if !engine.cfg.raw.dlp_enabled || body.is_empty() || is_binary_mime(content_type) {
        return None;
    }
    let cap = engine.cfg.raw.dlp_max_scan_bytes.min(body.len());
    let slice = body.get(..cap)?;
    let finding = inspect_response_leak(slice)?;
    let block = engine.cfg.raw.dlp_block && !engine.cfg.raw.shadow_mode;
    let payload = EdgeDlpFinding {
        kind: finding.kind.as_str(),
        mode: if block { "block" } else { "detect" },
        block,
    };
    serde_json::to_string(&payload).ok()
}
