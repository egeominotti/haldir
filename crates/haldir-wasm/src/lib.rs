#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used, clippy::panic))]

//! Minimal `wasm-bindgen` FFI bridge exposing `haldir-edge-core` to WebAssembly runtimes.
//!
//! Contains zero business logic and zero hand-written `unsafe`; all security evaluation,
//! sanitization, WAF parsing, and behavior KV encoding live in `haldir-edge-core` and
//! `haldir-core` under `unsafe_code = "forbid"`.

use haldir_edge_core::EdgeEngine;
use wasm_bindgen::prelude::*;

/// WebAssembly handle wrapping [`EdgeEngine`].
#[wasm_bindgen]
pub struct HaldirWasmEngine {
    inner: EdgeEngine,
}

#[wasm_bindgen]
impl HaldirWasmEngine {
    /// Initializes an Edge engine from JSON configuration (fails closed on invalid config).
    #[wasm_bindgen(constructor)]
    pub fn new(config_json: &str) -> Result<Self, JsValue> {
        let inner = EdgeEngine::new(config_json)
            .map_err(|err| JsValue::from_str(&err.to_string()))?;
        Ok(Self { inner })
    }

    /// Inspects one JSON-serialized request at `now_ms` and returns a JSON `EdgeInspectOutput`.
    #[wasm_bindgen(js_name = inspectRequest)]
    pub fn inspect_request(&mut self, req_json: &str, now_ms: f64) -> String {
        self.inner.inspect_json(req_json, safe_ms(now_ms))
    }

    /// Renders a passive-sanitized deception/tarpit/adaptive-sink JSON response at `now_ms`.
    #[wasm_bindgen(js_name = renderTarpit)]
    pub fn render_tarpit(&mut self, req_json: &str, now_ms: f64) -> String {
        self.inner.render_tarpit_json(req_json, safe_ms(now_ms))
    }

    /// Scans an upstream response body for leaked secrets/files (skips binary MIME & enforces cap).
    #[wasm_bindgen(js_name = scanResponseDlp)]
    pub fn scan_response_dlp(&self, content_type: &str, body: &[u8]) -> Option<String> {
        self.inner.scan_response_dlp(content_type, body)
    }
}

fn safe_ms(now_ms: f64) -> u64 {
    if !now_ms.is_finite() || now_ms <= 0.0 {
        0
    } else if now_ms >= (u64::MAX as f64) {
        u64::MAX
    } else {
        now_ms as u64
    }
}
