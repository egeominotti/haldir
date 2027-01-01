use std::sync::{Arc, Mutex};

use haldir_core::{ActorClass, LlmTier, ReservationId, RouterState};
use haldir_llm::{DeceptionLlm, HttpSimRequest};
use haldir_storage::SqliteStore;
use tracing::debug;

use crate::persist::now_unix_ms;

const DEFAULT_ESTIMATED_HTTP_LLM_TOKENS: u32 = 256;

struct HttpRouterGuard<'a> {
    router: &'a Mutex<RouterState>,
    id: Option<ReservationId>,
    tokens: u32,
}

impl<'a> HttpRouterGuard<'a> {
    const fn new(router: &'a Mutex<RouterState>, id: ReservationId, tokens: u32) -> Self {
        Self { router, id: Some(id), tokens }
    }

    fn release_now(mut self, actual_tokens: u32) {
        if let Some(id) = self.id.take() {
            let mut guard = self.router.lock().unwrap_or_else(|e| e.into_inner());
            guard.release(id, actual_tokens);
        }
    }
}

impl Drop for HttpRouterGuard<'_> {
    fn drop(&mut self) {
        if let Some(id) = self.id.take() {
            let mut guard = self.router.lock().unwrap_or_else(|e| e.into_inner());
            guard.release(id, self.tokens);
        }
    }
}

/// Optionally invokes [`DeceptionLlm::simulate_http`] behind [`RouterState`] bulkheads and
/// `PassiveOnlySanitizer` (enforced inside `haldir-llm`). Returns `None` immediately when
/// `llm` is disabled, budget is exhausted, or the LLM fails so callers degrade cleanly to
/// the deterministic Zero-LLM Cognitive Maze.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn maybe_generate_llm_http_body(
    llm: Option<Arc<dyn DeceptionLlm>>,
    llm_enabled: bool,
    router: Arc<Mutex<RouterState>>,
    store: Option<SqliteStore>,
    session_id: &str,
    path: &str,
    accept_json: bool,
    allowed_origin: &str,
) -> Option<(String, &'static str)> {
    if !llm_enabled {
        return None;
    }
    let llm = llm?;

    // Acquire and release the synchronous router mutex strictly before any `.await`.
    let (tier, reservation) = {
        let mut guard = router.lock().unwrap_or_else(|e| e.into_inner());
        let prior_tokens = guard.session_tokens_total(session_id);
        let turn_depth = (prior_tokens / DEFAULT_ESTIMATED_HTTP_LLM_TOKENS).saturating_add(1);
        guard.route_and_reserve(
            session_id,
            ActorClass::AiAgent,
            turn_depth,
            false,
            DEFAULT_ESTIMATED_HTTP_LLM_TOKENS,
        )
    };
    let (LlmTier::Tier1Local | LlmTier::Tier2Deep, Some(res_id)) = (tier, reservation) else {
        return None;
    };

    let guard = HttpRouterGuard::new(&router, res_id, DEFAULT_ESTIMATED_HTTP_LLM_TOKENS);
    let req = HttpSimRequest {
        tier,
        session_id: session_id.to_owned(),
        method: "GET".to_owned(),
        path: path.to_owned(),
        headers: vec![(
            "accept".to_owned(),
            if accept_json {
                "application/json".to_owned()
            } else {
                "text/html".to_owned()
            },
        )],
        body_snippet: String::new(),
        allowed_origin: allowed_origin.to_owned(),
    };

    let result = llm.simulate_http(req).await;
    // Even if the call was refused before it was sent: the turn depth above is derived from these
    // tokens, and with it the move to tier 2. When the provider reports real `usage`, settle it.
    let settled_tokens = match &result {
        Ok(resp) => resp.tokens_used.filter(|&t| t > 0).unwrap_or(DEFAULT_ESTIMATED_HTTP_LLM_TOKENS),
        Err(_) => DEFAULT_ESTIMATED_HTTP_LLM_TOKENS,
    };
    guard.release_now(settled_tokens);

    match result {
        Ok(resp) => {
            let tier_label = match tier {
                LlmTier::Tier1Local => "tier1",
                LlmTier::Tier2Deep => "tier2",
                LlmTier::Tier0Deterministic => "tier0",
            };
            metrics::counter!(
                "haldir_llm_calls_total",
                "surface" => "http",
                "tier" => tier_label
            )
            .increment(1);
            if let Some(st) = store {
                let _ = st
                    .record_llm_call_async(
                        now_unix_ms(),
                        "http",
                        tier_label,
                        settled_tokens,
                    )
                    .await;
            }
            let content_type = if accept_json {
                "application/json"
            } else {
                "text/html; charset=utf-8"
            };
            Some((resp.payload.as_str().to_owned(), content_type))
        }
        Err(err) => {
            debug!(error = %err, path, "HTTP deception LLM failed; falling back to Zero-LLM maze");
            None
        }
    }
}
