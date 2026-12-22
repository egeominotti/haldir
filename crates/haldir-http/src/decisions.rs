use haldir_core::WafMode;

/// Counts one final verdict on one client request, whichever surface took it: the forward-auth
/// check endpoint or the inline proxy. Call it once per request.
pub(crate) fn count_decision(decision: &'static str) {
    metrics::counter!("haldir_check_decisions_total", "decision" => decision).increment(1);
}

/// Counts the verdict of an enforcing WAF mode; `detect` lets the request go on undecided.
pub(crate) fn count_waf_decision(mode: WafMode) {
    match mode {
        WafMode::Detect => {}
        WafMode::Tarpit => count_decision("tarpit"),
        WafMode::Block => count_decision("block"),
    }
}
