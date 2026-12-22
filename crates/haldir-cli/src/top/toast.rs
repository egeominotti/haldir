use super::state::TuiState;

const TOAST_TTL_MS: u64 = 5_000;
/// Errors stay longer: they usually say what to do next.
const ERROR_TTL_MS: u64 = 12_000;
const MAX_TOAST_CHARS: usize = 200;

/// Outcome a message reports; decides its colour.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ToastKind {
    Info,
    Done,
    Refused,
    Failed,
}

/// Short-lived message shown at the right of the footer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Toast {
    pub kind: ToastKind,
    pub message: String,
    expires_at_ms: u64,
}

impl TuiState {
    /// Wall clock of the interface. It advances on every tick, also while polling is paused.
    pub(crate) fn clock_ms(&self) -> u64 {
        self.now_ms.max(self.last_updated_ms)
    }

    pub fn set_toast(&mut self, kind: ToastKind, message: impl Into<String>) {
        let ttl = if kind == ToastKind::Failed { ERROR_TTL_MS } else { TOAST_TTL_MS };
        let message = message.into().chars().take(MAX_TOAST_CHARS).collect();
        self.toast = Some(Toast { kind, message, expires_at_ms: self.clock_ms().saturating_add(ttl) });
    }

    /// Shows how an unban, requeue or export ended.
    pub fn report_outcome(&mut self, outcome: Result<String, String>) {
        match outcome {
            Ok(done) => self.set_toast(ToastKind::Done, done),
            Err(failed) => self.set_toast(ToastKind::Failed, failed),
        }
    }

    pub fn active_toast(&self, now_ms: u64) -> Option<&str> {
        self.toast.as_ref().filter(|t| now_ms < t.expires_at_ms).map(|t| t.message.as_str())
    }

    /// Advances the interface clock; returns `true` when that changes something on screen.
    pub(crate) fn tick(&mut self, now_ms: u64) -> bool {
        let new_second = now_ms / 1_000 != self.now_ms / 1_000;
        self.now_ms = now_ms;
        let expired = self.toast.is_some() && self.active_toast(self.clock_ms()).is_none();
        if expired {
            self.toast = None;
        }
        new_second || expired
    }
}
