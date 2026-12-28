use super::{MAX_SHELL_OUTPUT_BYTES, MAX_VFS_OVERLAY_BYTES};

/// Work one [`ScanBudget`] may spend on reading files and on matching names and patterns, in bytes
/// looked at. Four times the largest overlay, so one recursive search for plain text completes.
pub(super) const MAX_COMMAND_SCAN_BYTES: usize = 4 * MAX_VFS_OVERLAY_BYTES;

/// Charge for one filesystem entry on top of the length of its path.
const ENTRY_COST: usize = 64;

/// Output of one line that may be sanitized, printed or not. That takes far longer than reading it.
const MAX_CHECKED_BYTES: usize = 2 * MAX_SHELL_OUTPUT_BYTES;

/// Scan allowance of one typed line, shared by all its commands and pipeline stages. A command that
/// uses it up stops where it is and keeps the output it has, so a short line cannot occupy a
/// runtime worker.
#[derive(Debug)]
pub struct ScanBudget {
    remaining: usize,
    unchecked: usize,
}

impl Default for ScanBudget {
    fn default() -> Self {
        Self::new()
    }
}

impl ScanBudget {
    pub const fn new() -> Self {
        Self {
            remaining: MAX_COMMAND_SCAN_BYTES,
            unchecked: MAX_CHECKED_BYTES,
        }
    }

    /// Charges `units`; returns false if they are not left, which also uses up the rest.
    pub(super) fn spend(&mut self, units: usize) -> bool {
        let left = self.remaining.checked_sub(units);
        self.remaining = left.unwrap_or(0);
        left.is_some()
    }

    /// Charges for looking at the filesystem entry `path`.
    pub(super) fn visit(&mut self, path: &str) -> bool {
        self.spend(path.len().saturating_add(ENTRY_COST))
    }

    /// Counts output that is about to be sanitized.
    pub fn check(&mut self, output: &str) {
        self.unchecked = self.unchecked.saturating_sub(output.len());
    }

    /// Whether another command of the line may run: its output would have to be sanitized too.
    pub const fn may_check_more(&self) -> bool {
        self.unchecked > 0
    }

    pub(super) const fn is_spent(&self) -> bool {
        self.remaining == 0
    }
}
