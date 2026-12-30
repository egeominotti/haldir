//! What one message of a visitor may cost. All its questions share it: a message has room for a dozen of them.

use std::cell::Cell;

use haldir_core::KeySet;

use crate::sql_parse::Fault;

/// One step is about ten nanoseconds of computing, or one byte that is read or written.
const MAX_WORK: usize = 2_000_000;
/// The answer waits in memory until the visitor has read it, and eight of them may do that at a time.
const MAX_ANSWER: usize = 500_000;

/// So much is finding a table, a setting or a user.
pub(crate) const LOOKED_UP: usize = 3_000;
/// So much is a list of what the database holds.
pub(crate) const LISTED: usize = 100_000;
/// So much is one cell of a table that is made up when somebody asks for it.
pub(crate) const MADE_UP: usize = 100;

#[derive(Default)]
pub(crate) struct Budget {
    work: Cell<usize>,
    answer: Cell<usize>,
    shown: Cell<KeySet>,
}

impl Budget {
    pub(crate) fn work(&self, more: usize) -> Result<(), Fault> {
        add(&self.work, more, MAX_WORK)
    }

    /// Before the answer grows by so many bytes.
    pub(crate) fn answer(&self, more: usize) -> Result<(), Fault> {
        add(&self.answer, more, MAX_ANSWER)
    }

    /// Something that goes to the visitor was made of these keys.
    pub(crate) fn show(&self, keys: KeySet) {
        self.shown.set(self.shown.get().and(keys));
    }

    pub(crate) fn shown(&self) -> KeySet {
        self.shown.get()
    }
}

fn add(sum: &Cell<usize>, more: usize, most: usize) -> Result<(), Fault> {
    sum.set(sum.get().saturating_add(more));
    if sum.get() > most { Err(Fault::TooHard) } else { Ok(()) }
}
