//! Records that nobody has to keep. A number says what is in one and when it was made, so a page reads the same whenever and by
//! whomever it is opened, and new records come as time goes by.

use crate::{Company, Moment};

/// November 2023.
const OLDEST: u64 = 1_700_000_000;

pub(super) struct Shelf<'a> {
    pub(super) company: &'a Company,
    what: String,
    first: u64,
    pace: u64,
    now: u64,
    /// The records are numbered from 1 up to this one, the newest.
    pub(super) total: u64,
}

/// Some records of a [`Shelf`], newest first.
pub(super) struct Leaf {
    pub(super) page: u64,
    pub(super) last: u64,
    pub(super) records: Vec<u64>,
}

impl<'a> Shelf<'a> {
    pub(super) fn of(company: &'a Company, what: &str, now_ms: u64) -> Self {
        let now = now_ms / 1_000;
        let first = OLDEST + company.number(&format!("first {what}"), 0, 20_000_000);
        let pace = company.number(&format!("pace {what}"), 2_000, 30_000);
        Self { company, what: what.to_owned(), first, pace, now, total: (now.saturating_sub(first) / pace).max(40) }
    }

    pub(super) fn made(&self, record: u64) -> Moment {
        let late = self.number(record, "made", 0, self.pace);
        Moment::at(self.first.saturating_add(record.saturating_mul(self.pace)).saturating_sub(late).min(self.now))
    }

    pub(super) fn number(&self, record: u64, what: &str, low: u64, high: u64) -> u64 {
        self.company.number(&format!("{} {record} {what}", self.what), low, high)
    }

    pub(super) fn choose<T: Copy, const N: usize>(&self, record: u64, what: &str, options: [T; N]) -> T {
        self.company.choose(&format!("{} {record} {what}", self.what), options)
    }

    /// The number that the program gives to a record. No program begins with 1 and leaves none out.
    pub(super) fn id(&self, record: u64) -> u64 {
        let (start, step) = self.ids();
        start + record * step
    }

    pub(super) fn record(&self, id: u64) -> Option<u64> {
        let (start, step) = self.ids();
        let record = id.checked_sub(start)? / step;
        (self.id(record) == id && (1..=self.total).contains(&record)).then_some(record)
    }

    fn ids(&self) -> (u64, u64) {
        (self.company.number(&format!("first id {}", self.what), 100, 9_000), self.company.number(&format!("id step {}", self.what), 1, 8))
    }

    /// Whoever asks for a page behind the last one gets the last one.
    pub(super) fn leaf(&self, page: u64, size: u64) -> Leaf {
        let last = self.total.div_ceil(size.max(1));
        let page = page.clamp(1, last);
        let newest = self.total - (page - 1) * size;
        Leaf { page, last, records: (newest.saturating_sub(size) + 1..=newest).rev().collect() }
    }

    /// The records before and after one.
    pub(super) fn neighbours(&self, record: u64) -> [u64; 2] {
        [if record > 1 { record - 1 } else { self.total }, if record < self.total { record + 1 } else { 1 }]
    }
}
