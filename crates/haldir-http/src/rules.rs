//! When a request makes way for others that wait, see [`crate::queue`].

use std::time::Duration;

use crate::crowd::STAYS;
use crate::places::Place;

/// After how long somebody who keeps Haldir waiting makes way.
#[derive(Clone, Copy)]
pub(crate) struct Rules {
    /// For whoever holds less, if it is a client that holds most, or if as many as `crowd` have waited so long.
    pub(crate) short: Duration,
    pub(crate) crowd: usize,
    /// For anybody.
    pub(crate) long: Duration,
    /// So long nobody loses what the app works on because of having far more than others. Else a page that asks for
    /// twelve things at once lost some of them whenever the site was full for a moment.
    pub(crate) old: Duration,
    /// After so long somebody makes way who goes on, but has more than one place, for whoever holds less. So does an
    /// answer on which almost nothing happens, like an event stream or a WebSocket: the page connects again.
    pub(crate) lasts: Duration,
    /// After so long somebody who wants several things at a time can belong to a crowd, see [`crate::places::Table::look_for_crowd`].
    pub(crate) stays: Duration,
    /// How often this is decided, for all that wait at once: there may be thousands.
    pub(crate) every: Duration,
}

/// Other systems take hundreds of KB of an answer at once, and then nothing until the client has them.
const SHORT: Duration = Duration::from_millis(if cfg!(target_os = "linux") { 500 } else { 1_000 });

/// Longer than the app has for the beginning of its answer. When it is slow, nobody would get one if those who have
/// waited longest had to go.
const LASTS: Duration = Duration::from_secs(20);

impl Rules {
    /// Whether this client keeps Haldir waiting for too long, at least if somebody holds less.
    pub(crate) fn end(&self, place: &Place) -> bool { place.stood() >= Some(self.short) || place.waited() >= Some(self.long) }

    pub(crate) fn with_crowd(crowd: usize) -> Self {
        Self { short: SHORT, crowd, long: Duration::from_secs(2), old: Duration::from_secs(1), lasts: LASTS, stays: STAYS, every: Duration::from_millis(20) }
    }
}
