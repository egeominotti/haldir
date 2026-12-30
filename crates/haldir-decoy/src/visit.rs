//! One connection to a decoy: hearing, computing, answering, and noting what happened.

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use haldir_core::{KeySet, ReaderKeys};
use tokio::io::{AsyncWrite, AsyncWriteExt};
use tokio::sync::watch;

use crate::persist::{DecoyState, sanitize_decoy_text};
use crate::record::{Key, record_decoy_event};

pub(crate) struct Visit {
    pub(crate) state: Arc<DecoyState>,
    pub(crate) ip: IpAddr,
    pub(crate) service: &'static str,
    pub(crate) idle_timeout: Duration,
    pub(crate) shutdown: watch::Receiver<bool>,
}

/// What a message of the visitor leads to.
#[derive(Default)]
pub(crate) struct Sending {
    pub(crate) bytes: Vec<u8>,
    /// How long the real program would take.
    pub(crate) wait: Duration,
    /// What the event says. Without it there is one only if a key is shown.
    pub(crate) detail: Option<String>,
    /// The keys that the visitor gets with this.
    pub(crate) keys: KeySet,
    /// The connection is over after it.
    pub(crate) ends: bool,
}

/// The keys in an answer, or `None` if it may not be sent: only what the visitor wrote and reads again can be refused.
pub(crate) fn checked(state: &DecoyState, keys: &ReaderKeys, bytes: &[u8]) -> Option<KeySet> {
    let text = String::from_utf8_lossy(bytes);
    let allowed = state.policy().http.allowed_origin.clone();
    if !text.is_empty() && sanitize_decoy_text(&text, &allowed, "").is_empty() { return None; }
    Some(keys.shown_in(&text))
}

impl Visit {
    /// `None` if it takes too long or if the service ends.
    pub(crate) async fn within<T>(&mut self, doing: impl Future<Output = T>) -> Option<T> {
        tokio::select! {
            _ = self.shutdown.changed() => None,
            done = tokio::time::timeout(self.idle_timeout, doing) => done.ok(),
        }
    }

    /// Runs what a visitor can make long in a thread that serves nobody else, and only few of these at a time.
    pub(crate) async fn compute<T: Send + 'static>(&self, work: impl FnOnce(&DecoyState) -> T + Send + 'static) -> Option<T> {
        let permit = Arc::clone(&self.state.computing).acquire_owned().await.ok()?;
        let state = Arc::clone(&self.state);
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            work(&state)
        }).await.ok()
    }

    pub(crate) async fn record(&self, detail: &str, key: Key, enforce_now: bool) {
        record_decoy_event(&self.state, self.service, self.ip, detail, key, enforce_now).await;
    }

    /// Whether the client took all of it.
    pub(crate) async fn write<W: AsyncWrite + Unpin>(&mut self, out: &mut W, bytes: &[u8]) -> bool {
        bytes.is_empty() || matches!(self.within(out.write_all(bytes)).await, Some(Ok(())))
    }

    /// Whether the connection goes on.
    pub(crate) async fn send<W: AsyncWrite + Unpin>(&mut self, out: &mut W, sending: Sending, enforce_now: bool) -> bool {
        let Sending { bytes, wait, detail, keys, ends } = sending;
        if let Some(detail) = detail.as_deref().filter(|_| keys.is_empty()) { self.record(detail, Key::None, enforce_now).await; }
        let is_here = wait.is_zero() || tokio::select! {
            _ = self.shutdown.changed() => false,
            () = tokio::time::sleep(wait) => true,
        };
        let taken = match bytes.is_empty() || !is_here {
            true => 0,
            false => self.within(out.write(&bytes)).await.and_then(Result::ok).unwrap_or(0),
        };
        if !keys.is_empty() {
            // Whoever hangs up before the answer was given no key.
            let key = if taken > 0 { Key::Shown(keys) } else { Key::None };
            self.record(detail.as_deref().unwrap_or("select_query"), key, enforce_now).await;
        }
        is_here && (taken > 0 || bytes.is_empty()) && self.write(out, bytes.get(taken..).unwrap_or_default()).await && !ends
    }
}
