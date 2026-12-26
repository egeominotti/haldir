use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use axum::body::Body;
use futures_util::StreamExt;
use tokio::time::error::Elapsed;

/// Body bytes that must go out per window for an upload to go on. A timer that any byte resets would
/// let a client hold an inline permit for ever at next to no cost.
const MIN_UPLOAD_BYTES_PER_WINDOW: u64 = 8 * 1024;

/// Counts the bytes of one request body as they are handed to the upstream.
#[derive(Default)]
pub(crate) struct UploadProgress(Arc<AtomicU64>);

impl UploadProgress {
    pub(crate) fn track(&self, body: Body) -> reqwest::Body {
        let sent = Arc::clone(&self.0);
        reqwest::Body::wrap_stream(body.into_data_stream().inspect(move |chunk| {
            if let Ok(bytes) = chunk {
                sent.fetch_add(u64::try_from(bytes.len()).unwrap_or(u64::MAX), Ordering::Relaxed);
            }
        }))
    }

    /// Runs `fut`, giving up after the first `window` in which the tracked body made too little progress.
    pub(crate) async fn timeout<F: Future>(&self, window: Duration, fut: F) -> Result<F::Output, Elapsed> {
        tokio::pin!(fut);
        let mut seen = 0u64;
        loop {
            match tokio::time::timeout(window, &mut fut).await {
                Ok(out) => return Ok(out),
                Err(elapsed) => {
                    let sent = self.0.load(Ordering::Relaxed);
                    if sent.saturating_sub(seen) < MIN_UPLOAD_BYTES_PER_WINDOW {
                        return Err(elapsed);
                    }
                    seen = sent;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Bytes;

    const WINDOW: Duration = Duration::from_millis(200);

    /// Uploads `chunk` every 20 ms, 40 times, to an upstream that answers `answer_after` the last one.
    async fn upload(chunk: usize, answer_after: Duration) -> Result<usize, Elapsed> {
        let chunks = futures_util::stream::unfold(0, move |n| async move {
            tokio::time::sleep(Duration::from_millis(20)).await;
            (n < 40).then(|| (Ok::<_, std::io::Error>(Bytes::from(vec![0u8; chunk])), n + 1))
        });
        let progress = UploadProgress::default();
        let sent = Body::new(progress.track(Body::from_stream(chunks)));
        progress
            .timeout(WINDOW, async move {
                let received = axum::body::to_bytes(sent, usize::MAX).await.expect("body").len();
                tokio::time::sleep(answer_after).await;
                received
            })
            .await
    }

    #[tokio::test]
    async fn a_moving_upload_outlasts_the_window_and_a_trickle_does_not() {
        assert_eq!(upload(8 * 1024, Duration::ZERO).await.ok(), Some(40 * 8 * 1024));
        assert!(upload(1, Duration::ZERO).await.is_err());
    }

    #[tokio::test]
    async fn an_upstream_silent_after_the_upload_is_given_up() {
        assert!(upload(8 * 1024, Duration::from_secs(60)).await.is_err());
    }
}
