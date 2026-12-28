//! The body of a visitor's request on its way to the app.

use std::future::poll_fn;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use axum::body::{Body, BodyDataStream, Bytes, HttpBody as _};
use futures_util::future::Fuse;
use futures_util::{FutureExt as _, Stream, StreamExt as _};
use tokio::sync::oneshot;
use tokio::time::timeout;

use crate::places::{Ending, Place};

/// How long a visitor may go on sending after the answer, and how long they may pause.
pub(crate) const LINGER: Duration = Duration::from_secs(30);
pub(crate) const LINGER_PAUSE: Duration = Duration::from_secs(5);

/// The app may answer before it has read the whole body. The request is over then, and must not hold a
/// connection to the app that counts for no limit.
struct RequestUpload {
    parts: Option<BodyDataStream>,
    over: Fuse<oneshot::Receiver<()>>,
    place: Arc<Place>,
    /// Set, for HTTP/1, until Haldir itself ends the request.
    linger: Option<Ending>,
}

/// `body` until the returned sender is dropped.
///
/// With `linger`, what the visitor still sends then is read and thrown away: on HTTP/1 the connection
/// would close with it unread, and the kernel would answer with a reset that destroys the response.
pub(crate) fn until_answered(body: Body, place: Arc<Place>, linger: Option<Ending>) -> (Body, oneshot::Sender<()>) {
    let (answered, over) = oneshot::channel();
    let upload = RequestUpload { parts: Some(body.into_data_stream()), over: over.fuse(), place, linger };
    (Body::from_stream(upload), answered)
}

/// Whether `body` ends within `longest`, and nothing was in it.
pub(crate) async fn is_empty(body: &mut Body, longest: Duration) -> bool {
    let ends = async {
        while let Some(frame) = poll_fn(|cx| Pin::new(&mut *body).poll_frame(cx)).await {
            if !frame.is_ok_and(|frame| frame.data_ref().is_none_or(Bytes::is_empty)) { return false; }
        }
        true
    };
    timeout(longest, ends).await.unwrap_or(false)
}

impl Stream for RequestUpload {
    type Item = io::Result<Bytes>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        if self.over.poll_unpin(cx).is_ready() {
            // An end without an error would tell the app that it got the whole body.
            return Poll::Ready(Some(Err(io::ErrorKind::BrokenPipe.into())));
        }
        let Some(parts) = self.parts.as_mut() else { return Poll::Ready(None) };
        let part = parts.poll_next_unpin(cx);
        match &part {
            Poll::Pending => self.place.wait_for_client(),
            Poll::Ready(Some(Ok(part))) => self.place.client_moved(part.len()),
            Poll::Ready(None | Some(Err(_))) => {
                self.place.client_is_done();
                self.parts = None;
            }
        }
        part.map_err(io::Error::other)
    }
}

impl Drop for RequestUpload {
    fn drop(&mut self) {
        // The app has all it wants. It does not ask for the end of a body whose length it was told.
        self.place.client_is_done();
        if let Some(refused) = self.linger.take()
            && let Some(rest) = self.parts.take()
            && let Ok(runtime) = tokio::runtime::Handle::try_current()
        {
            runtime.spawn(async move {
                tokio::select! { _ = timeout(LINGER, discard(rest)) => {} () = refused.wait() => {} }
            });
        }
    }
}

async fn discard(mut rest: BodyDataStream) {
    while let Ok(Some(Ok(_))) = timeout(LINGER_PAUSE, rest.next()).await {}
}
