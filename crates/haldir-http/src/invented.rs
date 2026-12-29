//! What Haldir answers itself may stay in no cache on the way. A trap also looks at headers that a cache does not tell answers
//! apart by, so a decoy could take the place of a file of the site for everybody.

use axum::http::HeaderValue;
use axum::http::header::CACHE_CONTROL;
use axum::response::Response;

/// Marks an answer that came from the app, which decides itself how long it is kept.
#[derive(Clone, Copy)]
pub(crate) struct OfTheApp;

/// For every answer that leaves, so that none is forgotten: whatever is not marked is made up.
pub(crate) fn keep_from_caches(mut answer: Response) -> Response {
    if answer.extensions().get::<OfTheApp>().is_none() {
        answer.headers_mut().insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    }
    answer
}
