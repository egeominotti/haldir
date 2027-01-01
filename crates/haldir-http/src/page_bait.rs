//! The bait at the end of HTML pages, and which answers are pages: apps also send fragments, numbers and JSON as
//! `text/html`, and the scripts that asked for these would choke on it.

use std::time::Duration;

use axum::body::{Body, Bytes};
use axum::http::{HeaderMap, Method, StatusCode};
use axum::response::Response;
use futures_util::{StreamExt as _, stream};
use tokio::time::{Instant, timeout_at};

use crate::inline_permit::InlinePermit;
use crate::stealth_bait::{HtmlPageBait, attach_stealth_headers, inject_html_canary_parts, stream_upstream};

const BYTE_ORDER_MARK: &[u8] = b"\xEF\xBB\xBF";
/// Blank lines before a page come from templates. Whoever sends more than this is left alone.
const LONGEST_START: usize = 1024;
/// How long the head of an answer may wait for the first bytes of its body.
const START_TIMEOUT: Duration = Duration::from_secs(5);

/// An answer that may be a page, with the bait for it.
pub(crate) struct HtmlAnswer {
    pub(crate) upstream: axum::http::Response<Body>,
    pub(crate) out_headers: HeaderMap,
    pub(crate) bait: HtmlPageBait,
    pub(crate) permit: InlinePermit,
}

/// Whether the visitor may want a page. Browsers say what they load something for (over HTTPS), and script libraries
/// that they ask.
pub(crate) fn may_want_page(method: &Method, headers: &HeaderMap) -> bool {
    let is_shown = |dest: &[u8]| matches!(dest, b"document" | b"iframe" | b"frame");
    *method == Method::GET
        && !headers.contains_key("x-requested-with")
        && headers.get("sec-fetch-dest").is_none_or(|dest| is_shown(dest.as_bytes()))
}

/// Whether a body that starts like this is a whole page. `None` if more of it is needed to tell.
fn starts_page(start: &[u8]) -> Option<bool> {
    if BYTE_ORDER_MARK.starts_with(start) { return None; }
    let text = start.strip_prefix(BYTE_ORDER_MARK).unwrap_or(start).trim_ascii_start();
    let mut may_follow = false;
    for tag in [&b"<!doctype"[..], b"<html"] {
        let common = text.len().min(tag.len());
        if text.get(..common).zip(tag.get(..common)).is_some_and(|(text, tag)| text.eq_ignore_ascii_case(tag)) {
            if common == tag.len() { return Some(true); }
            may_follow = true;
        }
    }
    (!may_follow).then_some(false)
}

/// Synchronously finishes an already-buffered HTML body (zero async timer / stream re-wrapping).
pub(crate) fn finish_html_buffered(
    status: StatusCode, mut out_headers: HeaderMap, buf: Bytes, bait: &HtmlPageBait, permit: InlinePermit,
) -> Response {
    if starts_page(&buf) == Some(true) {
        let suffix = inject_html_canary_parts(
            bait.link_header_value.as_ref(), bait.request_id_header_value.as_ref(), &bait.html_suffix_bytes, &mut out_headers,
        );
        return stream_upstream(status, out_headers, Some(buf), stream::iter([Ok(suffix)]), permit);
    }
    attach_stealth_headers(&mut out_headers, bait.link_header_value.as_ref(), bait.request_id_header_value.as_ref());
    stream_upstream(status, out_headers, Some(buf), stream::empty(), permit)
}

/// Adds the bait if the answer is a page, and passes on anything else with the body that it has.
pub(crate) async fn finish_html(status: StatusCode, answer: HtmlAnswer) -> Response {
    let HtmlAnswer { upstream, mut out_headers, bait, permit } = answer;
    let (mut rest, mut start, deadline) = (Box::pin(upstream.into_body().into_data_stream().fuse()), Bytes::new(), Instant::now() + START_TIMEOUT);
    let look = async {
        loop {
            if let Some(is_page) = starts_page(&start) { return (is_page, None); }
            if start.len() > LONGEST_START { return (false, None); }
            match timeout_at(deadline, rest.next()).await {
                Ok(Some(Ok(part))) => start = if start.is_empty() { part } else { [start.as_ref(), part.as_ref()].concat().into() },
                Ok(Some(Err(err))) => return (false, Some(err)),
                Ok(None) | Err(_) => return (false, None),
            }
        }
    };
    let (is_page, broken) = match permit.unless_reclaimed(look).await { Ok(seen) => seen, Err(busy) => return busy };
    if is_page {
        let suffix = inject_html_canary_parts(
            bait.link_header_value.as_ref(), bait.request_id_header_value.as_ref(), &bait.html_suffix_bytes, &mut out_headers,
        );
        return stream_upstream(status, out_headers, Some(start), rest.chain(stream::iter([Ok(suffix)])), permit);
    }
    attach_stealth_headers(&mut out_headers, bait.link_header_value.as_ref(), bait.request_id_header_value.as_ref());
    stream_upstream(status, out_headers, Some(start), stream::iter(broken.map(Err)).chain(rest), permit)
}

#[cfg(test)]
mod tests {
    use super::starts_page;

    #[test]
    fn a_page_is_known_by_its_first_tag() {
        for page in ["<!DOCTYPE html>", "<html>", "\r\n\t <HTML lang=it>", "\u{feff}<!doctype html>", "\u{feff}\n<html"] {
            assert_eq!(starts_page(page.as_bytes()), Some(true), "{page:?}");
            // It may come in any number of parts.
            let known = (0..page.len()).find_map(|len| starts_page(&page.as_bytes()[..len]));
            assert!(known.is_none_or(|is_page| is_page), "{page:?}");
        }
        for other in ["{\"ok\":1}", "0", "<li>row</li>", "<h1>", "<!-- row -->", " x", "\u{feff}[]", "\u{fffe}"] {
            assert_eq!(starts_page(other.as_bytes()), Some(false), "{other:?}");
        }
    }
}
