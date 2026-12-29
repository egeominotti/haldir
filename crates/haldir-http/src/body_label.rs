//! How much of a body the WAF reads, by its label.

use axum::http::HeaderMap;
use axum::http::header::{CONTENT_ENCODING, CONTENT_TYPE};
use haldir_core::{is_binary_mime, opens_json};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Reads {
    /// Up to the limit.
    Everything,
    /// The same if it starts like JSON, which many apps parse whatever the label says. A file is passed on with
    /// its first bytes.
    OnlyJson,
    Nothing,
}

impl Reads {
    pub(crate) fn of(headers: &HeaderMap, inspect_multipart: bool) -> Self {
        let mut fields = headers.get_all(CONTENT_TYPE).iter();
        // Which one of several counts depends on the backend.
        let (Some(raw), None) = (fields.next().and_then(|v| v.to_str().ok()), fields.next()) else {
            return Self::Everything;
        };
        let mime = raw.split(';').next().unwrap_or(raw).trim();
        if mime.eq_ignore_ascii_case("multipart/form-data") {
            return if inspect_multipart { Self::Everything } else { Self::Nothing };
        }
        // Packed, JSON starts like any other packed data.
        if is_binary_mime(mime) && !headers.contains_key(CONTENT_ENCODING) { Self::OnlyJson } else { Self::Everything }
    }

    /// Whether the WAF needs more of a body behind `part`, the next one that came.
    pub(crate) fn goes_on(&mut self, part: &[u8]) -> bool {
        if *self == Self::OnlyJson && let Some(is_json) = opens_json(part) {
            *self = if is_json { Self::Everything } else { Self::Nothing };
        }
        *self != Self::Nothing
    }
}
