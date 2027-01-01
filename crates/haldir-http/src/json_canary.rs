//! Zero-DOM streaming JSON top-level object validator for inline JSON canary injection.
//!
//! Validates that an upstream payload is a syntactically valid top-level JSON object and checks
//! whether the node's canary key already exists without allocating a `serde_json::Value` tree.

use std::borrow::Cow;
use std::fmt;

use axum::body::Bytes;
use axum::http::header::CONTENT_LENGTH;
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::Response;
use haldir_core::PassiveOnlySanitizer;
use serde::de::{self, DeserializeSeed, Deserializer, IgnoredAny, MapAccess, Visitor};

use crate::inline_permit::InlinePermit;
use crate::stealth_bait::{
    BufferOutcome, JSON_CANARY_BUFFER_TIMEOUT, MAX_INLINE_JSON_CANARY_BYTES, PolymorphicCoreBait,
    buffer_bounded_stream, stream_upstream, strip_body_validators,
};

pub(crate) struct TopLevelObjectInfo {
    pub(crate) is_empty: bool,
    pub(crate) has_conflict: bool,
}

struct TopLevelObjectSeed<'a> {
    forbidden_key: &'a str,
}

impl<'de> DeserializeSeed<'de> for TopLevelObjectSeed<'_> {
    type Value = TopLevelObjectInfo;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        deserializer.deserialize_any(TopLevelObjectVisitor {
            forbidden_key: self.forbidden_key,
        })
    }
}

struct TopLevelObjectVisitor<'a> {
    forbidden_key: &'a str,
}

impl<'de> Visitor<'de> for TopLevelObjectVisitor<'_> {
    type Value = TopLevelObjectInfo;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a top-level JSON object")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let mut is_empty = true;
        let mut has_conflict = false;
        while let Some(key) = map.next_key::<Cow<'de, str>>()? {
            is_empty = false;
            if key.as_ref() == self.forbidden_key {
                has_conflict = true;
            }
            let _ = map.next_value::<IgnoredAny>()?;
        }
        Ok(TopLevelObjectInfo {
            is_empty,
            has_conflict,
        })
    }

    fn visit_bool<E: de::Error>(self, _: bool) -> Result<Self::Value, E> {
        Err(E::custom("not an object"))
    }
    fn visit_i64<E: de::Error>(self, _: i64) -> Result<Self::Value, E> {
        Err(E::custom("not an object"))
    }
    fn visit_u64<E: de::Error>(self, _: u64) -> Result<Self::Value, E> {
        Err(E::custom("not an object"))
    }
    fn visit_f64<E: de::Error>(self, _: f64) -> Result<Self::Value, E> {
        Err(E::custom("not an object"))
    }
    fn visit_str<E: de::Error>(self, _: &str) -> Result<Self::Value, E> {
        Err(E::custom("not an object"))
    }
    fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
        Err(E::custom("not an object"))
    }
    fn visit_seq<A: de::SeqAccess<'de>>(self, _: A) -> Result<Self::Value, A::Error> {
        Err(de::Error::custom("not an object"))
    }
}

/// Validates that `text` is a complete JSON object (with zero trailing garbage) and reports
/// whether it is empty or already contains `forbidden_key`.
pub(crate) fn inspect_top_level_json_object(
    text: &str,
    forbidden_key: &str,
) -> Option<TopLevelObjectInfo> {
    let mut de = serde_json::Deserializer::from_str(text);
    let info = TopLevelObjectSeed { forbidden_key }.deserialize(&mut de).ok()?;
    de.end().ok()?;
    Some(info)
}

/// Appends an object with the token and the path of the bait to top-level JSON objects that do not
/// already have a member of that name. Validated through [`PassiveOnlySanitizer::sanitize`].
pub(crate) fn inject_json_body_canary(
    buf: &[u8], bait: &PolymorphicCoreBait, allowed_origin: &str,
) -> Option<String> {
    let text = std::str::from_utf8(buf).ok()?;
    let [name, id, path] = bait.json_names;
    let info = inspect_top_level_json_object(text, name)?;
    if info.has_conflict {
        return None;
    }
    let head = text.trim_end().strip_suffix('}')?;
    let sep = if info.is_empty { "" } else { "," };
    let tok_json = serde_json::to_string(&bait.token).ok()?;
    let path_json = serde_json::to_string(&bait.stealth_path).ok()?;
    let mut raw = String::with_capacity(
        head.len() + sep.len() + name.len() + id.len() + path.len() + tok_json.len() + path_json.len() + 16,
    );
    raw.push_str(head);
    raw.push_str(sep);
    raw.push('"');
    raw.push_str(name);
    raw.push_str("\":{\"");
    raw.push_str(id);
    raw.push_str("\":");
    raw.push_str(&tok_json);
    raw.push_str(",\"");
    raw.push_str(path);
    raw.push_str("\":");
    raw.push_str(&path_json);
    raw.push_str("}}");
    let safe = PassiveOnlySanitizer::sanitize(&raw, allowed_origin).ok()?;
    Some(safe.as_str().to_owned())
}

pub(crate) fn finish_json_canary_bytes(
    status: StatusCode, mut out_headers: HeaderMap, buf: Bytes,
    bait: &PolymorphicCoreBait, allowed_origin: &str, permit: InlinePermit,
) -> Response {
    let body = if let Some(decorated) = inject_json_body_canary(&buf, bait, allowed_origin) {
        out_headers.insert(CONTENT_LENGTH, HeaderValue::from(decorated.len()));
        strip_body_validators(&mut out_headers);
        Bytes::from(decorated)
    } else {
        buf
    };
    stream_upstream(status, out_headers, Some(body), futures_util::stream::empty(), permit)
}

/// Buffers up to `MAX_INLINE_JSON_CANARY_BYTES` (256 KiB) with a 5s timeout, injecting the bait
/// into JSON objects or failing open to the untouched upstream stream/bytes.
pub(crate) async fn handle_inline_json_canary(
    status: StatusCode, upstream: axum::http::Response<axum::body::Body>, out_headers: HeaderMap,
    bait: PolymorphicCoreBait, allowed_origin: String, permit: InlinePermit,
) -> Response {
    let hint = out_headers.get(CONTENT_LENGTH).and_then(|v| v.to_str().ok()).and_then(|s| s.trim().parse::<usize>().ok());
    let json = buffer_bounded_stream(Box::pin(upstream.into_body().into_data_stream()), MAX_INLINE_JSON_CANARY_BYTES, JSON_CANARY_BUFFER_TIMEOUT, hint);
    let json = match permit.unless_reclaimed(json).await { Ok(json) => json, Err(busy) => return busy };
    match json {
        BufferOutcome::Passthrough { prefix, rest } => stream_upstream(status, out_headers, Some(Bytes::from(prefix)), rest, permit),
        BufferOutcome::StreamErr { prefix, err } => stream_upstream(
            status, out_headers, Some(Bytes::from(prefix)),
            futures_util::stream::once(async move { Err(err) }), permit,
        ),
        BufferOutcome::Complete(buf) => finish_json_canary_bytes(status, out_headers, buf, &bait, &allowed_origin, permit),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_serde_value_object_semantics() {
        let cases = [
            ("{}", Some((true, false))),
            (r#"{"a":1,"nested":{"b":[1,2,3]}}"#, Some((false, false))),
            (r#"{"trace":true}"#, Some((false, true))),
            (r#"{"\u0074race":1}"#, Some((false, true))),
            ("[1,2,3]", None),
            ("\"hello\"", None),
            ("123", None),
            ("true", None),
            ("null", None),
            (r#"{"a":1} trailing"#, None),
            (r#"{"a":1"#, None),
        ];
        for (input, expected) in cases {
            let got = inspect_top_level_json_object(input, "trace")
                .map(|info| (info.is_empty, info.has_conflict));
            assert_eq!(got, expected, "mismatch for {input:?}");
        }
    }
}
