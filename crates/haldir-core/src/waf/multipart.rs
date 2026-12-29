mod charset;
mod inflate;
mod part;
mod transfer;

use std::borrow::Cow;

use crate::policy::{MAX_WAF_INSPECT_POST_BODY_BYTES, WafConfig};

use super::binary_body::inspect_text;
use super::decode::{
    STACK_DECODE_BYTES, content_type, content_type_mime, ends_with_ci, is_binary_mime,
};
use super::json_body::{inspect_json_body, inspect_mislabelled_json, inspect_unlabelled_json, opens_json};
use super::xxe_ssti_nosqli::detect_nosqli_param_key;
use super::{
    WafFinding, WafFindingKind, WafRequestView, inspect_delimited_params, inspect_slice,
};
use charset::decoded_texts;
use inflate::unpacked_bodies;
use part::{
    DISPOSITION, MultipartPart, find_ci, is_plain_params, parse_part, quoted_params, trim_trailing_crlf,
};
use transfer::decoded_bodies;

/// Inspects bounded `POST`/`PUT`/`PATCH` request bodies (form-urlencoded, multipart/form-data,
/// JSON object keys + string values, XML/plain text) while skipping binary MIME types.
pub(super) fn inspect_body(
    cfg: &WafConfig,
    req: &WafRequestView<'_>,
    stack: &mut [u8; STACK_DECODE_BYTES],
    scratch: &mut Vec<u8>,
) -> Option<WafFinding> {
    let is_write = req.method.eq_ignore_ascii_case("POST")
        || req.method.eq_ignore_ascii_case("PUT")
        || req.method.eq_ignore_ascii_case("PATCH");
    if !is_write || cfg.inspect_post_body_bytes == 0 {
        return None;
    }
    let raw = req.body.filter(|b| !b.is_empty())?;
    let limit = cfg.inspect_post_body_bytes.min(MAX_WAF_INSPECT_POST_BODY_BYTES);
    let body = raw.get(..raw.len().min(limit)).unwrap_or(raw);
    // Some backends unpack and transcode a body by its labels, and others, like PHP, ignore them.
    let unpacked = unpacked_bodies(req.headers, body, limit);
    if unpacked.is_empty() && opens_json(body) == Some(false) && content_type_mime(req.headers).is_some_and(is_binary_mime) {
        return None;
    }
    std::iter::once(body).chain(unpacked.iter().map(Vec::as_slice)).find_map(|body| {
        inspect_typed_body(cfg, req.headers, body, stack, scratch).or_else(|| {
            // Each part of a multipart body has a character set of its own.
            let is_multipart =
                content_type_mime(req.headers).is_some_and(|m| m.eq_ignore_ascii_case("multipart/form-data"));
            decoded_texts(if is_multipart { &[] } else { body }, content_type(req.headers).unwrap_or(""))
                .find_map(|text| inspect_typed_body(cfg, req.headers, text.as_bytes(), stack, scratch))
        })
    })
}

fn inspect_typed_body(
    cfg: &WafConfig,
    headers: &[(&str, &str)],
    body: &[u8],
    stack: &mut [u8; STACK_DECODE_BYTES],
    scratch: &mut Vec<u8>,
) -> Option<WafFinding> {
    let limit = body.len();
    let ct = content_type_mime(headers);
    if ct.is_some_and(|m| m.eq_ignore_ascii_case("multipart/form-data")) {
        if !cfg.inspect_multipart {
            return None;
        }
        // Without a boundary no part is known to be a file, so all of it is read as text below.
        if let Some((boundary, is_certain)) = extract_multipart_boundary(headers) {
            return inspect_multipart_body(cfg, body, boundary, is_certain, limit, stack, scratch);
        }
    }
    if ct.is_some_and(|m| m.eq_ignore_ascii_case("application/json") || ends_with_ci(m, "+json")) {
        return inspect_json_body(cfg, body, limit, "body", stack, scratch);
    }
    if ct.is_some_and(is_binary_mime) {
        return inspect_mislabelled_json(cfg, body, stack, scratch);
    }
    // Many backends parse JSON whatever the label says (`request.json()`, `json_decode`). Read as
    // text, its escapes hide a payload.
    if let Some(found) = inspect_unlabelled_json(cfg, body, stack, scratch) {
        return Some(found);
    }
    if ct.is_some_and(|m| m.eq_ignore_ascii_case("application/x-www-form-urlencoded")) {
        let (finding, is_flood) = inspect_delimited_params(cfg, body, limit, "body", stack, scratch);
        if finding.is_some() {
            return finding;
        }
        // An order or a survey has far more fields than an address has parameters. What stands behind
        // those that are read one by one is read as one text, which hides the names of the fields.
        if is_flood && cfg.protocol_anomalies {
            return Some(WafFinding {
                kind: WafFindingKind::ProtocolAnomaly,
                fingerprint: "proto:hpp_form_flood",
                location: "body",
            });
        }
        return None;
    }
    inspect_text(cfg, body, limit, "body", stack, scratch)
}

fn inspect_multipart_body(
    cfg: &WafConfig,
    body: &[u8],
    boundary: &[u8],
    is_certain: bool,
    limit: usize,
    stack: &mut [u8; STACK_DECODE_BYTES],
    scratch: &mut Vec<u8>,
) -> Option<WafFinding> {
    visit_multipart_parts(body, boundary, is_certain, |part| {
        for (key, val) in part.disposition_params() {
            let location = if key.eq_ignore_ascii_case("name") {
                "multipart:name"
            } else if key.eq_ignore_ascii_case("filename") {
                "multipart:filename"
            } else {
                continue;
            };
            if location == "multipart:name"
                && cfg.syntactic_nosqli
                && let Some(fingerprint) = detect_nosqli_param_key(val.as_bytes())
            {
                return Some(WafFinding { kind: WafFindingKind::SyntacticNosqli, fingerprint, location });
            }
            if let Some(f) = inspect_slice(cfg, val.as_bytes(), false, limit, location, stack, scratch) {
                return Some(f);
            }
        }
        // A backend may split these headers in another way than the loop above. Without an empty line
        // the body is the same text and is checked below.
        if part.headers.as_bytes() != part.body
            && !(part.has_plain_headers() && part.header_values(DISPOSITION).all(is_plain_params))
            && let Some(f) = inspect_slice(cfg, part.headers.as_bytes(), false, limit, "multipart:header", stack, scratch)
        {
            return Some(f);
        }
        inspect_part_body(cfg, &part, limit, stack, scratch).or_else(|| {
            decoded_bodies(&part).find_map(|body| {
                let headers = Cow::Borrowed(part.headers.as_ref());
                let decoded = MultipartPart { headers, body: &body, is_certain: part.is_certain };
                inspect_part_body(cfg, &decoded, limit, stack, scratch)
            })
        })
    })
}

fn inspect_part_body(
    cfg: &WafConfig,
    part: &MultipartPart<'_>,
    limit: usize,
    stack: &mut [u8; STACK_DECODE_BYTES],
    scratch: &mut Vec<u8>,
) -> Option<WafFinding> {
    // For example an XML file in UTF-16, whose zeros look like binary data.
    let label = part.header_values("content-type").next().unwrap_or("");
    let decoded = decoded_texts(part.body, label).find_map(|text| {
        let headers = Cow::Borrowed(part.headers.as_ref());
        let decoded = MultipartPart { headers, body: text.as_bytes(), is_certain: part.is_certain };
        inspect_text_part(cfg, &decoded, text.len(), stack, scratch)
    });
    decoded.or_else(|| inspect_text_part(cfg, part, limit, stack, scratch))
}

fn inspect_text_part(
    cfg: &WafConfig,
    part: &MultipartPart<'_>,
    limit: usize,
    stack: &mut [u8; STACK_DECODE_BYTES],
    scratch: &mut Vec<u8>,
) -> Option<WafFinding> {
    if part.is_binary_payload() || part.body.is_empty() {
        return None;
    }
    let is_upload = part.is_upload();
    if part.content_type().is_some_and(|m| m.eq_ignore_ascii_case("application/json") || ends_with_ci(m, "+json")) {
        let found = inspect_json_body(cfg, part.body, limit, "multipart:body", stack, scratch);
        // The application gets an ordinary field as text, whatever its label says.
        if found.is_some() || is_upload {
            return found;
        }
    }
    if is_upload {
        return inspect_text(cfg, part.body, limit, "multipart:body", stack, scratch);
    }
    inspect_slice(cfg, part.body, false, limit, "multipart:body", stack, scratch)
}

/// Extracts the `boundary` parameter from a `Content-Type: multipart/form-data; boundary=...` header,
/// and whether every backend takes the same one (which of two counts depends on the backend).
fn extract_multipart_boundary<'a>(headers: &'a [(&'a str, &'a str)]) -> Option<(&'a [u8], bool)> {
    let (mime, params) = content_type(headers)?.split_once(';')?;
    if !mime.trim().eq_ignore_ascii_case("multipart/form-data") {
        return None;
    }
    let (key, val) = quoted_params(params).find(|(k, v)| k.eq_ignore_ascii_case("boundary") && !v.is_empty())?;
    let mentions = quoted_params(params)
        .filter(|(k, v)| [k, v].iter().any(|s| find_ci(s.as_bytes(), "boundary").next().is_some()))
        .count();
    let is_certain =
        key == "boundary" && mentions == 1 && is_plain_params(params) && !val.contains([',', ' ', '"']);
    Some((val.trim_end().as_bytes(), is_certain))
}

/// Walks the parts inside a bounded `multipart/form-data` body, invoking `visit` on each part and
/// returning early on the first match.
///
/// Text before the first delimiter and behind a closing one is visited like a part without
/// headers: backends disagree about what a delimiter is, and PHP reads parts behind a closing one.
/// From the first irregularity on, no part is certain any more.
fn visit_multipart_parts<'a, T, F>(
    body: &'a [u8],
    boundary: &[u8],
    mut is_certain: bool,
    mut visit: F,
) -> Option<T>
where
    F: FnMut(MultipartPart<'a>) -> Option<T>,
{
    let mut delim = Vec::with_capacity(boundary.len() + 2);
    delim.extend_from_slice(b"--");
    delim.extend_from_slice(boundary);

    let (mut start, mut is_part) = (0usize, false);
    loop {
        let next = next_delimiter(body, start, &delim);
        let end = next.map_or(body.len(), |(at, ..)| at);
        let raw = body.get(start..end).unwrap_or(&[]);
        let slice = trim_trailing_crlf(raw);
        let mut part = if is_part {
            parse_part(slice)
        } else {
            MultipartPart { headers: Cow::Borrowed(""), body: slice, is_certain }
        };
        // Some backends accept a delimiter anywhere in a line, so part headers inside this text may
        // begin a part of their own.
        let text = part.body;
        let mut inner = find_ci(text, DISPOSITION).peekable();
        is_certain &= inner.peek().is_none()
            && if is_part { part.has_plain_headers() } else { slice.trim_ascii().is_empty() };
        part.is_certain = is_certain;
        if let Some(found) = visit(part) {
            return Some(found);
        }
        while let Some(at) = inner.next() {
            let end = inner.peek().copied().unwrap_or(text.len());
            if let Some(found) = text.get(at..end).and_then(|inner_part| visit(parse_part(inner_part))) {
                return Some(found);
            }
        }
        let (_, line_end, tail) = next?;
        is_certain &= tail == b"\r\n" && (raw.is_empty() || raw.ends_with(b"\r\n"));
        (start, is_part) = (line_end, !tail.starts_with(b"--"));
    }
}

/// Finds the first delimiter line from the line starting at `line` on. Returns its offset, the
/// offset behind it and the rest of the line, which starts with `--` in a closing delimiter. A line
/// that only begins like a delimiter is ordinary content.
fn next_delimiter<'a>(body: &'a [u8], mut line: usize, delim: &[u8]) -> Option<(usize, usize, &'a [u8])> {
    loop {
        let rest = body.get(line..).filter(|r| !r.is_empty())?;
        let len = rest.iter().position(|&b| b == b'\n').map_or(rest.len(), |n| n + 1);
        if let Some(tail) = rest.get(..len).and_then(|l| l.strip_prefix(delim))
            && tail.strip_prefix(b"--").unwrap_or(tail).trim_ascii().is_empty()
        {
            return Some((line, line + len, tail));
        }
        line += len;
    }
}
