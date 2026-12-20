use crate::policy::{MAX_WAF_INSPECT_POST_BODY_BYTES, WafConfig};

use super::decode::{
    STACK_DECODE_BYTES, content_type_mime, ends_with_ci, is_binary_mime, walk_json_keys_and_strings,
};
use super::xxe_ssti_nosqli::{detect_nosqli_param_key, is_nosql_operator_key};
use super::{
    MAX_QUERY_PARAMS_INSPECTED, WafFinding, WafFindingKind, WafRequestView,
    inspect_delimited_params, inspect_slice,
};

const MAX_MULTIPART_PARTS: usize = 64;
const MAX_BOUNDARY_BYTES: usize = 128;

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
    let ct = content_type_mime(req.headers);

    if ct.is_some_and(|m| m.eq_ignore_ascii_case("application/x-www-form-urlencoded")) {
        let (finding, count) = inspect_delimited_params(cfg, body, limit, "body", stack, scratch);
        if finding.is_some() {
            return finding;
        }
        if count > MAX_QUERY_PARAMS_INSPECTED && cfg.protocol_anomalies {
            return Some(WafFinding {
                kind: WafFindingKind::ProtocolAnomaly,
                fingerprint: "proto:hpp_form_flood",
                location: "body",
            });
        }
        return None;
    }
    if ct.is_some_and(|m| m.eq_ignore_ascii_case("multipart/form-data")) {
        if !cfg.inspect_multipart {
            return None;
        }
        let boundary = extract_multipart_boundary(req.headers)?;
        return inspect_multipart_body(cfg, body, boundary, limit, stack, scratch);
    }
    if ct.is_some_and(|m| m.eq_ignore_ascii_case("application/json") || ends_with_ci(m, "+json")) {
        return inspect_json_body(cfg, body, limit, "body", stack, scratch);
    }
    if ct.is_some_and(is_binary_mime) {
        return None;
    }
    inspect_slice(cfg, body, false, limit, "body", stack, scratch)
}

fn inspect_json_body(
    cfg: &WafConfig,
    body: &[u8],
    limit: usize,
    location: &'static str,
    stack: &mut [u8; STACK_DECODE_BYTES],
    scratch: &mut Vec<u8>,
) -> Option<WafFinding> {
    if let Ok(root) = serde_json::from_slice::<serde_json::Value>(body) {
        return walk_json_keys_and_strings(
            &root,
            |k| {
                (cfg.syntactic_nosqli && is_nosql_operator_key(k)).then_some(WafFinding {
                    kind: WafFindingKind::SyntacticNosqli,
                    fingerprint: "nosqli:json_operator",
                    location,
                })
            },
            |s| inspect_slice(cfg, s.as_bytes(), false, limit, location, stack, scratch),
        );
    }
    inspect_slice(cfg, body, false, limit, location, stack, scratch)
}

fn inspect_multipart_body(
    cfg: &WafConfig,
    body: &[u8],
    boundary: &[u8],
    limit: usize,
    stack: &mut [u8; STACK_DECODE_BYTES],
    scratch: &mut Vec<u8>,
) -> Option<WafFinding> {
    visit_multipart_parts(body, boundary, |part| {
        if let Some(name) = part.name {
            if cfg.syntactic_nosqli && let Some(fp) = detect_nosqli_param_key(name.as_bytes()) {
                return Some(WafFinding {
                    kind: WafFindingKind::SyntacticNosqli,
                    fingerprint: fp,
                    location: "multipart:name",
                });
            }
            if let Some(f) = inspect_slice(cfg, name.as_bytes(), false, limit, "multipart:name", stack, scratch) {
                return Some(f);
            }
        }
        if let Some(fname) = part.filename
            && let Some(f) = inspect_slice(cfg, fname.as_bytes(), false, limit, "multipart:filename", stack, scratch)
        {
            return Some(f);
        }
        if part.is_binary_payload() || part.body.is_empty() {
            return None;
        }
        if part.content_type.is_some_and(|m| m.eq_ignore_ascii_case("application/json") || ends_with_ci(m, "+json")) {
            return inspect_json_body(cfg, part.body, limit, "multipart:body", stack, scratch);
        }
        inspect_slice(cfg, part.body, false, limit, "multipart:body", stack, scratch)
    })
}

/// Parsed view of a single bounded `multipart/form-data` part.
pub(super) struct MultipartPart<'a> {
    pub(super) name: Option<&'a str>,
    pub(super) filename: Option<&'a str>,
    pub(super) content_type: Option<&'a str>,
    pub(super) body: &'a [u8],
}

impl<'a> MultipartPart<'a> {
    /// Returns `true` when this part represents a binary upload payload whose raw bytes
    /// should not be scanned as text (field `name` and `filename` are still inspected).
    pub(super) fn is_binary_payload(&self) -> bool {
        if let Some(ct) = self.content_type
            && is_binary_mime(ct)
        {
            return true;
        }
        if self.filename.is_some() {
            let probe = self.body.get(..self.body.len().min(64)).unwrap_or(self.body);
            if probe.contains(&0) || has_binary_magic(probe) {
                return true;
            }
        }
        false
    }
}

/// Extracts the `boundary` parameter from a `Content-Type: multipart/form-data; boundary=...` header.
pub(super) fn extract_multipart_boundary<'a>(headers: &'a [(&'a str, &'a str)]) -> Option<&'a [u8]> {
    let raw = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
        .map(|(_, v)| *v)?;
    let (mime, params) = raw.split_once(';')?;
    if !mime.trim().eq_ignore_ascii_case("multipart/form-data") {
        return None;
    }
    for param in params.split(';') {
        let Some((k, v)) = param.split_once('=') else {
            continue;
        };
        if k.trim().eq_ignore_ascii_case("boundary") {
            let val = v.trim().trim_matches('"').trim();
            if !val.is_empty() && val.len() <= MAX_BOUNDARY_BYTES {
                return Some(val.as_bytes());
            }
        }
    }
    None
}

/// Walks up to `MAX_MULTIPART_PARTS` parts inside a bounded `multipart/form-data` body,
/// invoking `visit` on each part and returning early on the first match.
pub(super) fn visit_multipart_parts<'a, T, F>(
    body: &'a [u8],
    boundary: &[u8],
    mut visit: F,
) -> Option<T>
where
    F: FnMut(MultipartPart<'a>) -> Option<T>,
{
    let mut delim = Vec::with_capacity(boundary.len() + 2);
    delim.extend_from_slice(b"--");
    delim.extend_from_slice(boundary);

    let mut pos = find_subslice(body, &delim)?;
    pos += delim.len();

    let mut parts_seen = 0usize;
    while pos < body.len() && parts_seen < MAX_MULTIPART_PARTS {
        if body.get(pos..pos + 2) == Some(b"--") {
            break;
        }
        if body.get(pos..pos + 2) == Some(b"\r\n") {
            pos += 2;
        } else if body.get(pos) == Some(&b'\n') {
            pos += 1;
        } else {
            break;
        }

        let rest = body.get(pos..).unwrap_or(&[]);
        let (part_slice, next_pos) = match find_subslice(rest, &delim) {
            Some(rel) => (rest.get(..rel).unwrap_or(&[]), pos + rel + delim.len()),
            None => (rest, body.len()),
        };
        let part_slice = trim_trailing_crlf(part_slice);
        parts_seen = parts_seen.saturating_add(1);

        if let Some(part) = parse_part(part_slice)
            && let Some(found) = visit(part)
        {
            return Some(found);
        }
        pos = next_pos;
    }
    None
}

fn parse_part(slice: &[u8]) -> Option<MultipartPart<'_>> {
    let (hdr_bytes, body) = if let Some(idx) = find_subslice(slice, b"\r\n\r\n") {
        (slice.get(..idx)?, slice.get(idx + 4..)?)
    } else {
        let idx = find_subslice(slice, b"\n\n")?;
        (slice.get(..idx)?, slice.get(idx + 2..)?)
    };

    let hdr_text = std::str::from_utf8(hdr_bytes).ok()?;
    let mut name = None;
    let mut filename = None;
    let mut content_type = None;

    for line in hdr_text.lines() {
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        let key = k.trim();
        let val = v.trim();
        if key.eq_ignore_ascii_case("content-disposition") {
            for param in val.split(';') {
                if let Some((pk, pv)) = param.split_once('=') {
                    let pk = pk.trim();
                    let pv = pv.trim().trim_matches('"');
                    if pk.eq_ignore_ascii_case("name") {
                        name = Some(pv);
                    } else if pk.eq_ignore_ascii_case("filename") {
                        filename = Some(pv);
                    }
                }
            }
        } else if key.eq_ignore_ascii_case("content-type") {
            content_type = Some(val.split(';').next().unwrap_or(val).trim());
        }
    }

    Some(MultipartPart { name, filename, content_type, body })
}

fn trim_trailing_crlf(mut s: &[u8]) -> &[u8] {
    if s.ends_with(b"\r\n") {
        s = s.get(..s.len() - 2).unwrap_or(&[]);
    } else if s.ends_with(b"\n") {
        s = s.get(..s.len() - 1).unwrap_or(&[]);
    }
    s
}

fn has_binary_magic(probe: &[u8]) -> bool {
    probe.starts_with(b"\x89PNG\r\n\x1a\n")
        || probe.starts_with(b"\xff\xd8\xff")
        || probe.starts_with(b"GIF87a")
        || probe.starts_with(b"GIF89a")
        || probe.starts_with(b"%PDF-")
        || probe.starts_with(b"PK\x03\x04")
        || probe.starts_with(b"\x1f\x8b\x08")
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}
