use std::borrow::Cow;

use super::super::decode::is_binary_mime;

pub(super) const DISPOSITION: &str = "content-disposition";

/// Parsed view of a single `multipart/form-data` part.
pub(super) struct MultipartPart<'a> {
    pub(super) headers: Cow<'a, str>,
    pub(super) body: &'a [u8],
    /// Every backend finds this part, with these headers, at this place of the body.
    pub(super) is_certain: bool,
}

impl MultipartPart<'_> {
    pub(super) fn header_values(&self, name: &'static str) -> impl Iterator<Item = &str> {
        self.headers.lines().filter_map(move |line| {
            let (key, val) = line.split_once(':')?;
            key.trim().eq_ignore_ascii_case(name).then_some(val.trim())
        })
    }

    pub(super) fn disposition_params(&self) -> impl Iterator<Item = (&str, &str)> {
        self.header_values(DISPOSITION).flat_map(quoted_params)
    }

    pub(super) fn content_type(&self) -> Option<&str> {
        self.header_values("content-type").next().map(|v| v.split(';').next().unwrap_or(v).trim())
    }

    /// Complete, unfolded and with CRLF line ends, so that every backend reads the same lines.
    pub(super) fn has_plain_headers(&self) -> bool {
        self.headers.strip_suffix("\r\n\r\n").is_some_and(|block| {
            block.split("\r\n").all(|line| {
                !line.contains(char::is_control)
                    && line.split_once(':').is_some_and(|(key, _)| !key.contains(char::is_whitespace))
            })
        })
    }

    /// Whether backends agree that this part is a file. Without a filename, or with an empty one, it
    /// reaches the application as an ordinary field whatever its `Content-Type` says, and they
    /// disagree about unusual headers (`filename*=UTF-8''` empties the name in Go and Django).
    ///
    /// Known gap: Bun 1.5 also takes a part with an unquoted `name=x` for a field. .NET clients
    /// write exactly that for uploads, so it is accepted here.
    pub(super) fn is_upload(&self) -> bool {
        let disposition = self.header_values(DISPOSITION).next().and_then(|v| v.split_once(';'));
        let Some((kind, params)) = disposition else { return false };
        let is_filename = |key: &str| key.eq_ignore_ascii_case("filename");
        self.is_certain
            && find_ci(self.headers.as_bytes(), DISPOSITION).count() == 1
            && kind.trim().eq_ignore_ascii_case("form-data")
            && is_plain_params(params)
            && quoted_params(params).any(|(key, _)| is_filename(key))
            && quoted_params(params).all(|(key, val)| {
                let has_name = || val.rsplit('\'').next().is_some_and(|n| n.contains(char::is_alphanumeric));
                key.is_empty()
                    || key.eq_ignore_ascii_case("name")
                    || (is_filename(key.strip_suffix('*').unwrap_or(key)) && has_name())
            })
    }

    /// Returns `true` when this part is a file upload with a binary payload whose raw bytes
    /// should not be scanned as text (field `name` and `filename` are still inspected).
    pub(super) fn is_binary_payload(&self) -> bool {
        let probe = self.body.get(..self.body.len().min(64)).unwrap_or(self.body);
        self.is_upload()
            && (self.content_type().is_some_and(is_binary_mime)
                || probe.contains(&0)
                || has_binary_magic(probe))
    }
}

/// The first empty line ends the headers, whichever line ending it uses. A part without one (cut by
/// the inspection limit, or malformed) is read both as headers and as text.
pub(super) fn parse_part(slice: &[u8]) -> MultipartPart<'_> {
    let mut pos = 0usize;
    let body_start = slice.split_inclusive(|&b| b == b'\n').find_map(|line| {
        pos += line.len();
        matches!(line, b"\r\n" | b"\n").then_some(pos)
    });
    let (headers, body) = body_start.and_then(|at| slice.split_at_checked(at)).unwrap_or((slice, slice));
    MultipartPart { headers: String::from_utf8_lossy(headers), body, is_certain: false }
}

pub(super) fn trim_trailing_crlf(mut s: &[u8]) -> &[u8] {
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

/// Splits `key=value` parameters at each `;` outside quotes (PHP accepts single quotes too).
pub(super) fn quoted_params(raw: &str) -> impl Iterator<Item = (&str, &str)> {
    let (mut quote, mut escaped) = (None, false);
    raw.split(move |c: char| {
        let is_end = c == ';' && quote.is_none();
        if matches!(c, '"' | '\'') && !escaped && quote.is_none_or(|open| open == c) {
            quote = if quote.is_none() { Some(c) } else { None };
        }
        escaped = c == '\\' && !escaped && quote.is_some();
        is_end
    })
    .map(|param| param.split_once('=').unwrap_or((param, "")))
    .map(|(k, v)| {
        let v = v.trim();
        let inner = |q: char| v.strip_prefix(q)?.strip_suffix(q);
        (k.trim_ascii(), inner('"').or_else(|| inner('\'')).unwrap_or(v))
    })
}

/// Whether every backend splits `raw` like [`quoted_params`]: they disagree about single quotes, about
/// `\\"` (an escaped quote in PHP and Django, the end of the value in Go), and a blank before `=`.
pub(super) fn is_plain_params(raw: &str) -> bool {
    let mut unquoted = raw.split('"').step_by(2);
    !raw.contains("\\\"")
        && raw.split('"').count() % 2 == 1
        && unquoted.all(|text| !text.replace("''", "").contains('\'') && !text.contains(" ="))
}

/// Offsets of `needle` in `haystack`, ignoring ASCII case.
pub(super) fn find_ci(haystack: &[u8], needle: &str) -> impl Iterator<Item = usize> {
    let windows = haystack.windows(needle.len()).enumerate();
    windows.filter(|(_, w)| w.eq_ignore_ascii_case(needle.as_bytes())).map(|(at, _)| at)
}
