//! Requests to Elasticsearch, and the form of its answers.

use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncReadExt};

use crate::server::{MAX_LINE_BYTES, TLS_HANDSHAKE};

/// Longer questions than real programs send. More of a body is read and thrown away, up to a limit where the connection ends.
const MAX_BODY_BYTES: usize = 64 * 1024;
const MAX_IGNORED_BYTES: u64 = 256 * 1024;
/// So much of a line is enough to know the header.
const MAX_KEPT_LINE: usize = 256;

pub(crate) struct Request {
    pub(crate) method: String,
    pub(crate) target: String,
    /// `HTTP/1.1`, or the name of another protocol.
    pub(crate) protocol: String,
    pub(crate) json: bool,
    pub(crate) content_type: String,
    pub(crate) body: String,
    /// The body was longer than what is here.
    pub(crate) is_cut: bool,
    pub(crate) keep_alive: bool,
    pub(crate) any_page_can_send_it: bool,
}

pub(crate) enum Read {
    Request(Request),
    Tls,
    /// Something that is not HTTP.
    Garbage,
    TooLong(Long),
    End,
}

/// The beginning of a request whose first line or whose headers are too long.
pub(crate) struct Long {
    /// It is the first line.
    pub(crate) is_line: bool,
    head: Vec<u8>,
    /// The end of the headers was reached.
    is_whole: bool,
}

impl Long {
    /// Reads on, to know who sent this. Whoever sends no end is judged by what is there.
    pub(crate) async fn read_rest<R: AsyncBufRead + Unpin>(&mut self, reader: &mut R) {
        let mut rest = reader.take(MAX_IGNORED_BYTES);
        // What follows of the line that was too long says nothing.
        let mut is_cut = !self.head.ends_with(b"\n");
        if is_cut { self.head.push(b'\n'); }
        let mut line = Vec::new();
        while let Ok(1..) = (&mut rest).take(MAX_LINE_BYTES as u64).read_until(b'\n', &mut line).await {
            if !is_cut && (line == b"\r\n" || line == b"\n") { return self.is_whole = true; }
            let has_end = line.ends_with(b"\n");
            if !is_cut && self.head.len() < MAX_BODY_BYTES {
                self.head.extend_from_slice(line.get(..MAX_KEPT_LINE).unwrap_or(line.trim_ascii_end()));
                self.head.push(b'\n');
            }
            is_cut = !has_end;
            line.clear();
        }
    }

    pub(crate) fn any_page_can_send_it(&self) -> bool {
        let head = String::from_utf8_lossy(&self.head);
        let method = head.split_ascii_whitespace().next().unwrap_or_default().to_ascii_uppercase();
        if self.is_whole || headers(&head).any(|(name, _)| name == "user-agent") { return any_page_can_send(&method, &head); }
        matches!(method.as_str(), "GET" | "HEAD" | "POST" | "OPTIONS")
    }
}

/// `max_headers` is the limit of the version, which counts the lines behind the first one.
pub(crate) async fn read_request<R: AsyncBufRead + Unpin>(reader: &mut R, max_headers: usize) -> std::io::Result<Read> {
    if reader.fill_buf().await?.starts_with(&TLS_HANDSHAKE) { return Ok(Read::Tls); }
    let (mut head, mut limit) = (Vec::with_capacity(512), MAX_LINE_BYTES + 1);
    loop {
        let before = head.len();
        let read = (&mut *reader).take((limit + 1 - before) as u64).read_until(b'\n', &mut head).await?;
        if read == 0 {
            if before == 0 { return Ok(Read::End); }
            break;
        }
        if head.len() > limit { return Ok(Read::TooLong(Long { is_line: before == 0, head, is_whole: false })); }
        if before == 0 { limit = head.len() + max_headers; }
        let line = head.get(before..).unwrap_or_default();
        if line == b"\r\n" || line == b"\n" {
            // Netty passes over empty lines before a request.
            if before == 0 {
                (head, limit) = (Vec::new(), MAX_LINE_BYTES + 1);
                continue;
            }
            break;
        }
    }
    let head = String::from_utf8_lossy(&head).into_owned();
    let mut words = head.lines().next().unwrap_or_default().split_ascii_whitespace();
    let (Some(method), Some(target), Some(protocol), None) = (words.next(), words.next(), words.next(), words.next()) else {
        return Ok(Read::Garbage);
    };
    if !protocol.contains('/') { return Ok(Read::Garbage); }
    let header = |wanted: &str| headers(&head).find(|(name, _)| name == wanted).map(|(_, value)| value.to_owned());
    let connection = header("connection").unwrap_or_default().to_ascii_lowercase();
    let content_type = header("content-type").unwrap_or_default();
    let essence = content_type.split(';').next().unwrap_or_default().trim().to_ascii_lowercase();
    let size = header("content-length").and_then(|size| size.parse::<u64>().ok()).unwrap_or(0);
    let chunked = header("transfer-encoding").is_some_and(|value| value.to_ascii_lowercase().contains("chunked"));
    let mut request = Request {
        any_page_can_send_it: any_page_can_send(&method.to_ascii_uppercase(), &head),
        method: method.to_owned(), target: target.to_owned(), protocol: protocol.to_owned(),
        json: essence.ends_with("json") || essence.starts_with("application/x-ndjson"), content_type: essence, body: String::new(), is_cut: false,
        keep_alive: if protocol == "HTTP/1.0" { connection == "keep-alive" } else { connection != "close" },
    };
    let mut body = Vec::new();
    if chunked {
        request.keep_alive &= read_chunks(reader, &mut body).await?;
        request.is_cut = body.len() >= MAX_BODY_BYTES;
    } else {
        // The end of a body that is too long is not looked for, so nothing can follow it.
        request.keep_alive &= size <= MAX_IGNORED_BYTES;
        request.is_cut = size > MAX_BODY_BYTES as u64;
        (&mut *reader).take(size.min(MAX_BODY_BYTES as u64)).read_to_end(&mut body).await?;
        let mut rest = (&mut *reader).take(size.min(MAX_IGNORED_BYTES).saturating_sub(MAX_BODY_BYTES as u64));
        tokio::io::copy_buf(&mut rest, &mut tokio::io::sink()).await?;
    }
    request.body = String::from_utf8_lossy(&body).into_owned();
    Ok(Read::Request(request))
}

/// Whether the end was reached.
async fn read_chunks<R: AsyncBufRead + Unpin>(reader: &mut R, body: &mut Vec<u8>) -> std::io::Result<bool> {
    let mut left = MAX_IGNORED_BYTES;
    loop {
        let mut line = Vec::new();
        (&mut *reader).take(64).read_until(b'\n', &mut line).await?;
        let size = std::str::from_utf8(&line).ok().and_then(|line| u64::from_str_radix(line.trim(), 16).ok());
        let Some(size) = size.filter(|size| *size <= left) else { return Ok(false) };
        left -= size;
        let mut chunk = (&mut *reader).take(size + 2);
        if body.len() < MAX_BODY_BYTES {
            let from = body.len();
            chunk.read_to_end(body).await?;
            body.truncate((from + size as usize).min(MAX_BODY_BYTES));
        } else {
            tokio::io::copy_buf(&mut chunk, &mut tokio::io::sink()).await?;
        }
        if size == 0 { return Ok(true); }
    }
}

fn headers(head: &str) -> impl Iterator<Item = (String, &str)> {
    head.lines().skip(1).take_while(|line| !line.is_empty()).filter_map(|line| line.split_once(':'))
        .map(|(name, value)| (name.to_ascii_lowercase(), value.trim()))
}

/// Whether a web page can make the browser of its visitor send this without asking the server first
/// (CORS): the visitor has done nothing then.
fn any_page_can_send(method: &str, head: &str) -> bool {
    const SIMPLE_TYPES: [&str; 3] = ["application/x-www-form-urlencoded", "multipart/form-data", "text/plain"];
    let is_browser = headers(head).any(|(name, value)| match name.as_str() {
        "user-agent" => value.starts_with("Mozilla/"),
        "origin" | "referer" => true,
        other => other.starts_with("sec-fetch-"),
    });
    is_browser && match method {
        "GET" | "HEAD" => true,
        "POST" => headers(head).filter(|(name, _)| name == "content-type").all(|(_, value)| {
            let essence = value.split(';').next().unwrap_or_default().trim();
            SIMPLE_TYPES.iter().any(|simple| essence.eq_ignore_ascii_case(simple))
        }),
        // The question itself, which the browser asks on its own.
        "OPTIONS" => headers(head).any(|(name, _)| name == "access-control-request-method"),
        _ => false,
    }
}

/// `%41` and `+` of an address, as text.
pub(crate) fn decoded(text: &str) -> String {
    let bytes = text.as_bytes();
    let (mut out, mut at) = (Vec::with_capacity(text.len()), 0);
    while let Some(&byte) = bytes.get(at) {
        let hex = (byte == b'%').then(|| text.get(at + 1..at + 3)).flatten().and_then(|hex| u8::from_str_radix(hex, 16).ok());
        out.push(hex.unwrap_or(if byte == b'+' { b' ' } else { byte }));
        at += if hex.is_some() { 3 } else { 1 };
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Writes compact JSON for people, with spaces and lines where Elasticsearch puts them.
pub(crate) fn pretty(compact: &str) -> String {
    let mut out = String::with_capacity(compact.len() * 2);
    let (mut depth, mut quoted, mut escaped) = (0usize, false, false);
    let mut chars = compact.chars().peekable();
    while let Some(c) = chars.next() {
        if quoted {
            out.push(c);
            quoted = c != '"' || escaped;
            escaped = c == '\\' && !escaped;
            continue;
        }
        match c {
            '{' | '[' if chars.peek().is_some_and(|next| matches!(next, '}' | ']')) => {
                out.push(c);
                out.push(' ');
                out.extend(chars.next());
            }
            '{' | '[' => {
                depth += 1;
                out.push_str(&format!("{c}\n{}", "  ".repeat(depth)));
            }
            '}' | ']' => {
                depth = depth.saturating_sub(1);
                out.push_str(&format!("\n{}{c}", "  ".repeat(depth)));
            }
            ',' => out.push_str(&format!(",\n{}", "  ".repeat(depth))),
            ':' => out.push_str(" : "),
            _ => {
                quoted = c == '"';
                out.push(c);
            }
        }
    }
    out.push('\n');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_for_people_looks_like_that_of_elasticsearch() {
        let compact = r#"{"a":"x:\",y","b":{"c":[],"d":[1,2]},"e":[{"f":null}]}"#;
        let expected = "{\n  \"a\" : \"x:\\\",y\",\n  \"b\" : {\n    \"c\" : [ ],\n    \"d\" : [\n      1,\n      2\n    ]\n  },\n  \"e\" : [\n    {\n      \"f\" : null\n    }\n  ]\n}\n";
        assert_eq!(pretty(compact), expected);
    }

    #[test]
    fn addresses_are_decoded() {
        for (text, plain) in [("a%20b", "a b"), ("%", "%"), ("%zz", "%zz"), ("a+b%2", "a b%2"), ("%C3%A9", "\u{e9}")] {
            assert_eq!(decoded(text), plain);
        }
    }
}
