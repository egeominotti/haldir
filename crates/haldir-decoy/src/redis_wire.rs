//! The protocol of Redis: commands in both forms, and answers in RESP2 and RESP3.

use std::io;

use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncReadExt};

use crate::server::{MAX_LINE_BYTES, TLS_HANDSHAKE};

const MAX_ARGS: usize = 16;

pub(crate) enum Bad {
    /// HTTP or TLS. A web page can make the browser of its visitor send this.
    Browser,
    /// What the real program answers before it hangs up.
    Protocol(&'static str),
    Gone,
}

impl From<io::Error> for Bad {
    fn from(_: io::Error) -> Self {
        Self::Gone
    }
}

const BAD_BULK: Bad = Bad::Protocol("invalid bulk length");

#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Reply {
    Simple(String),
    Error(String),
    Int(i64),
    Bulk(String),
    /// Text for people, such as that of `INFO`.
    Verbatim(String),
    Nil,
    Array(Vec<Reply>),
    Map(Vec<(Reply, Reply)>),
}

impl Reply {
    pub(crate) fn ok() -> Self {
        Self::Simple("OK".to_owned())
    }

    pub(crate) fn simple(text: &str) -> Self {
        Self::Simple(text.to_owned())
    }

    pub(crate) fn bulk(text: impl Into<String>) -> Self {
        Self::Bulk(text.into())
    }

    /// `ERR` in front, as with most errors.
    pub(crate) fn err(text: impl AsRef<str>) -> Self {
        Self::Error(format!("ERR {}", text.as_ref()))
    }

    pub(crate) fn list(items: impl IntoIterator<Item = String>) -> Self {
        Self::Array(items.into_iter().map(Self::Bulk).collect())
    }

    pub(crate) fn write(&self, resp3: bool, out: &mut String) {
        let bulk = |text: &str| format!("${}\r\n{text}\r\n", text.len());
        match self {
            Self::Simple(text) => out.push_str(&format!("+{text}\r\n")),
            Self::Error(text) => out.push_str(&format!("-{text}\r\n")),
            Self::Int(number) => out.push_str(&format!(":{number}\r\n")),
            Self::Bulk(text) => out.push_str(&bulk(text)),
            Self::Verbatim(text) if resp3 => out.push_str(&format!("={}\r\ntxt:{text}\r\n", text.len() + 4)),
            Self::Verbatim(text) => out.push_str(&bulk(text)),
            Self::Nil => out.push_str(if resp3 { "_\r\n" } else { "$-1\r\n" }),
            Self::Array(items) => {
                out.push_str(&format!("*{}\r\n", items.len()));
                items.iter().for_each(|item| item.write(resp3, out));
            }
            Self::Map(pairs) => {
                out.push_str(&if resp3 { format!("%{}\r\n", pairs.len()) } else { format!("*{}\r\n", pairs.len() * 2) });
                for (name, value) in pairs {
                    name.write(resp3, out);
                    value.write(resp3, out);
                }
            }
        }
    }
}

/// `None` at the end of the connection. An empty command gets no answer.
pub(crate) async fn read_command<R: AsyncBufRead + Unpin>(reader: &mut R) -> Result<Option<Vec<String>>, Bad> {
    if reader.fill_buf().await?.starts_with(&TLS_HANDSHAKE) { return Err(Bad::Browser); }
    let Some(first) = read_line(reader, "too big inline request").await? else { return Ok(None) };
    let Some(count) = first.strip_prefix('*') else {
        if is_http(&first) { return Err(Bad::Browser); }
        return split_inline(&first).map(Some);
    };
    let count: i64 = count.parse().map_err(|_| Bad::Protocol("invalid multibulk length"))?;
    if count <= 0 { return Ok(Some(Vec::new())); }
    let count = usize::try_from(count).ok().filter(|count| *count <= MAX_ARGS).ok_or(Bad::Protocol("invalid multibulk length"))?;
    let mut args = Vec::with_capacity(count);
    for _ in 0..count {
        let Some(line) = read_line(reader, "too big bulk count string").await? else { return Ok(None) };
        let size = match line.strip_prefix('$') {
            Some(size) => size.parse::<usize>().ok().filter(|size| *size <= MAX_LINE_BYTES).ok_or(BAD_BULK)?,
            None => {
                const TEXTS: [(char, &str); 4] = [
                    ('+', "expected '$', got '+'"), ('*', "expected '$', got '*'"), (':', "expected '$', got ':'"), ('-', "expected '$', got '-'"),
                ];
                let first = line.chars().next();
                let text = TEXTS.iter().find(|(c, _)| Some(*c) == first).map_or("expected '$', got ' '", |(_, text)| text);
                return Err(Bad::Protocol(text));
            }
        };
        let mut arg = vec![0u8; size + 2];
        reader.read_exact(&mut arg).await?;
        arg.truncate(size);
        // What attackers restore or load is no text. It is refused either way.
        args.push(String::from_utf8(arg).unwrap_or_else(|err| String::from_utf8_lossy(err.as_bytes()).into_owned()));
    }
    Ok(Some(args))
}

async fn read_line<R: AsyncBufRead + Unpin>(reader: &mut R, too_long: &'static str) -> Result<Option<String>, Bad> {
    let mut line = Vec::with_capacity(128);
    let mut limited = (&mut *reader).take(MAX_LINE_BYTES as u64 + 1);
    limited.read_until(b'\n', &mut line).await?;
    if line.is_empty() { return Ok(None); }
    if line.len() > MAX_LINE_BYTES {
        // The end, where HTTP names itself, is not here.
        let is_http = ["GET /", "HEAD /", "POST /", "OPTIONS /"].iter().any(|start| line.starts_with(start.as_bytes()));
        return Err(if is_http { Bad::Browser } else { Bad::Protocol(too_long) });
    }
    while matches!(line.last(), Some(b'\n' | b'\r')) { line.pop(); }
    Ok(Some(String::from_utf8_lossy(&line).into_owned()))
}

/// Words of a command that somebody typed, with quotes around those that hold spaces.
fn split_inline(line: &str) -> Result<Vec<String>, Bad> {
    const UNBALANCED: Bad = Bad::Protocol("unbalanced quotes in request");
    let mut words = Vec::new();
    let mut rest = line.trim_start();
    while let Some(first) = rest.chars().next() {
        if words.len() == MAX_ARGS { break; }
        let mut word = String::new();
        if first == '"' || first == '\'' {
            let mut chars = rest.char_indices().skip(1);
            let end = loop {
                match chars.next() {
                    Some((_, '\\')) => match chars.next() {
                        Some((_, 'n')) if first == '"' => word.push('\n'),
                        Some((_, 'r')) if first == '"' => word.push('\r'),
                        Some((_, 't')) if first == '"' => word.push('\t'),
                        Some((_, c)) => {
                            if first == '\'' && c != '\'' { word.push('\\'); }
                            word.push(c);
                        }
                        None => return Err(UNBALANCED),
                    },
                    Some((at, c)) if c == first => break at + 1,
                    Some((_, c)) => word.push(c),
                    None => return Err(UNBALANCED),
                }
            };
            rest = rest.get(end..).unwrap_or_default();
            if rest.chars().next().is_some_and(|c| !c.is_whitespace()) { return Err(UNBALANCED); }
        } else {
            let end = rest.find(char::is_whitespace).unwrap_or(rest.len());
            word.push_str(&rest[..end]);
            rest = &rest[end..];
        }
        words.push(word);
        rest = rest.trim_start();
    }
    Ok(words)
}

/// A request line, or a header by which real Redis knows HTTP too.
fn is_http(line: &str) -> bool {
    line.split_ascii_whitespace().next_back().is_some_and(|last| last.starts_with("HTTP/1."))
        || line.get(..5).is_some_and(|name| name.eq_ignore_ascii_case("host:"))
}
