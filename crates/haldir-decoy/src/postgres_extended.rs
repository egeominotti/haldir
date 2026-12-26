use std::collections::HashMap;

use crate::persist::DecoyState;
use crate::postgres::{build_query_reply, build_ready_for_query, parse_cstr_lossy, push_pg_frame};

/// Extended query protocol of one PostgreSQL decoy session (Parse, Bind, Describe, Execute,
/// Close, Flush, Sync), answered from the same result sets as a simple query. Its state is bounded
/// by the caller's limits on messages per session and bytes per message.
#[derive(Default)]
pub(crate) struct ExtendedQuery {
    statements: HashMap<String, String>,
    portals: HashMap<String, String>,
    skip_until_sync: bool,
}

impl ExtendedQuery {
    /// After an error, PostgreSQL drops every message up to the next Sync.
    pub(crate) fn skips_until_sync(&self) -> bool {
        self.skip_until_sync
    }

    /// Returns the reply to one frontend message, and the query text if it prepared a new one.
    pub(crate) fn handle(&mut self, state: &DecoyState, tag: u8, payload: &[u8]) -> (Vec<u8>, Option<String>) {
        if tag == b'S' {
            self.skip_until_sync = false;
            return (build_ready_for_query().to_vec(), None);
        }
        if self.skip_until_sync {
            return (Vec::new(), None);
        }
        let mut out = Vec::new();
        match tag {
            b'P' => {
                let (name, rest) = split_cstr(payload);
                let query = parse_cstr_lossy(rest);
                self.statements.insert(name, query.clone());
                push_pg_frame(&mut out, b'1', b"");
                return (out, Some(query));
            }
            b'B' => {
                let (portal, rest) = split_cstr(payload);
                match self.statements.get(&split_cstr(rest).0) {
                    Some(query) => {
                        self.portals.insert(portal, query.clone());
                        push_pg_frame(&mut out, b'2', b"");
                    }
                    None => self.fail(&mut out, "26000", "prepared statement does not exist"),
                }
            }
            b'D' => {
                let (kind, name) = split_target(payload);
                let known = if kind == b'S' { &self.statements } else { &self.portals };
                match known.get(&name) {
                    Some(query) => {
                        if kind == b'S' {
                            push_pg_frame(&mut out, b't', &parameter_types(query));
                        }
                        let reply = build_query_reply(state, query);
                        match frames(&reply).find(|(tag, _)| *tag == b'T') {
                            Some((_, frame)) => out.extend_from_slice(frame),
                            None => push_pg_frame(&mut out, b'n', b""),
                        }
                    }
                    None if kind == b'S' => self.fail(&mut out, "26000", "prepared statement does not exist"),
                    None => self.fail(&mut out, "34000", "portal does not exist"),
                }
            }
            b'E' => match self.portals.get(&split_cstr(payload).0) {
                Some(query) => {
                    let reply = build_query_reply(state, query);
                    for (_, frame) in frames(&reply).filter(|(tag, _)| matches!(tag, b'D' | b'C')) {
                        out.extend_from_slice(frame);
                    }
                }
                None => self.fail(&mut out, "34000", "portal does not exist"),
            },
            b'C' => {
                let (kind, name) = split_target(payload);
                if kind == b'S' { self.statements.remove(&name) } else { self.portals.remove(&name) };
                push_pg_frame(&mut out, b'3', b"");
            }
            // Flush, and COPY data outside of a COPY, get no answer.
            b'H' | b'd' | b'c' | b'f' => {}
            _ => self.fail(&mut out, "08P01", "invalid frontend message type"),
        }
        (out, None)
    }

    fn fail(&mut self, out: &mut Vec<u8>, code: &str, message: &str) {
        self.skip_until_sync = true;
        push_pg_frame(out, b'E', format!("SERROR\0VERROR\0C{code}\0M{message}\0\0").as_bytes());
    }
}

/// ParameterDescription body: one `text` parameter for each `$n` up to the highest in the query.
fn parameter_types(query: &str) -> Vec<u8> {
    let count = query
        .split('$')
        .skip(1)
        .filter_map(|rest| rest.split(|c: char| !c.is_ascii_digit()).next()?.parse::<u16>().ok())
        .filter(|&n| usize::from(n) <= query.len())
        .max()
        .unwrap_or(0);
    let mut body = count.to_be_bytes().to_vec();
    for _ in 0..count {
        body.extend_from_slice(&25u32.to_be_bytes()); // TEXTOID
    }
    body
}

/// Splits a backend reply into its `(tag, whole frame)` parts.
fn frames(reply: &[u8]) -> impl Iterator<Item = (u8, &[u8])> {
    let mut rest = reply;
    std::iter::from_fn(move || {
        let &[tag, a, b, c, d, ..] = rest else { return None };
        let len = usize::try_from(u32::from_be_bytes([a, b, c, d])).ok()?;
        let (frame, tail) = rest.split_at_checked(len.checked_add(1)?)?;
        rest = tail;
        Some((tag, frame))
    })
}

fn split_target(payload: &[u8]) -> (u8, String) {
    payload.split_first().map_or((b'S', String::new()), |(&kind, name)| (kind, split_cstr(name).0))
}

fn split_cstr(payload: &[u8]) -> (String, &[u8]) {
    let end = payload.iter().position(|&b| b == 0).unwrap_or(payload.len());
    let rest = payload.get(end.saturating_add(1)..).unwrap_or(&[]);
    (parse_cstr_lossy(payload), rest)
}
