use axum::http::HeaderMap;
use axum::http::header::CONTENT_TYPE;
use haldir_core::{SinkSubmission, SinkSubmissionKind, SinkWords};
use serde_json::Value;

const MAX_FORM_FIELD_NAMES: usize = 8;

/// Owned parsed fields extracted from a bounded JSON/form POST body and URL query string.
#[derive(Default)]
pub(super) struct ParsedSubmission {
    sync_token: Option<String>,
    proof_code: Option<String>,
    rot: Option<u8>,
    col: Option<i8>,
    action: Option<String>,
    field_names: Vec<String>,
    challenge_requested: bool,
}

impl ParsedSubmission {
    /// The names are those of this node: whoever tries the ones in the source of Haldir learns nothing.
    pub(super) fn from_request(words: &SinkWords, query: Option<&str>, headers: &HeaderMap, body: &[u8]) -> Self {
        let mut out = Self::default();
        if !body.is_empty() {
            let ct = headers
                .get(CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            let trimmed = body.trim_ascii_start();
            let looks_json =
                ct.contains("application/json") || (ct.is_empty() && trimmed.starts_with(b"{"));
            if looks_json {
                if let Ok(Value::Object(map)) = serde_json::from_slice::<Value>(body) {
                    for (k, v) in map {
                        let name = words.field(&k);
                        out.record_field_name(name, &k);
                        match name.unwrap_or_default() {
                            "sync_token" => {
                                if let Some(s) = v.as_str() {
                                    out.sync_token.get_or_insert_with(|| s.to_owned());
                                }
                            }
                            "proof_code" => {
                                // The puzzles ask for an integer, so a JSON number is an answer too.
                                let number = || v.as_u64().map(|n| n.to_string());
                                if let Some(s) = v.as_str().map(str::to_owned).or_else(number) {
                                    out.proof_code.get_or_insert(s);
                                }
                            }
                            "action" => {
                                if let Some(s) = v.as_str() {
                                    out.act(words, s);
                                }
                            }
                            "sink" => {
                                if v.as_str().is_some_and(|v| words.means(v, "challenge")) {
                                    out.challenge_requested = true;
                                }
                            }
                            "rot" => out.rot = out.rot.or_else(|| json_to_u8(&v)),
                            "col" => out.col = out.col.or_else(|| json_to_i8(&v)),
                            _ => {}
                        }
                    }
                }
            } else if let Ok(text) = std::str::from_utf8(body) {
                out.parse_pairs(words, text, true);
            }
        }
        if let Some(q) = query {
            out.parse_pairs(words, q, false);
        }
        out
    }

    pub(super) fn submission_kind(
        &self, overthink_solved: bool, invalid_token: bool, has_body: bool,
    ) -> SinkSubmissionKind {
        if overthink_solved {
            SinkSubmissionKind::OverthinkOk
        } else if invalid_token {
            SinkSubmissionKind::TokenBad
        } else if self.sync_token.is_some() {
            SinkSubmissionKind::TokenOk
        } else if has_body || !self.field_names.is_empty() || self.action.is_some() || self.proof_code.is_some() {
            SinkSubmissionKind::Form
        } else {
            SinkSubmissionKind::None
        }
    }

    pub(super) fn as_submission(&self) -> SinkSubmission<'_> {
        SinkSubmission {
            sync_token: self.sync_token.as_deref(),
            proof_code: self.proof_code.as_deref(),
            rot: self.rot,
            col: self.col,
            action: self.action.as_deref(),
            field_names: self.field_names.clone(),
            challenge_requested: self.challenge_requested,
        }
    }

    fn parse_pairs(&mut self, words: &SinkWords, raw: &str, track_fields: bool) {
        for pair in raw.split('&') {
            let Some((raw_k, raw_v)) = pair.split_once('=') else {
                continue;
            };
            let (k, v) = (percent_decode_form(raw_k), percent_decode_form(raw_v));
            let name = words.field(&k);
            if track_fields {
                self.record_field_name(name, &k);
            }
            match name.unwrap_or_default() {
                "sync_token" => {
                    self.sync_token.get_or_insert(v);
                }
                "proof_code" => {
                    self.proof_code.get_or_insert(v);
                }
                "action" => {
                    self.act(words, &v);
                }
                "sink" if words.means(&v, "challenge") => self.challenge_requested = true,
                "rot" => self.rot = self.rot.or_else(|| v.trim().parse::<u8>().ok()),
                "col" => self.col = self.col.or_else(|| v.trim().parse::<i8>().ok()),
                _ => {}
            }
        }
    }

    fn act(&mut self, words: &SinkWords, word: &str) {
        let known = ["drop", "restart"].into_iter().find(|name| words.means(word, name));
        self.action.get_or_insert_with(|| known.unwrap_or(word).to_owned());
    }

    fn record_field_name(&mut self, name: Option<&str>, sent: &str) {
        if name != Some("sync_token") && self.field_names.len() < MAX_FORM_FIELD_NAMES {
            self.field_names.push(sent.to_owned());
        }
    }
}

fn json_to_u8(v: &Value) -> Option<u8> {
    v.as_u64()
        .and_then(|n| u8::try_from(n).ok())
        .or_else(|| v.as_str()?.trim().parse().ok())
}

fn json_to_i8(v: &Value) -> Option<i8> {
    v.as_i64()
        .and_then(|n| i8::try_from(n).ok())
        .or_else(|| v.as_str()?.trim().parse().ok())
}

fn percent_decode_form(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while let Some(&b) = bytes.get(i) {
        match b {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' => {
                if let (Some(&h1), Some(&h2)) = (bytes.get(i + 1), bytes.get(i + 2))
                    && let (Some(hi), Some(lo)) = (from_hex(h1), from_hex(h2))
                {
                    out.push((hi << 4) | lo);
                    i += 3;
                } else {
                    out.push(b'%');
                    i += 1;
                }
            }
            other => {
                out.push(other);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

const fn from_hex(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}
