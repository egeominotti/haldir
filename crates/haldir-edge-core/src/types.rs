use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EdgeRequest {
    #[serde(default)]
    pub client_ip: Option<String>,
    pub method: String,
    pub uri: String,
    #[serde(default)]
    pub headers: Vec<(String, String)>,
    #[serde(default)]
    pub body: Option<String>,
    #[serde(default)]
    pub already_banned: Option<String>,
    #[serde(default)]
    pub is_http10: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EdgeDecision {
    Allow,
    Respond,
    Tarpit,
    Block,
    BadRequest,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EdgeBanAction {
    pub target: String,
    pub verdict: &'static str,
    pub ttl_secs: u64,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EdgeInspectOutput {
    pub decision: EdgeDecision,
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Option<String>,
    pub reason: String,
    pub ban_action: Option<EdgeBanAction>,
    pub behavior_kv_line: Option<String>,
    #[serde(skip)]
    pub(crate) beacon_flags: u32,
}

impl EdgeInspectOutput {
    pub(crate) fn fail_open(reason: &str) -> Self {
        Self {
            decision: EdgeDecision::Allow,
            status: 200,
            headers: Vec::new(),
            body: None,
            reason: reason.to_owned(),
            ban_action: None,
            behavior_kv_line: None,
            beacon_flags: 0,
        }
    }

    pub(crate) fn respond(
        status: u16,
        headers: Vec<(String, String)>,
        body: Option<String>,
        reason: &str,
    ) -> Self {
        Self {
            decision: EdgeDecision::Respond,
            status,
            headers,
            body,
            reason: reason.to_owned(),
            ban_action: None,
            behavior_kv_line: None,
            beacon_flags: 0,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EdgeHttpResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: String,
    pub sink_stage: Option<String>,
}

pub(crate) fn split_uri(uri: &str) -> (&str, Option<&str>) {
    let before_hash = uri.split('#').next().unwrap_or(uri);
    match before_hash.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (before_hash, None),
    }
}
