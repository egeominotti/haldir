//! Streaming zero-PII Caddy JSON log extractor (plain `.log`/`.jsonl`, `.gz`, or `-` stdin).

use std::collections::{BTreeSet, HashMap};
use std::fs::File;
use std::io::{self, BufRead, BufReader};
use std::path::Path;

use flate2::read::MultiGzDecoder;
use haldir_sentinel_proto::arch::WINDOW_LEN;
use haldir_sentinel_proto::features::{
    RawRequestView, apply_response_status_flags, extract_static_features,
};
use haldir_sentinel_proto::wire::SentinelEventFrame;
use serde_json::Value;

use crate::caddy_parse::{
    collect_headers, hash_session, is_confirmed_attack_event, is_filtered_benign_event,
    parse_ts_ms, should_filter_decision_or_status, strip_port,
};
use crate::caddy_session::{SessionBuf, emit_sample};
use crate::dataset::{DatasetSample, write_hds};
use crate::error::TrainError;

const MAX_ACTIVE_SESSIONS: usize = 65_536;
const FULL_WINDOW_EMIT_STRIDE: u64 = 16;

/// Extraction target mode for [`extract_caddy_logs`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ExtractMode {
    #[default]
    Benign,
    Attack,
}

/// Configuration for [`extract_caddy_logs`].
#[derive(Debug, Clone, Copy)]
pub struct ExtractOptions {
    pub min_events: usize,
    pub max_windows: Option<usize>,
    pub mode: ExtractMode,
}

/// Summary counters returned by [`extract_caddy_logs`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ExtractStats {
    pub lines_read: usize,
    pub parse_errors: usize,
    pub events_kept: usize,
    pub events_filtered: usize,
    pub windows_emitted: usize,
}

#[allow(clippy::too_many_arguments)]
fn process_line(
    line: &str,
    salt: &[u8; 32],
    opts: ExtractOptions,
    sessions: &mut HashMap<u64, SessionBuf>,
    lru: &mut BTreeSet<(u64, u64)>,
    out: &mut Vec<DatasetSample>,
    stats: &mut ExtractStats,
) {
    let Ok(Value::Object(obj)) = serde_json::from_str::<Value>(line) else {
        stats.parse_errors += 1;
        return;
    };
    if opts.mode == ExtractMode::Benign && should_filter_decision_or_status(&obj) {
        stats.events_filtered += 1;
        return;
    }
    let status = obj
        .get("status")
        .and_then(Value::as_u64)
        .and_then(|v| u16::try_from(v).ok())
        .unwrap_or(200);
    let Some(ts_ms) = obj.get("ts").and_then(parse_ts_ms) else {
        stats.parse_errors += 1;
        return;
    };
    let Some(Value::Object(req)) = obj.get("request") else {
        stats.parse_errors += 1;
        return;
    };
    let raw_ip = req
        .get("client_ip")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .or_else(|| req.get("remote_ip").and_then(Value::as_str))
        .unwrap_or("");
    let ip = strip_port(raw_ip);
    if ip.is_empty() {
        stats.events_filtered += 1;
        return;
    }
    let method = req.get("method").and_then(Value::as_str).unwrap_or("GET");
    let uri = req.get("uri").and_then(Value::as_str).unwrap_or("/");
    let (path, query) = match uri.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (uri, None),
    };
    let host = req.get("host").and_then(Value::as_str);
    let hdr_pairs = req
        .get("headers")
        .and_then(Value::as_object)
        .map(collect_headers)
        .unwrap_or_default();
    let hdr_refs: Vec<(&str, &str)> = hdr_pairs
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    let ua = hdr_refs
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("user-agent"))
        .map(|(_, v)| v.trim())
        .unwrap_or("");

    let extracted = extract_static_features(&RawRequestView {
        method,
        path,
        query,
        host,
        allowed_origin: host,
        headers: &hdr_refs,
    });
    let keep = match opts.mode {
        ExtractMode::Benign => !is_filtered_benign_event(&extracted.static_features, extracted.canonical_flags),
        ExtractMode::Attack => is_confirmed_attack_event(&obj, status, &extracted.static_features, extracted.canonical_flags),
    };
    if !keep {
        stats.events_filtered += 1;
        return;
    }

    let group_hash = hash_session(salt, ip, ua);
    if !sessions.contains_key(&group_hash)
        && sessions.len() >= MAX_ACTIVE_SESSIONS
        && let Some((_, ev_hash)) = lru.pop_first()
        && let Some(evicted) = sessions.remove(&ev_hash)
        && opts.max_windows.is_none_or(|cap| out.len() < cap)
        && let Some(sample) = evicted.last_sample(ev_hash, opts)
    {
        out.push(sample);
    }

    let entry = sessions.entry(group_hash).or_default();
    if entry.is_newer_than(ts_ms) {
        if opts.max_windows.is_none_or(|cap| out.len() < cap)
            && let Some(sample) = entry.last_sample(group_hash, opts)
        {
            out.push(sample);
        }
        entry.ring = Default::default();
        entry.last_emitted_total = 0;
    }
    lru.remove(&(entry.last_touch, group_hash));
    entry.last_touch = stats.events_kept as u64;
    lru.insert((entry.last_touch, group_hash));

    let mut frame = SentinelEventFrame {
        ts_ms,
        actor_ip: [0u8; 16],
        session_fp: [0u8; 16],
        path_hash: extracted.path_hash,
        ua_hash: extracted.ua_hash,
        static_features: extracted.static_features,
        flags: extracted.canonical_flags,
    };
    apply_response_status_flags(&mut frame, status);
    entry.ring.push(&frame);
    stats.events_kept += 1;

    let total = entry.ring.total_events();
    if total >= WINDOW_LEN as u64
        && (total - entry.last_emitted_total) >= FULL_WINDOW_EMIT_STRIDE
        && opts.max_windows.is_none_or(|cap| out.len() < cap)
        && let Some(sample) = emit_sample(group_hash, &entry.ring, opts.min_events, opts.mode)
    {
        entry.last_emitted_total = total;
        out.push(sample);
    }
}

fn stream_reader<R: BufRead>(
    mut reader: R,
    salt: &[u8; 32],
    opts: ExtractOptions,
    sessions: &mut HashMap<u64, SessionBuf>,
    lru: &mut BTreeSet<(u64, u64)>,
    out: &mut Vec<DatasetSample>,
    stats: &mut ExtractStats,
) -> Result<(), TrainError> {
    let mut buf = Vec::new();
    while opts.max_windows.is_none_or(|cap| out.len() < cap) {
        buf.clear();
        if reader.read_until(b'\n', &mut buf)? == 0 {
            break;
        }
        let Ok(line) = std::str::from_utf8(&buf) else {
            stats.lines_read += 1;
            stats.parse_errors += 1;
            continue;
        };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        stats.lines_read += 1;
        process_line(trimmed, salt, opts, sessions, lru, out, stats);
    }
    Ok(())
}

/// Streams plain, `.gz`, or `-` (stdin) Caddy JSON logs into a zero-PII `HDS1` dataset. Give the
/// oldest log first: a session that goes on in the next one then stays whole.
pub fn extract_caddy_logs(
    inputs: &[String],
    out_path: &Path,
    opts: ExtractOptions,
) -> Result<ExtractStats, TrainError> {
    if inputs.is_empty() {
        return Err(TrainError::InvalidArg("at least one --log input is required".to_owned()));
    }
    let opts = ExtractOptions {
        min_events: opts.min_events.clamp(4, WINDOW_LEN),
        ..opts
    };
    let mut salt = [0u8; 32];
    getrandom::fill(&mut salt).map_err(|e| TrainError::Rng(e.to_string()))?;

    let mut sessions: HashMap<u64, SessionBuf> = HashMap::new();
    let mut lru: BTreeSet<(u64, u64)> = BTreeSet::new();
    let mut samples: Vec<DatasetSample> = Vec::new();
    let mut stats = ExtractStats::default();

    for src in inputs {
        if src == "-" {
            let stdin = io::stdin();
            stream_reader(stdin.lock(), &salt, opts, &mut sessions, &mut lru, &mut samples, &mut stats)?;
        } else if src.ends_with(".gz") {
            let file = File::open(src)?;
            let dec = MultiGzDecoder::new(BufReader::new(file));
            stream_reader(BufReader::new(dec), &salt, opts, &mut sessions, &mut lru, &mut samples, &mut stats)?;
        } else {
            let file = File::open(src)?;
            stream_reader(BufReader::new(file), &salt, opts, &mut sessions, &mut lru, &mut samples, &mut stats)?;
        }
    }

    for (_, group_hash) in lru {
        if opts.max_windows.is_some_and(|cap| samples.len() >= cap) {
            break;
        }
        if let Some(buf) = sessions.remove(&group_hash)
            && let Some(sample) = buf.last_sample(group_hash, opts)
        {
            samples.push(sample);
        }
    }

    stats.windows_emitted = samples.len();
    write_hds(out_path, &samples)?;
    Ok(stats)
}
